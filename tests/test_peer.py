import contextlib
import queue
import socket
import threading
import time
import unittest
from unittest import mock

from secure_p2p.channel import HELLO, REKEY_EVERY_FRAMES, associated_data
from secure_p2p.cipher import KeyLength, SessionCipher
from secure_p2p.discovery import find_local_ip
from secure_p2p.peer import (
    AttachmentReceived,
    AttachmentSent,
    Closed,
    Connected,
    NotConnectedError,
    Peer,
    StatusChanged,
    TextReceived,
    TextSent,
)
from secure_p2p.protocol import (
    CHUNK_SIZE,
    FRAME_LENGTH_BYTES,
    MAX_FRAME_BYTES,
    SETUP_BYTES,
    Attachment,
    FrameTooLargeError,
    Role,
    Text,
    decode_setup,
    encode_message,
    frame_payload,
)

EVENT_TIMEOUT_SECONDS = 10
PASSWORD = "correct horse"


def find_free_port(kind: socket.SocketKind) -> int:
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("", 0))
        return probe.getsockname()[1]


def find_free_ports() -> tuple[int, int]:
    return find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)


def start_peer(test, role, ports, key_length=KeyLength.AES_128, password=PASSWORD, server_ip=None):
    events = queue.Queue()
    peer = Peer(role, key_length, password, events.put, *ports, server_ip)
    peer.start()
    test.addCleanup(peer.close)
    return peer, events


def events_until(events, event_type):
    """Returns the events seen before the first one of `event_type`, followed by that one."""
    seen = []
    while not isinstance(event := events.get(timeout=EVENT_TIMEOUT_SECONDS), event_type):
        seen.append(event)
    return seen + [event]


def wait_for(events, event_type):
    return events_until(events, event_type)[-1]


class PeerSessionTest(unittest.TestCase):
    """A real server and client on this machine, found through the UDP broadcast."""

    def setUp(self):
        ports = find_free_ports()
        self.server, self.server_events = start_peer(self, Role.SERVER, ports)
        self.client, self.client_events = start_peer(self, Role.CLIENT, ports)
        wait_for(self.server_events, Connected)
        wait_for(self.client_events, Connected)

    def test_both_sides_connect(self):
        self.assertTrue(self.server.is_connected)
        self.assertTrue(self.client.is_connected)

    def test_text_reaches_the_other_side_both_ways(self):
        self.client.send_text("hello server")
        self.assertEqual(wait_for(self.server_events, TextReceived).body, "hello server")
        self.server.send_text("hello client ✓")
        self.assertEqual(wait_for(self.client_events, TextReceived).body, "hello client ✓")

    def test_both_sides_report_a_message_with_the_same_ciphertext(self):
        self.client.send_text("secret")
        self.client.send_attachment(Attachment("notes.txt", b"file bytes", caption="secret too"))
        for sent_type, received_type in ((TextSent, TextReceived), (AttachmentSent, AttachmentReceived)):
            with self.subTest(sent_type.__name__):
                sent = wait_for(self.client_events, sent_type)
                received = wait_for(self.server_events, received_type)
                self.assertEqual(vars(sent), vars(received))
                self.assertTrue(sent.ciphertext)
                self.assertNotIn(b"secret", sent.ciphertext)

    def test_rekeys_while_both_sides_send_at_once(self):
        count = 3 * REKEY_EVERY_FRAMES
        senders = [
            threading.Thread(target=lambda peer=peer: [peer.send_text(f"{index}") for index in range(count)])
            for peer in (self.client, self.server)
        ]
        for sender in senders:
            sender.start()
        for sender in senders:
            sender.join()
        for events in (self.server_events, self.client_events):
            bodies = []
            while len(bodies) < count:
                event = events.get(timeout=EVENT_TIMEOUT_SECONDS)
                if isinstance(event, TextReceived):
                    bodies.append(event.body)
            self.assertEqual(bodies, [f"{index}" for index in range(count)])

    def test_file_and_voice_arrive_whole(self):
        photo = Attachment("photo.png", bytes(range(256)) * (CHUNK_SIZE // 64), caption="look at this ✓")
        voice = Attachment.voice(b"RIFF" + bytes(1000))
        self.server.send_attachment(photo)
        self.server.send_attachment(voice)
        self.assertEqual(wait_for(self.client_events, AttachmentReceived).attachment, photo)
        self.assertEqual(wait_for(self.client_events, AttachmentReceived).attachment, voice)

    def test_disconnect_notifies_the_other_side(self):
        self.client.close(should_notify_peer=True)
        self.assertIn(StatusChanged("The other side disconnected."), events_until(self.server_events, Closed))
        self.assertFalse(self.server.is_connected)
        with self.assertRaises(NotConnectedError):
            self.server.send_text("anyone there?")

    def test_the_last_texts_arrive_when_a_side_leaves_while_the_other_is_sending(self):
        def keep_sending():
            with contextlib.suppress(OSError, NotConnectedError):
                while True:
                    self.server.send_text("z" * 3000)

        threading.Thread(target=keep_sending, daemon=True).start()
        wait_for(self.client_events, TextReceived)
        for index in range(20):
            self.client.send_text(f"last {index}")
        self.client.close(should_notify_peer=True)
        received = [wait_for(self.server_events, TextReceived).body for _ in range(20)]
        self.assertEqual(received, [f"last {index}" for index in range(20)])

    def test_a_text_too_long_for_one_frame_is_refused_and_the_chat_goes_on(self):
        with self.assertRaises(FrameTooLargeError):
            self.client.send_text("x" * MAX_FRAME_BYTES)
        self.client.send_text("short")
        self.assertEqual(wait_for(self.server_events, TextReceived).body, "short")


class PeerRestartTest(unittest.TestCase):
    """Pressing Start again replaces the session, so its ports must be free right away."""

    def test_a_new_session_can_reuse_the_ports_at_once(self):
        ports = find_free_ports()
        expected_first_status = {
            Role.SERVER: "Hosting on",
            Role.CLIENT: "Searching for the host on the local network...",
        }
        for role, expected in expected_first_status.items():
            with self.subTest(role=role):
                first, first_events = start_peer(self, role, ports)
                first_events.get(timeout=EVENT_TIMEOUT_SECONDS)
                first.close()
                second, second_events = start_peer(self, role, ports)
                statuses = [second_events.get(timeout=EVENT_TIMEOUT_SECONDS).text]
                if role is Role.CLIENT:
                    try:
                        statuses.append(second_events.get(timeout=0.5).text)
                    except queue.Empty:
                        pass
                second.close()
                self.assertTrue(statuses[0].startswith(expected), statuses)
                self.assertFalse(any("Address already in use" in status for status in statuses), statuses)


class HandshakeTest(unittest.TestCase):
    def test_a_wrong_password_fails_before_the_chat_opens(self):
        ports = find_free_ports()
        start_peer(self, Role.SERVER, ports)
        client, events = start_peer(self, Role.CLIENT, ports, password="wrong guess")
        seen = events_until(events, Closed)
        self.assertFalse(any(isinstance(event, Connected) for event in seen))
        self.assertFalse(any("Connected to" in getattr(event, "text", "") for event in seen))
        expected = "Could not connect. The password is probably wrong."
        self.assertIn(StatusChanged(expected), seen)
        with self.assertRaises(NotConnectedError):
            client.send_text("anyone there?")

    def test_the_server_keeps_waiting_after_a_wrong_password(self):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports)
        _, wrong_events = start_peer(self, Role.CLIENT, ports, password="wrong guess")
        wait_for(wrong_events, Closed)
        client, client_events = start_peer(self, Role.CLIENT, ports)
        seen = events_until(server_events, Connected)
        wait_for(client_events, Connected)
        self.assertTrue(
            any("They typed a different password. Still waiting" in getattr(event, "text", "") for event in seen)
        )
        client.send_text("right one")
        self.assertEqual(wait_for(server_events, TextReceived).body, "right one")

    def test_a_client_closed_while_connecting_never_joins(self):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports)
        server_events.get(timeout=EVENT_TIMEOUT_SECONDS)
        connect, is_connecting, may_finish = socket.create_connection, threading.Event(), threading.Event()

        def connect_slowly(*arguments):
            is_connecting.set()
            may_finish.wait(EVENT_TIMEOUT_SECONDS)
            return connect(*arguments)

        with mock.patch("secure_p2p.peer.socket.create_connection", connect_slowly):
            client, events = start_peer(self, Role.CLIENT, ports, server_ip=find_local_ip())
            self.assertTrue(is_connecting.wait(EVENT_TIMEOUT_SECONDS))
            client.close()
            may_finish.set()
            seen = events_until(events, Closed)
        self.assertEqual([event for event in seen if isinstance(event, (StatusChanged, Connected))][1:], [])

    def test_a_refused_connection_is_explained_in_plain_words(self):
        _, events = start_peer(self, Role.CLIENT, find_free_ports(), server_ip=find_local_ip())
        statuses = [event.text for event in events_until(events, Closed) if isinstance(event, StatusChanged)]
        self.assertIn("Nobody is hosting there", statuses[-1])

    def test_the_client_follows_the_servers_key_length(self):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports, key_length=KeyLength.TRIPLE_DES_56)
        client, client_events = start_peer(self, Role.CLIENT, ports, key_length=KeyLength.AES_128)
        self.assertEqual(wait_for(client_events, Connected).key_length, KeyLength.TRIPLE_DES_56)
        client.send_text("same cipher")
        self.assertEqual(wait_for(server_events, TextReceived).body, "same cipher")


class HostileClientTest(unittest.TestCase):
    """A hand-made client that sends what a real one never would."""

    def setUp(self):
        self.tcp_port, discovery_port = find_free_ports()
        _, self.events = start_peer(self, Role.SERVER, (self.tcp_port, discovery_port))
        self.events.get(timeout=EVENT_TIMEOUT_SECONDS)
        self.client = socket.create_connection((find_local_ip(), self.tcp_port))
        self.addCleanup(self.client.close)

    def complete_handshake(self):
        reader = self.client.makefile("rb")
        self.addCleanup(reader.close)
        setup = decode_setup(reader.read(int.from_bytes(reader.read(FRAME_LENGTH_BYTES), "big")))
        cipher = SessionCipher(KeyLength(setup.key_length), PASSWORD, setup.salt, setup.session_id)
        self.client.sendall(frame_payload(cipher.encrypt(HELLO, associated_data(Role.CLIENT, 0), 0)))
        server_hello = reader.read(int.from_bytes(reader.read(FRAME_LENGTH_BYTES), "big"))
        self.assertEqual(cipher.decrypt(server_hello, associated_data(Role.SERVER, 0), 0), HELLO)
        return cipher

    def test_a_frame_over_the_limit_closes_the_connection(self):
        self.client.sendall((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
        self.assertIn("over the", wait_for(self.events, StatusChanged).text)
        self.assertEqual(self.client.recv(1024)[:FRAME_LENGTH_BYTES], SETUP_BYTES.to_bytes(4, "big"))
        self.assert_hung_up()

    def assert_hung_up(self):
        self.client.settimeout(EVENT_TIMEOUT_SECONDS)
        try:
            self.assertEqual(self.client.recv(1024), b"")
        except ConnectionResetError:
            pass  # Windows resets instead when the server closes with bytes unread.

    def test_a_replayed_frame_closes_the_connection(self):
        cipher = self.complete_handshake()
        frame = frame_payload(cipher.encrypt(encode_message(Text("once")), associated_data(Role.CLIENT, 1), 0))
        self.client.sendall(frame + frame)
        seen = events_until(self.events, Closed)
        self.assertEqual([event.body for event in seen if isinstance(event, TextReceived)], ["once"])
        self.assertIn(StatusChanged("Disconnected. A message failed its integrity check."), seen)

    def test_frame_24_uses_the_next_key(self):
        cipher = self.complete_handshake()
        for sequence in range(1, REKEY_EVERY_FRAMES + 1):
            payload = encode_message(Text(f"{sequence}"))
            generation = int(sequence == REKEY_EVERY_FRAMES)
            self.client.sendall(
                frame_payload(cipher.encrypt(payload, associated_data(Role.CLIENT, sequence), generation))
            )
        self.client.shutdown(socket.SHUT_WR)
        bodies = [event.body for event in events_until(self.events, Closed) if isinstance(event, TextReceived)]
        self.assertEqual(bodies, [f"{sequence}" for sequence in range(1, REKEY_EVERY_FRAMES + 1)])

    def test_a_reflected_frame_closes_the_connection(self):
        cipher = self.complete_handshake()
        echo = cipher.encrypt(encode_message(Text("echo")), associated_data(Role.SERVER, 1), 0)
        self.client.sendall(frame_payload(echo))
        self.assertFalse(any(isinstance(event, TextReceived) for event in events_until(self.events, Closed)))


@mock.patch("secure_p2p.peer.SERVER_HANDSHAKE_SECONDS", 1.0)
class SlowStrangerTest(unittest.TestCase):
    """Someone without the password holds the server's one place."""

    def check_a_real_client_gets_in(self, stranger_sends):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports)
        server_events.get(timeout=EVENT_TIMEOUT_SECONDS)
        with socket.create_connection((find_local_ip(), ports[0])) as stranger:
            is_done = threading.Event()
            trickle = threading.Thread(target=self.trickle, args=(stranger, stranger_sends, is_done))
            trickle.start()
            client, events = start_peer(self, Role.CLIENT, ports, server_ip=find_local_ip())
            wait_for(events, Connected)
            self.assertIn("took too long", server_events.get(timeout=EVENT_TIMEOUT_SECONDS).text)
            is_done.set()
            trickle.join()
        self.assertTrue(client.is_connected)

    def trickle(self, stranger, stranger_sends, is_done):
        if stranger_sends:
            stranger.sendall(MAX_FRAME_BYTES.to_bytes(FRAME_LENGTH_BYTES, "big"))
        while stranger_sends and not is_done.wait(0.2):
            try:
                stranger.sendall(b"\0")
            except OSError:
                return

    def test_a_silent_one_is_dropped(self):
        self.check_a_real_client_gets_in(stranger_sends=False)

    def test_one_that_trickles_bytes_is_dropped(self):
        self.check_a_real_client_gets_in(stranger_sends=True)


class LostConnectionTest(unittest.TestCase):
    def test_a_connection_that_goes_silent_is_reported(self):
        with mock.patch("secure_p2p.peer.SILENCE_LIMIT_SECONDS", 1.0):
            hostile = HostileClientTest()
            hostile.setUp()
            self.addCleanup(hostile.doCleanups)
            hostile.complete_handshake()
            seen = events_until(hostile.events, Closed)
        self.assertTrue(any(isinstance(event, Connected) for event in seen))
        self.assertIn("Nothing arrived for 1 seconds", seen[-2].text)

    def test_a_connection_that_drops_without_a_goodbye_is_reported(self):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports)
        client, _ = start_peer(self, Role.CLIENT, ports)
        wait_for(server_events, Connected)
        client.close()
        self.assertIn(StatusChanged("Disconnected. The connection was lost."), events_until(server_events, Closed))

    def test_heartbeats_keep_a_quiet_chat_open(self):
        with (
            mock.patch("secure_p2p.peer.HEARTBEAT_INTERVAL_SECONDS", 0.1),
            mock.patch("secure_p2p.peer.SILENCE_LIMIT_SECONDS", 1.0),
        ):
            ports = find_free_ports()
            server, server_events = start_peer(self, Role.SERVER, ports)
            client, client_events = start_peer(self, Role.CLIENT, ports)
            wait_for(server_events, Connected)
            wait_for(client_events, Connected)
            time.sleep(2.5)
            self.assertTrue(server.is_connected and client.is_connected)
            self.assertTrue(server_events.empty() and client_events.empty())
            client.send_text("still here")
            self.assertEqual(wait_for(server_events, TextReceived).body, "still here")


class AddressTest(unittest.TestCase):
    def test_a_typed_ip_connects_without_discovery(self):
        tcp_port = find_free_port(socket.SOCK_STREAM)
        start_peer(self, Role.SERVER, (tcp_port, find_free_port(socket.SOCK_DGRAM)))
        client, events = start_peer(
            self, Role.CLIENT, (tcp_port, find_free_port(socket.SOCK_DGRAM)), server_ip=find_local_ip()
        )
        wait_for(events, Connected)
        self.assertTrue(client.is_connected)

    def test_discovery_finds_a_server_on_another_port(self):
        server_port, discovery_port = find_free_ports()
        start_peer(self, Role.SERVER, (server_port, discovery_port))
        client, events = start_peer(self, Role.CLIENT, (find_free_port(socket.SOCK_STREAM), discovery_port))
        wait_for(events, Connected)
        self.assertTrue(client.is_connected)


if __name__ == "__main__":
    unittest.main()
