import queue
import socket
import threading
import unittest

from secure_p2p.cipher import KeyLength, SessionCipher
from secure_p2p.peer import (
    HELLO,
    REKEY_EVERY_FRAMES,
    AttachmentReceived,
    CiphertextShown,
    Closed,
    Connected,
    FrameTooLargeError,
    NotConnectedError,
    Peer,
    Role,
    StatusChanged,
    TextReceived,
    _associated_data,
    find_local_ip,
    parse_announcement,
)
from secure_p2p.protocol import (
    CHUNK_SIZE,
    FRAME_LENGTH_BYTES,
    MAX_FRAME_BYTES,
    Attachment,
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

    def test_ciphertext_is_shown_on_both_sides(self):
        self.client.send_text("secret")
        sent = wait_for(self.client_events, CiphertextShown)
        received = wait_for(self.server_events, CiphertextShown)
        self.assertEqual(sent, received)
        self.assertNotIn(b"secret", sent.payload)
        self.assertEqual((sent.sender, sent.sequence, sent.generation), (Role.CLIENT, 1, 0))
        self.assertEqual(sent.iv, sent.payload[: len(sent.iv)])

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
        for events, sender in ((self.server_events, Role.CLIENT), (self.client_events, Role.SERVER)):
            bodies, generations = [], set()
            while len(bodies) < count:
                event = events.get(timeout=EVENT_TIMEOUT_SECONDS)
                if isinstance(event, TextReceived):
                    bodies.append(event.body)
                elif isinstance(event, CiphertextShown) and event.sender is sender:
                    generations.add(event.generation)
            self.assertEqual(bodies, [f"{index}" for index in range(count)])
            self.assertEqual(generations, set(range(count // REKEY_EVERY_FRAMES + 1)))

    def test_file_and_voice_arrive_whole(self):
        photo = Attachment("photo.png", bytes(range(256)) * (CHUNK_SIZE // 64))
        voice = Attachment.voice(b"RIFF" + bytes(1000))
        self.server.send_attachment(photo)
        self.server.send_attachment(voice)
        self.assertEqual(wait_for(self.client_events, AttachmentReceived).attachment, photo)
        self.assertEqual(wait_for(self.client_events, AttachmentReceived).attachment, voice)

    def test_disconnect_notifies_the_other_side(self):
        self.client.close(should_notify_peer=True)
        self.assertIn(StatusChanged("[*] You have been disconnected."), events_until(self.server_events, Closed))
        self.assertFalse(self.server.is_connected)
        with self.assertRaises(NotConnectedError):
            self.server.send_text("anyone there?")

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
            Role.SERVER: "[*] Server active on",
            Role.CLIENT: "[*] Searching for server on local network...",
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
        _, server_events = start_peer(self, Role.SERVER, ports)
        client, client_events = start_peer(self, Role.CLIENT, ports, password="wrong guess")
        for events, expected in (
            (server_events, "[!] Disconnected. Error: the other side typed a different password"),
            (client_events, "[!] Disconnected. Error: the other side hung up, so the passwords probably don't match"),
        ):
            seen = events_until(events, Closed)
            self.assertNotIn(Connected(), seen)
            self.assertIn(StatusChanged(expected), seen)
        with self.assertRaises(NotConnectedError):
            client.send_text("anyone there?")

    def test_the_client_follows_the_servers_key_length(self):
        ports = find_free_ports()
        _, server_events = start_peer(self, Role.SERVER, ports, key_length=KeyLength.TRIPLE_DES_56)
        client, client_events = start_peer(self, Role.CLIENT, ports, key_length=KeyLength.AES_128)
        self.assertIn(StatusChanged("[*] The server chose 56-bit."), events_until(client_events, Connected))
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
        self.client.sendall(frame_payload(cipher.encrypt(HELLO, _associated_data(Role.CLIENT, 0), 0)))
        server_hello = reader.read(int.from_bytes(reader.read(FRAME_LENGTH_BYTES), "big"))
        self.assertEqual(cipher.decrypt(server_hello, _associated_data(Role.SERVER, 0), 0), HELLO)
        return cipher

    def test_a_frame_over_the_limit_closes_the_connection(self):
        self.client.sendall((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
        statuses = [event.text for event in events_until(self.events, Closed) if isinstance(event, StatusChanged)]
        self.assertTrue(any("over the" in status for status in statuses), statuses)

    def test_a_replayed_frame_closes_the_connection(self):
        cipher = self.complete_handshake()
        frame = frame_payload(cipher.encrypt(encode_message(Text("once")), _associated_data(Role.CLIENT, 1), 0))
        self.client.sendall(frame + frame)
        seen = events_until(self.events, Closed)
        self.assertEqual([event for event in seen if isinstance(event, TextReceived)], [TextReceived("once")])
        self.assertIn(StatusChanged("[!] Disconnected. Error: frame failed its integrity check"), seen)

    def test_a_reflected_frame_closes_the_connection(self):
        cipher = self.complete_handshake()
        echo = cipher.encrypt(encode_message(Text("echo")), _associated_data(Role.SERVER, 1), 0)
        self.client.sendall(frame_payload(echo))
        self.assertNotIn(TextReceived("echo"), events_until(self.events, Closed))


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

    def test_parses_only_ip_and_port_announcements(self):
        self.assertEqual(parse_announcement(b"192.168.1.20:5000"), ("192.168.1.20", 5000))
        for junk in (
            b"192.168.1.20",
            b":5000",
            b"host:5000",
            b"10.0.0.1:port",
            b"10.0.0.1:0",
            b"10.0.0.1:70000",
            "10.0.0.1:²".encode(),
            b"\xff\xfe:12",
        ):
            with self.subTest(junk=junk):
                self.assertIsNone(parse_announcement(junk))


if __name__ == "__main__":
    unittest.main()
