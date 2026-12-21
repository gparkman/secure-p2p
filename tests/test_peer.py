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


class PeerSessionTest(unittest.TestCase):
    """A real server and client on this machine, found through the UDP broadcast."""

    def setUp(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        self.server_events, self.client_events = queue.Queue(), queue.Queue()
        self.server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, self.server_events.put, tcp_port, discovery_port)
        self.client = Peer(Role.CLIENT, KeyLength.AES_128, PASSWORD, self.client_events.put, tcp_port, discovery_port)
        self.server.start()
        self.client.start()
        self.wait_for(self.server_events, Connected)
        self.wait_for(self.client_events, Connected)

    def tearDown(self):
        self.client.close()
        self.server.close()

    def wait_for(self, events, event_type):
        while True:
            event = events.get(timeout=EVENT_TIMEOUT_SECONDS)
            if isinstance(event, event_type):
                return event

    def test_both_sides_connect(self):
        self.assertTrue(self.server.is_connected)
        self.assertTrue(self.client.is_connected)

    def test_text_reaches_the_other_side_both_ways(self):
        self.client.send_text("hello server")
        self.assertEqual(self.wait_for(self.server_events, TextReceived).body, "hello server")
        self.server.send_text("hello client ✓")
        self.assertEqual(self.wait_for(self.client_events, TextReceived).body, "hello client ✓")

    def test_ciphertext_is_shown_on_both_sides(self):
        self.client.send_text("secret")
        sent = self.wait_for(self.client_events, CiphertextShown).payload
        received = self.wait_for(self.server_events, CiphertextShown).payload
        self.assertEqual(sent, received)
        self.assertNotIn(b"secret", sent)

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
        photo = Attachment("photo.png", bytes(range(256)) * (CHUNK_SIZE // 64))
        voice = Attachment.voice(b"RIFF" + bytes(1000))
        self.server.send_attachment(photo)
        self.server.send_attachment(voice)
        self.assertEqual(self.wait_for(self.client_events, AttachmentReceived).attachment, photo)
        self.assertEqual(self.wait_for(self.client_events, AttachmentReceived).attachment, voice)

    def test_disconnect_notifies_the_other_side(self):
        self.client.close(should_notify_peer=True)
        status = self.wait_for(self.server_events, StatusChanged)
        while status.text != "[*] You have been disconnected.":
            status = self.wait_for(self.server_events, StatusChanged)
        self.wait_for(self.server_events, Closed)
        self.assertFalse(self.server.is_connected)
        with self.assertRaises(NotConnectedError):
            self.server.send_text("anyone there?")


class PeerRestartTest(unittest.TestCase):
    """Pressing Start again replaces the session, so its ports must be free right away."""

    def test_a_new_session_can_reuse_the_ports_at_once(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        expected_first_status = {
            Role.SERVER: "[*] Server active on",
            Role.CLIENT: "[*] Searching for server on local network...",
        }
        for role, expected in expected_first_status.items():
            with self.subTest(role=role):
                first_events, second_events = queue.Queue(), queue.Queue()
                first = Peer(role, KeyLength.AES_128, PASSWORD, first_events.put, tcp_port, discovery_port)
                first.start()
                first_events.get(timeout=EVENT_TIMEOUT_SECONDS)
                first.close()
                second = Peer(role, KeyLength.AES_128, PASSWORD, second_events.put, tcp_port, discovery_port)
                second.start()
                statuses = [second_events.get(timeout=EVENT_TIMEOUT_SECONDS).text]
                if role is Role.CLIENT:
                    try:
                        statuses.append(second_events.get(timeout=0.5).text)
                    except queue.Empty:
                        pass
                second.close()
                self.assertTrue(statuses[0].startswith(expected), statuses)
                self.assertFalse(any("Address already in use" in status for status in statuses), statuses)


class OversizedFrameTest(unittest.TestCase):
    def test_a_frame_over_the_limit_closes_the_connection(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        events = queue.Queue()
        server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, events.put, tcp_port, discovery_port)
        server.start()
        self.addCleanup(server.close)
        events.get(timeout=EVENT_TIMEOUT_SECONDS)
        with socket.create_connection((find_local_ip(), tcp_port)) as attacker:
            attacker.sendall((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
            statuses = []
            while not isinstance(event := events.get(timeout=EVENT_TIMEOUT_SECONDS), Closed):
                if isinstance(event, StatusChanged):
                    statuses.append(event.text)
        self.assertTrue(any("over the" in status for status in statuses), statuses)


class WrongPasswordTest(unittest.TestCase):
    def test_a_wrong_password_fails_before_the_chat_opens(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        server_events, client_events = queue.Queue(), queue.Queue()
        server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, server_events.put, tcp_port, discovery_port)
        client = Peer(Role.CLIENT, KeyLength.AES_128, "wrong guess", client_events.put, tcp_port, discovery_port)
        for peer in (server, client):
            peer.start()
            self.addCleanup(peer.close)
        for events, expected in (
            (server_events, "[!] Disconnected. Error: the other side typed a different password"),
            (client_events, "[!] Disconnected. Error: the other side hung up, so the passwords probably don't match"),
        ):
            seen = []
            while not isinstance(event := events.get(timeout=EVENT_TIMEOUT_SECONDS), Closed):
                seen.append(event)
            self.assertNotIn(Connected(), seen)
            self.assertIn(StatusChanged(expected), seen)
        with self.assertRaises(NotConnectedError):
            client.send_text("anyone there?")


class TooLongTextTest(unittest.TestCase):
    def test_a_text_too_long_for_one_frame_is_refused_and_the_chat_goes_on(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        server_events, client_events = queue.Queue(), queue.Queue()
        server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, server_events.put, tcp_port, discovery_port)
        client = Peer(Role.CLIENT, KeyLength.AES_128, PASSWORD, client_events.put, tcp_port, discovery_port)
        for peer in (server, client):
            peer.start()
            self.addCleanup(peer.close)
        while not isinstance(client_events.get(timeout=EVENT_TIMEOUT_SECONDS), Connected):
            pass
        with self.assertRaises(FrameTooLargeError):
            client.send_text("x" * MAX_FRAME_BYTES)
        client.send_text("short")
        while not isinstance(event := server_events.get(timeout=EVENT_TIMEOUT_SECONDS), TextReceived):
            pass
        self.assertEqual(event.body, "short")


class KeyLengthTest(unittest.TestCase):
    def test_the_client_follows_the_servers_key_length(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        server_events, client_events = queue.Queue(), queue.Queue()
        server = Peer(Role.SERVER, KeyLength.TRIPLE_DES_56, PASSWORD, server_events.put, tcp_port, discovery_port)
        client = Peer(Role.CLIENT, KeyLength.AES_128, PASSWORD, client_events.put, tcp_port, discovery_port)
        for peer in (server, client):
            peer.start()
            self.addCleanup(peer.close)
        statuses = []
        while not isinstance(event := client_events.get(timeout=EVENT_TIMEOUT_SECONDS), Connected):
            statuses.append(event)
        self.assertIn(StatusChanged("[*] The server chose 56-bit."), statuses)
        client.send_text("same cipher")
        while not isinstance(event := server_events.get(timeout=EVENT_TIMEOUT_SECONDS), TextReceived):
            pass
        self.assertEqual(event.body, "same cipher")


class ForgedFrameTest(unittest.TestCase):
    """A hand-made client that knows the password but sends frames out of place."""

    def connect_raw_client(self):
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        events = queue.Queue()
        server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, events.put, tcp_port, discovery_port)
        server.start()
        self.addCleanup(server.close)
        events.get(timeout=EVENT_TIMEOUT_SECONDS)
        client = socket.create_connection((find_local_ip(), tcp_port))
        self.addCleanup(client.close)
        reader = client.makefile("rb")
        self.addCleanup(reader.close)
        setup = decode_setup(reader.read(int.from_bytes(reader.read(FRAME_LENGTH_BYTES), "big")))
        cipher = SessionCipher(KeyLength(setup.key_length), PASSWORD, setup.salt, setup.session_id)
        client.sendall(frame_payload(cipher.encrypt(HELLO, _associated_data(Role.CLIENT, 0), 0)))
        server_hello = reader.read(int.from_bytes(reader.read(FRAME_LENGTH_BYTES), "big"))
        self.assertEqual(cipher.decrypt(server_hello, _associated_data(Role.SERVER, 0), 0), HELLO)
        return events, client, cipher

    def drain_until_closed(self, events):
        seen = []
        while not isinstance(event := events.get(timeout=EVENT_TIMEOUT_SECONDS), Closed):
            seen.append(event)
        return seen

    def test_a_replayed_frame_closes_the_connection(self):
        events, client, cipher = self.connect_raw_client()
        frame = frame_payload(cipher.encrypt(encode_message(Text("once")), _associated_data(Role.CLIENT, 1), 0))
        client.sendall(frame + frame)
        seen = self.drain_until_closed(events)
        self.assertEqual([event for event in seen if isinstance(event, TextReceived)], [TextReceived("once")])
        self.assertIn(StatusChanged("[!] Disconnected. Error: frame failed its integrity check"), seen)

    def test_frame_24_uses_the_next_key(self):
        events, client, cipher = self.connect_raw_client()
        for sequence in range(1, REKEY_EVERY_FRAMES + 1):
            payload = encode_message(Text(f"{sequence}"))
            generation = int(sequence == REKEY_EVERY_FRAMES)
            client.sendall(frame_payload(cipher.encrypt(payload, _associated_data(Role.CLIENT, sequence), generation)))
        client.shutdown(socket.SHUT_WR)
        bodies = [event.body for event in self.drain_until_closed(events) if isinstance(event, TextReceived)]
        self.assertEqual(bodies, [f"{sequence}" for sequence in range(1, REKEY_EVERY_FRAMES + 1)])

    def test_a_reflected_frame_closes_the_connection(self):
        events, client, cipher = self.connect_raw_client()
        client.sendall(frame_payload(cipher.encrypt(encode_message(Text("echo")), _associated_data(Role.SERVER, 1), 0)))
        seen = self.drain_until_closed(events)
        self.assertNotIn(TextReceived("echo"), seen)


class AddressTest(unittest.TestCase):
    def connect(self, server_port, client_port, server_discovery, client_discovery, server_ip=None):
        server_events, client_events = queue.Queue(), queue.Queue()
        server = Peer(Role.SERVER, KeyLength.AES_128, PASSWORD, server_events.put, server_port, server_discovery)
        client = Peer(
            Role.CLIENT, KeyLength.AES_128, PASSWORD, client_events.put, client_port, client_discovery, server_ip
        )
        for peer in (server, client):
            peer.start()
            self.addCleanup(peer.close)
        while not isinstance(client_events.get(timeout=EVENT_TIMEOUT_SECONDS), Connected):
            pass
        self.assertTrue(client.is_connected)

    def test_a_typed_ip_connects_without_discovery(self):
        tcp_port = find_free_port(socket.SOCK_STREAM)
        server_discovery, client_discovery = find_free_port(socket.SOCK_DGRAM), find_free_port(socket.SOCK_DGRAM)
        self.connect(tcp_port, tcp_port, server_discovery, client_discovery, server_ip=find_local_ip())

    def test_discovery_finds_a_server_on_another_port(self):
        server_port, unused_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_STREAM)
        discovery_port = find_free_port(socket.SOCK_DGRAM)
        self.connect(server_port, unused_port, discovery_port, discovery_port)

    def test_parses_only_ip_and_port_announcements(self):
        self.assertEqual(parse_announcement(b"192.168.1.20:5000"), ("192.168.1.20", 5000))
        for junk in (
            b"192.168.1.20",
            b":5000",
            b"host:5000",
            b"10.0.0.1:port",
            b"10.0.0.1:0",
            b"10.0.0.1:70000",
            b"\xff\xfe:12",
        ):
            with self.subTest(junk=junk):
                self.assertIsNone(parse_announcement(junk))


if __name__ == "__main__":
    unittest.main()
