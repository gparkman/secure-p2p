import queue
import socket
import unittest

from secure_p2p.cipher import KeyLength, SessionCipher
from secure_p2p.peer import (
    AttachmentReceived,
    CiphertextShown,
    Closed,
    Connected,
    NotConnectedError,
    Peer,
    Role,
    StatusChanged,
    TextReceived,
)
from secure_p2p.protocol import CHUNK_SIZE, Attachment

EVENT_TIMEOUT_SECONDS = 10


def find_free_port(kind: socket.SocketKind) -> int:
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("", 0))
        return probe.getsockname()[1]


class PeerSessionTest(unittest.TestCase):
    """A real server and client on this machine, found through the UDP broadcast."""

    def setUp(self):
        cipher = SessionCipher(KeyLength.AES_128)
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        self.server_events, self.client_events = queue.Queue(), queue.Queue()
        self.server = Peer(Role.SERVER, cipher, self.server_events.put, tcp_port, discovery_port)
        self.client = Peer(Role.CLIENT, cipher, self.client_events.put, tcp_port, discovery_port)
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
        cipher = SessionCipher(KeyLength.AES_128)
        tcp_port, discovery_port = find_free_port(socket.SOCK_STREAM), find_free_port(socket.SOCK_DGRAM)
        expected_first_status = {
            Role.SERVER: "[*] Server active on",
            Role.CLIENT: "[*] Searching for server on local network...",
        }
        for role, expected in expected_first_status.items():
            with self.subTest(role=role):
                first_events, second_events = queue.Queue(), queue.Queue()
                first = Peer(role, cipher, first_events.put, tcp_port, discovery_port)
                first.start()
                first_events.get(timeout=EVENT_TIMEOUT_SECONDS)
                first.close()
                second = Peer(role, cipher, second_events.put, tcp_port, discovery_port)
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


if __name__ == "__main__":
    unittest.main()
