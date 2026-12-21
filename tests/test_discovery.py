import unittest

from secure_p2p.discovery import parse_announcement


class AnnouncementTest(unittest.TestCase):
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
