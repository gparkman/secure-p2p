import unittest
from io import BytesIO

from PIL import Image

from secure_p2p.chat_log import MAX_SHOWN_HEX_CHARS, THUMBNAIL_SIZE, describe_frame, load_thumbnail
from secure_p2p.peer import CiphertextShown, Role


def encode_png(width: int, height: int) -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (width, height), (0, 128, 128)).save(buffer, "PNG")
    return buffer.getvalue()


class LoadThumbnailTest(unittest.TestCase):
    def test_shrinks_an_image_to_fit_the_thumbnail(self):
        thumbnail = load_thumbnail(encode_png(300, 150))
        self.assertLessEqual(thumbnail.width, THUMBNAIL_SIZE[0])
        self.assertLessEqual(thumbnail.height, THUMBNAIL_SIZE[1])
        self.assertEqual(thumbnail.width, 2 * thumbnail.height)

    def test_returns_none_for_bytes_that_are_not_an_image(self):
        corrupt_files = {
            "truncated png header": b"\x89PNG\r\n\x1a\n\x00\x00\x00\x02IHDR" + bytes(6),
            "text named like an image": b"just some notes",
            "empty file": b"",
            "png cut short": encode_png(40, 40)[:60],
        }
        for description, image_bytes in corrupt_files.items():
            with self.subTest(description):
                self.assertIsNone(load_thumbnail(image_bytes))


class DescribeFrameTest(unittest.TestCase):
    def test_names_the_sender_sequence_key_and_iv_above_the_hex(self):
        frame = CiphertextShown(bytes([0xAB, 0xCD]), Role.SERVER, bytes([0x01, 0x02]), 25, 1)
        self.assertEqual(describe_frame(frame), "[server #25 | key 1 | IV 0102]\nabcd")

    def test_truncates_long_payloads(self):
        frame = CiphertextShown(bytes(MAX_SHOWN_HEX_CHARS), Role.CLIENT, bytes(16), 1, 0)
        self.assertIn(f"Truncated {MAX_SHOWN_HEX_CHARS} hex chars", describe_frame(frame))


if __name__ == "__main__":
    unittest.main()
