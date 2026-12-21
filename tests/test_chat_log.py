import unittest
from io import BytesIO

from PIL import Image

from secure_p2p.chat_log import THUMBNAIL_SIZE, load_thumbnail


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


if __name__ == "__main__":
    unittest.main()
