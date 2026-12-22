import unittest

from secure_p2p.protocol import (
    CHUNK_SIZE,
    Attachment,
    AttachmentAssembler,
    Chunk,
    Disconnect,
    Heartbeat,
    MalformedMessageError,
    SessionSetup,
    Text,
    TransferStart,
    decode_message,
    decode_setup,
    encode_message,
    encode_setup,
    frame_payload,
    is_shown_as_ciphertext,
    split_attachment,
)


class WireLayoutTest(unittest.TestCase):
    """The byte layouts written out by hand."""

    def test_text(self):
        self.assertEqual(encode_message(Text("héllo")), b"\x00" + "héllo".encode())

    def test_file_header(self):
        expected = b"\x01" + b"\x00" + b"\x00\x07" + b"cat.png" + (1234).to_bytes(8, "big")
        self.assertEqual(encode_message(TransferStart("cat.png", 1234, is_voice=False)), expected)

    def test_caption_follows_the_file_size(self):
        expected = b"\x01" + b"\x00" + b"\x00\x07" + b"cat.png" + (5).to_bytes(8, "big") + "olé".encode()
        self.assertEqual(encode_message(TransferStart("cat.png", 5, is_voice=False, caption="olé")), expected)

    def test_voice_header(self):
        expected = b"\x01" + b"\x01" + b"\x00\x11" + b"voice_message.wav" + (99).to_bytes(8, "big")
        self.assertEqual(encode_message(TransferStart("voice_message.wav", 99, is_voice=True)), expected)

    def test_chunk_disconnect_and_heartbeat(self):
        self.assertEqual(encode_message(Chunk(b"abc")), b"\x02abc")
        self.assertEqual(encode_message(Disconnect()), b"\x03")
        self.assertEqual(encode_message(Heartbeat()), b"\x04")

    def test_frame_prefixes_a_four_byte_length(self):
        self.assertEqual(frame_payload(b"abcde"), b"\x00\x00\x00\x05abcde")


class DecodeTest(unittest.TestCase):
    def test_round_trips_every_message(self):
        messages = [
            Text("hello there"),
            Text(""),
            TransferStart("report final.pdf", 70_000, is_voice=False),
            TransferStart("voice_message.wav", 12, is_voice=True),
            TransferStart("cat.png", 5, is_voice=False, caption="look\nat this ✓"),
            TransferStart("voice_message.wav", 12, is_voice=True, caption="listen"),
            Chunk(b"\x00\xff" * 10),
            Disconnect(),
            Heartbeat(),
        ]
        for message in messages:
            with self.subTest(message=message):
                self.assertEqual(decode_message(encode_message(message)), message)

    def test_rejects_unknown_and_empty_messages(self):
        for plaintext in (b"", b"\x09junk", b"\x01", b"\x01\x00\x00"):
            with self.subTest(plaintext=plaintext), self.assertRaises(MalformedMessageError):
                decode_message(plaintext)


class AttachmentTransferTest(unittest.TestCase):
    def reassemble(self, attachment):
        assembler = AttachmentAssembler()
        finished = []
        for message in split_attachment(attachment):
            if isinstance(message, TransferStart):
                result = assembler.start(message)
            else:
                result = assembler.add_chunk(message)
            if result is not None:
                finished.append(result)
        return finished

    def test_splits_into_header_then_full_chunks(self):
        content = bytes(CHUNK_SIZE * 2 + 5)
        messages = list(split_attachment(Attachment("big.bin", content)))
        self.assertEqual(messages[0], TransferStart("big.bin", len(content), is_voice=False))
        self.assertEqual([len(m.content) for m in messages[1:]], [CHUNK_SIZE, CHUNK_SIZE, 5])

    def test_reassembles_files_and_voice_clips(self):
        for attachment in (
            Attachment("photo.jpg", bytes(range(256)) * 600),
            Attachment.voice(b"RIFF" + bytes(CHUNK_SIZE)),
            Attachment("empty.txt", b""),
        ):
            with self.subTest(name=attachment.name, size=len(attachment.content)):
                self.assertEqual(self.reassemble(attachment), [attachment])

    def test_ignores_chunks_without_a_header(self):
        self.assertIsNone(AttachmentAssembler().add_chunk(Chunk(b"stray")))

    def test_only_text_and_headers_show_as_ciphertext(self):
        self.assertTrue(is_shown_as_ciphertext(Text("hi")))
        self.assertTrue(is_shown_as_ciphertext(TransferStart("a", 1, is_voice=False)))
        self.assertFalse(is_shown_as_ciphertext(Chunk(b"x")))
        self.assertFalse(is_shown_as_ciphertext(Disconnect()))


class SessionSetupTest(unittest.TestCase):
    def test_layout_is_salt_then_session_id_then_key_length(self):
        setup = SessionSetup(b"s" * 16, b"i" * 16, 128)
        self.assertEqual(encode_setup(setup), b"s" * 16 + b"i" * 16 + b"\x00\x80")
        self.assertEqual(decode_setup(encode_setup(setup)), setup)

    def test_rejects_a_setup_of_the_wrong_size(self):
        with self.assertRaises(MalformedMessageError):
            decode_setup(b"short")


if __name__ == "__main__":
    unittest.main()
