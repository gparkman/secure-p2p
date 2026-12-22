import unittest

from secure_p2p.cipher import TAG_BYTES, KeyLength, SessionCipher
from secure_p2p.protocol import SALT_BYTES, SESSION_ID_BYTES

PASSWORD = "correct horse"
SALT = bytes(range(SALT_BYTES))
SESSION_ID = bytes(range(SESSION_ID_BYTES))
SECRET = b"secret message"
CONTEXT = b"client 0"
IV_BYTES = {KeyLength.TRIPLE_DES_56: 8, KeyLength.AES_128: 16, KeyLength.AES_256: 16}


def make_cipher(key_length, salt=SALT, session_id=SESSION_ID):
    return SessionCipher(key_length, PASSWORD, salt, session_id)


class SessionCipherTest(unittest.TestCase):
    def test_round_trips_text_and_binary(self):
        for key_length in KeyLength:
            cipher = make_cipher(key_length)
            for plaintext in (b"", b"hi", bytes(range(256)) * 300):
                with self.subTest(key_length=key_length, size=len(plaintext)):
                    self.assertEqual(cipher.decrypt(cipher.encrypt(plaintext, CONTEXT, 0), CONTEXT, 0), plaintext)

    def test_another_salt_session_or_key_length_cannot_read_the_payload(self):
        payload = make_cipher(KeyLength.AES_128).encrypt(SECRET, CONTEXT, 0)
        others = {
            "salt": make_cipher(KeyLength.AES_128, salt=bytes(SALT_BYTES)),
            "session": make_cipher(KeyLength.AES_128, session_id=bytes(SESSION_ID_BYTES)),
            "key length": make_cipher(KeyLength.TRIPLE_DES_56),
        }
        for difference, other in others.items():
            with self.subTest(difference), self.assertRaises(ValueError):
                other.decrypt(payload, CONTEXT, 0)

    def test_rejects_any_changed_byte(self):
        for key_length in KeyLength:
            cipher = make_cipher(key_length)
            payload = cipher.encrypt(SECRET, CONTEXT, 0)
            for index in (0, IV_BYTES[key_length], len(payload) - TAG_BYTES, len(payload) - 1):
                tampered = bytearray(payload)
                tampered[index] ^= 1
                with self.subTest(key_length=key_length, index=index), self.assertRaises(ValueError):
                    cipher.decrypt(bytes(tampered), CONTEXT, 0)

    def test_rejects_a_payload_made_for_another_context(self):
        cipher = make_cipher(KeyLength.AES_128)
        payload = cipher.encrypt(SECRET, CONTEXT, 0)
        for context in (b"client 1", b"server 0", b""):
            with self.subTest(context=context), self.assertRaises(ValueError):
                cipher.decrypt(payload, context, 0)

    def test_each_key_generation_needs_its_own_key(self):
        cipher = make_cipher(KeyLength.AES_128)
        payload = cipher.encrypt(SECRET, CONTEXT, 1)
        self.assertEqual(cipher.decrypt(payload, CONTEXT, 1), SECRET)
        for generation in (0, 2):
            with self.subTest(generation=generation), self.assertRaises(ValueError):
                cipher.decrypt(payload, CONTEXT, generation)

    def test_payload_starts_with_a_fresh_iv(self):
        for key_length in KeyLength:
            cipher = make_cipher(key_length)
            first, second = cipher.encrypt(b"same", CONTEXT, 0), cipher.encrypt(b"same", CONTEXT, 0)
            with self.subTest(key_length=key_length):
                self.assertNotEqual(first[: IV_BYTES[key_length]], second[: IV_BYTES[key_length]])
                self.assertEqual((len(first) - TAG_BYTES) % IV_BYTES[key_length], 0)


if __name__ == "__main__":
    unittest.main()
