import unittest

from secure_p2p.cipher import KeyLength, SessionCipher

ORIGINAL_APP_PLAINTEXT = b"\x00Hello from the original P2P app"

# Encrypted by an earlier version of crypto.py, so a change that breaks talking to it fails here.
ORIGINAL_APP_PAYLOADS = {
    KeyLength.TRIPLE_DES_56: (
        "e4d79a4ba32c60f4ad66f1583e6e8b21baf6c5702e65f752bf2ef052ea5268969cd12d0ffdee360f1d96d99706a9ad5a"
    ),
    KeyLength.AES_128: (
        "396723e745e089726baffa14b9c938704737efdcf11494bc49ba0781f9675d5f"
        "cf5704f853e4b1bcd1c3e5f1dd775c972d9587dfe6c82fa1129a776e8e77df67"
    ),
}

IV_BYTES = {KeyLength.TRIPLE_DES_56: 8, KeyLength.AES_128: 16}


class SessionCipherTest(unittest.TestCase):
    def test_round_trips_text_and_binary(self):
        for key_length in KeyLength:
            cipher = SessionCipher(key_length)
            for plaintext in (b"", b"hi", bytes(range(256)) * 300):
                with self.subTest(key_length=key_length, size=len(plaintext)):
                    self.assertEqual(cipher.decrypt(cipher.encrypt(plaintext)), plaintext)

    def test_decrypts_payloads_from_the_original_app(self):
        for key_length, payload_hex in ORIGINAL_APP_PAYLOADS.items():
            with self.subTest(key_length=key_length):
                decrypted = SessionCipher(key_length).decrypt(bytes.fromhex(payload_hex))
                self.assertEqual(decrypted, ORIGINAL_APP_PLAINTEXT)

    def test_payload_starts_with_a_fresh_iv(self):
        for key_length in KeyLength:
            cipher = SessionCipher(key_length)
            first, second = cipher.encrypt(b"same"), cipher.encrypt(b"same")
            with self.subTest(key_length=key_length):
                self.assertNotEqual(first[: IV_BYTES[key_length]], second[: IV_BYTES[key_length]])
                self.assertEqual(len(first) % IV_BYTES[key_length], 0)

    def test_key_lengths_cannot_read_each_other(self):
        payload = SessionCipher(KeyLength.AES_128).encrypt(b"secret message")
        with self.assertRaises(ValueError):
            SessionCipher(KeyLength.TRIPLE_DES_56).decrypt(payload)


if __name__ == "__main__":
    unittest.main()
