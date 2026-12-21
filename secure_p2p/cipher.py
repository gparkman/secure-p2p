import os
from enum import IntEnum

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SHARED_PASSWORD = "sharedpassword"
SALT = b"\x01" * 16
PBKDF2_ITERATIONS = 100_000
DERIVED_KEY_BYTES = 16
TRIPLE_DES_SUBKEY_BYTES = 8
BITS_PER_BYTE = 8


class KeyLength(IntEnum):
    TRIPLE_DES_56 = 56
    AES_128 = 128


def _make_triple_des(key: bytes) -> TripleDES:
    # Two-key TripleDES (K1, K2, K1), spelled out as 24 bytes because 16-byte keys are deprecated.
    return TripleDES(key + key[:TRIPLE_DES_SUBKEY_BYTES])


_ALGORITHM_BY_KEY_LENGTH = {
    KeyLength.TRIPLE_DES_56: _make_triple_des,
    KeyLength.AES_128: algorithms.AES,
}


class SessionCipher:
    """Each payload is a fresh CBC IV followed by the PKCS7-padded ciphertext."""

    def __init__(self, key_length: KeyLength, password: str = SHARED_PASSWORD, salt: bytes = SALT):
        key_derivation = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=DERIVED_KEY_BYTES,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        self._algorithm = _ALGORITHM_BY_KEY_LENGTH[key_length](key_derivation.derive(password.encode()))
        self._block_bytes = self._algorithm.block_size // BITS_PER_BYTE

    def encrypt(self, plaintext: bytes) -> bytes:
        iv = os.urandom(self._block_bytes)
        padder = padding.PKCS7(self._algorithm.block_size).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(self._algorithm, modes.CBC(iv)).encryptor()
        return iv + encryptor.update(padded) + encryptor.finalize()

    def decrypt(self, payload: bytes) -> bytes:
        iv, ciphertext = payload[: self._block_bytes], payload[self._block_bytes :]
        decryptor = Cipher(self._algorithm, modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(self._algorithm.block_size).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
