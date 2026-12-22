import os
from enum import IntEnum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from secure_p2p.protocol import BYTE_ORDER, KEY_LENGTH_BYTES

PBKDF2_ITERATIONS = 600_000
MASTER_KEY_BYTES = 32
ENCRYPTION_KEY_LABEL = b"secure-p2p encryption key"
MAC_KEY_BYTES = 32
MAC_KEY_LABEL = b"secure-p2p mac key"
TAG_BYTES = 32
ASSOCIATED_DATA_LENGTH_BYTES = 2
GENERATION_BYTES = 4
TRIPLE_DES_SUBKEY_BYTES = 8
BITS_PER_BYTE = 8


class KeyLength(IntEnum):
    TRIPLE_DES_56 = 56
    AES_128 = 128
    AES_256 = 256


def _make_triple_des(key: bytes) -> TripleDES:
    # Two-key TripleDES (K1, K2, K1), spelled out as 24 bytes because 16-byte keys are deprecated.
    return TripleDES(key + key[:TRIPLE_DES_SUBKEY_BYTES])


# Each algorithm with the number of key bytes it takes.
_ALGORITHM_BY_KEY_LENGTH = {
    KeyLength.TRIPLE_DES_56: (_make_triple_des, 16),
    KeyLength.AES_128: (algorithms.AES, 16),
    KeyLength.AES_256: (algorithms.AES, 32),
}


class SessionCipher:
    """Each payload is a fresh CBC IV, the PKCS7-padded ciphertext, then an HMAC-SHA256 tag over both.

    The tag also covers associated data that isn't sent, so a payload only decrypts in the context it was made for.
    """

    def __init__(self, key_length: KeyLength, password: str, salt: bytes, session_id: bytes):
        self._master_key = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=MASTER_KEY_BYTES, salt=salt, iterations=PBKDF2_ITERATIONS
        ).derive(password.encode())
        # With the key length in the label, a setup frame edited to downgrade it gives the two sides different keys.
        self._context = session_id + key_length.to_bytes(KEY_LENGTH_BYTES, BYTE_ORDER)
        self._make_algorithm, self._key_bytes = _ALGORITHM_BY_KEY_LENGTH[key_length]
        self._iv_bytes = self._keys(0)[0].block_size // BITS_PER_BYTE

    def encrypt(self, plaintext: bytes, associated_data: bytes, generation: int) -> bytes:
        algorithm, mac_key = self._keys(generation)
        iv = os.urandom(self._iv_bytes)
        padder = padding.PKCS7(algorithm.block_size).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(algorithm, modes.CBC(iv)).encryptor()
        sealed = iv + encryptor.update(padded) + encryptor.finalize()
        return sealed + _tag(mac_key, associated_data, sealed).finalize()

    def decrypt(self, payload: bytes, associated_data: bytes, generation: int) -> bytes:
        algorithm, mac_key = self._keys(generation)
        sealed, tag = payload[:-TAG_BYTES], payload[-TAG_BYTES:]
        try:
            _tag(mac_key, associated_data, sealed).verify(tag)
        except InvalidSignature as error:
            raise ValueError("A message failed its integrity check.") from error
        iv, ciphertext = sealed[: self._iv_bytes], sealed[self._iv_bytes :]
        decryptor = Cipher(algorithm, modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithm.block_size).unpadder()
        return unpadder.update(padded) + unpadder.finalize()

    def _keys(self, generation: int) -> tuple[algorithms.AES | TripleDES, bytes]:
        # HKDF costs microseconds, so each frame derives its generation's keys instead of caching them.
        context = self._context + generation.to_bytes(GENERATION_BYTES, BYTE_ORDER)
        key = _expand(self._master_key, ENCRYPTION_KEY_LABEL + context, self._key_bytes)
        mac_key = _expand(self._master_key, MAC_KEY_LABEL + context, MAC_KEY_BYTES)
        return self._make_algorithm(key), mac_key


def _tag(mac_key: bytes, associated_data: bytes, sealed: bytes) -> hmac.HMAC:
    tag = hmac.HMAC(mac_key, hashes.SHA256())
    # The length prefix keeps the boundary between associated data and payload unambiguous.
    tag.update(len(associated_data).to_bytes(ASSOCIATED_DATA_LENGTH_BYTES, BYTE_ORDER) + associated_data + sealed)
    return tag


def _expand(master_key: bytes, label: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=label).derive(master_key)
