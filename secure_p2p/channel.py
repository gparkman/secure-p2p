"""One encrypted connection. Nothing here knows about threads, events or the window."""

import os
import socket
import threading
import time

from secure_p2p.cipher import KeyLength, SessionCipher
from secure_p2p.protocol import (
    BYTE_ORDER,
    FRAME_LENGTH_BYTES,
    MAX_FRAME_BYTES,
    SALT_BYTES,
    SESSION_ID_BYTES,
    TEXT_ENCODING,
    Role,
    SessionSetup,
    decode_setup,
    encode_setup,
    frame_payload,
)

SEQUENCE_BYTES = 8
REKEY_EVERY_FRAMES = 24
HELLO = b"secure-p2p hello"


class SecureChannel:
    """Counts the frames in each direction, which gives every frame its sequence number and key generation."""

    def __init__(self, connection: socket.socket, role: Role, key_length: KeyLength, cipher: SessionCipher):
        self.key_length = key_length
        self._connection = connection
        self._role = role
        self._cipher = cipher
        self._sent_count = 0
        self._received_count = 0
        self._send_lock = threading.Lock()

    @classmethod
    def agree(
        cls, connection: socket.socket, role: Role, key_length: KeyLength, password: str, deadline: float
    ) -> "SecureChannel":
        """The server picks the salt, session id and key length. The client follows them."""
        if role is Role.SERVER:
            setup = SessionSetup(os.urandom(SALT_BYTES), os.urandom(SESSION_ID_BYTES), key_length)
            connection.sendall(frame_payload(encode_setup(setup)))
        else:
            payload = _read_frame(connection, deadline)
            if payload is None:
                raise ConnectionError("the server closed before sending its setup")
            setup = decode_setup(payload)
        agreed = KeyLength(setup.key_length)
        return cls(connection, role, agreed, SessionCipher(agreed, password, setup.salt, setup.session_id))

    def confirm_password(self, deadline: float) -> None:
        """Each side proves it holds the key by sealing a hello the other can open, before any chat is allowed."""
        if self._role is Role.CLIENT:
            self.send(HELLO)
        payload = _read_frame(self._connection, deadline)
        if payload is None:
            raise ConnectionError("the other side hung up, so the passwords probably don't match")
        try:
            is_hello = self._open(payload) == HELLO
        except ValueError:
            is_hello = False
        if not is_hello:
            raise ValueError("the other side typed a different password")
        if self._role is Role.SERVER:
            self.send(HELLO)

    def send(self, plaintext: bytes) -> bytes:
        """Returns the encrypted payload that crossed the network."""
        with self._send_lock:
            sequence = self._sent_count
            payload = self._cipher.encrypt(
                plaintext, associated_data(self._role, sequence), sequence // REKEY_EVERY_FRAMES
            )
            frame = frame_payload(payload)
            self._sent_count += 1
            try:
                self._connection.sendall(frame)
            except OSError:
                hang_up(self._connection)  # Part of the frame may be out, so nothing sent after it could be read.
                raise
        return payload

    def receive(self) -> tuple[bytes, bytes] | None:
        """Returns the encrypted payload and its plaintext, or None once the other side has hung up."""
        payload = _read_frame(self._connection)
        return None if payload is None else (payload, self._open(payload))

    def _open(self, payload: bytes) -> bytes:
        sequence = self._received_count
        plaintext = self._cipher.decrypt(
            payload, associated_data(self._role.other, sequence), sequence // REKEY_EVERY_FRAMES
        )
        self._received_count += 1
        return plaintext


def associated_data(sender: Role, sequence: int) -> bytes:
    """Binds a frame to who sent it and where it sits in the stream, so a replayed or reflected frame fails its tag."""
    return sender.value.encode(TEXT_ENCODING) + sequence.to_bytes(SEQUENCE_BYTES, BYTE_ORDER)


def hang_up(connection: socket.socket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # Already shut down.


def _read_frame(connection: socket.socket, deadline: float | None = None) -> bytes | None:
    header = _read_exactly(connection, FRAME_LENGTH_BYTES, deadline)
    if header is None:
        return None
    size = int.from_bytes(header, BYTE_ORDER)
    if size > MAX_FRAME_BYTES:
        raise ValueError(f"frame of {size} bytes is over the {MAX_FRAME_BYTES} byte limit")
    return _read_exactly(connection, size, deadline)


def _read_exactly(connection: socket.socket, size: int, deadline: float | None) -> bytes | None:
    """The socket's own timeout restarts with every byte. The deadline doesn't, so a slow trickle can't outlast it."""
    received = bytearray()
    while len(received) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the time limit ran out")
            connection.settimeout(remaining)
        piece = connection.recv(size - len(received))
        if not piece:
            return None
        received.extend(piece)
    return bytes(received)
