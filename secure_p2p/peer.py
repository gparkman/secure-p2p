"""One side of a session. `on_event` is called from background threads."""

import ipaddress
import os
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from secure_p2p.cipher import KeyLength, SessionCipher
from secure_p2p.protocol import (
    BYTE_ORDER,
    FRAME_LENGTH_BYTES,
    MAX_FRAME_BYTES,
    SALT_BYTES,
    SESSION_ID_BYTES,
    Attachment,
    AttachmentAssembler,
    Chunk,
    Disconnect,
    Message,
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

TCP_PORT = 5000
DISCOVERY_PORT = 5001
BROADCAST_ADDRESS = "255.255.255.255"
LOOPBACK_ADDRESS = "127.0.0.1"
# Connecting a UDP socket sends nothing. It only makes the OS pick the outgoing interface.
ROUTE_PROBE_ADDRESS = ("10.255.255.255", 1)
DISCOVERY_INTERVAL_SECONDS = 1.0
SOCKET_POLL_SECONDS = 1.0
DISCOVERY_DATAGRAM_BYTES = 1024
ADDRESS_ENCODING = "utf-8"
SEQUENCE_BYTES = 8
MAX_PORT = 65535
REKEY_EVERY_FRAMES = 24
HELLO = b"secure-p2p hello"


class Role(Enum):
    SERVER = "server"
    CLIENT = "client"


OTHER_ROLE = {Role.SERVER: Role.CLIENT, Role.CLIENT: Role.SERVER}


@dataclass(frozen=True)
class StatusChanged:
    text: str


@dataclass(frozen=True)
class Connected:
    pass


@dataclass(frozen=True)
class Closed:
    pass


@dataclass(frozen=True)
class CiphertextShown:
    payload: bytes
    sender: "Role"
    iv: bytes
    sequence: int
    generation: int


@dataclass(frozen=True)
class TextReceived:
    body: str


@dataclass(frozen=True)
class AttachmentReceived:
    attachment: Attachment


PeerEvent = StatusChanged | Connected | Closed | CiphertextShown | TextReceived | AttachmentReceived


class NotConnectedError(RuntimeError):
    pass


class FrameTooLargeError(ValueError):
    pass


def find_local_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(ROUTE_PROBE_ADDRESS)
            return probe.getsockname()[0]
        except OSError:
            return LOOPBACK_ADDRESS


class Peer:
    def __init__(
        self,
        role: Role,
        key_length: KeyLength,
        password: str,
        on_event: Callable[[PeerEvent], None],
        tcp_port: int = TCP_PORT,
        discovery_port: int = DISCOVERY_PORT,
        server_ip: str | None = None,
    ):
        self._role = role
        self._key_length = key_length
        self._password = password
        self._cipher: SessionCipher | None = None
        self._sent_count = 0
        self._received_count = 0
        self._on_event = on_event
        self._tcp_port = tcp_port
        self._discovery_port = discovery_port
        self._server_ip = server_ip
        self._stopped = threading.Event()
        self._connection: socket.socket | None = None
        # close() closes this under the lock, so a new session can bind the port as soon as close() returns.
        self._listener: socket.socket | None = None
        self._listener_lock = threading.Lock()
        self._frame_lock = threading.Lock()
        self._attachment_lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        return self._cipher is not None and not self._stopped.is_set()

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True).start()

    def send_text(self, body: str) -> None:
        self._send(Text(body))

    def send_attachment(self, attachment: Attachment) -> None:
        # One attachment at a time, so two transfers never interleave their chunks.
        with self._attachment_lock:
            for message in split_attachment(attachment):
                self._send(message)

    def close(self, should_notify_peer: bool = False) -> None:
        if should_notify_peer and self.is_connected:
            try:
                self._send(Disconnect())
            except (OSError, NotConnectedError):
                pass  # The peer is already gone, which is what closing wants anyway.
        self._stopped.set()
        with self._listener_lock:
            if self._listener is not None:
                self._listener.close()
        connection = self._connection
        if connection is not None:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # Already shut down by the other side.
            connection.close()

    def _run(self) -> None:
        try:
            self._connection = self._accept_client() if self._role is Role.SERVER else self._connect_to_server()
            if self._connection is not None and not self._stopped.is_set():
                cipher = self._agree_on_cipher(self._connection)
                self._confirm_key(self._connection, cipher)
                self._cipher = cipher
                self._on_event(Connected())
                self._receive_until_closed(self._connection)
        except (OSError, ValueError) as error:
            if not self._stopped.is_set():
                self._on_event(StatusChanged(self._describe_failure(error)))
        finally:
            self._stopped.set()
            if self._connection is not None:
                self._connection.close()
            self._on_event(Closed())

    def _describe_failure(self, error: Exception) -> str:
        if self._connection is not None:
            return f"[!] Disconnected. Error: {error}"
        if self._role is Role.SERVER:
            return f"[!] Server error: {error}"
        return f"[!] Connection failed: {error}"

    def _agree_on_cipher(self, connection: socket.socket) -> SessionCipher:
        if self._role is Role.SERVER:
            setup = SessionSetup(os.urandom(SALT_BYTES), os.urandom(SESSION_ID_BYTES), self._key_length)
            connection.sendall(frame_payload(encode_setup(setup)))
            key_length = self._key_length
        else:
            payload = _read_frame(connection)
            if payload is None:
                raise ConnectionError("the server closed before sending its setup")
            setup = decode_setup(payload)
            key_length = KeyLength(setup.key_length)
            self._on_event(StatusChanged(f"[*] The server chose {key_length.value}-bit."))
        return SessionCipher(key_length, self._password, setup.salt, setup.session_id)

    def _confirm_key(self, connection: socket.socket, cipher: SessionCipher) -> None:
        """Each side proves it holds the key by sealing a hello the other can open, before any chat is allowed."""
        if self._role is Role.CLIENT:
            connection.sendall(frame_payload(self._seal(cipher, HELLO)[0]))
        payload = _read_frame(connection)
        if payload is None:
            raise ConnectionError("the other side hung up, so the passwords probably don't match")
        try:
            is_hello = self._open(cipher, payload)[0] == HELLO
        except ValueError:
            is_hello = False
        if not is_hello:
            raise ValueError("the other side typed a different password")
        if self._role is Role.SERVER:
            connection.sendall(frame_payload(self._seal(cipher, HELLO)[0]))

    def _seal(self, cipher: SessionCipher, plaintext: bytes) -> tuple[bytes, CiphertextShown]:
        sequence = self._sent_count
        generation = sequence // REKEY_EVERY_FRAMES
        payload = cipher.encrypt(plaintext, _associated_data(self._role, sequence), generation)
        if len(payload) > MAX_FRAME_BYTES:
            raise FrameTooLargeError(f"that is {len(payload)} bytes encrypted, over the {MAX_FRAME_BYTES} byte limit")
        self._sent_count += 1
        return payload, CiphertextShown(payload, self._role, payload[: cipher.iv_bytes], sequence, generation)

    def _open(self, cipher: SessionCipher, payload: bytes) -> tuple[bytes, CiphertextShown]:
        sequence = self._received_count
        generation = sequence // REKEY_EVERY_FRAMES
        plaintext = cipher.decrypt(payload, _associated_data(OTHER_ROLE[self._role], sequence), generation)
        self._received_count += 1
        return plaintext, CiphertextShown(
            payload, OTHER_ROLE[self._role], payload[: cipher.iv_bytes], sequence, generation
        )

    def _accept_client(self) -> socket.socket | None:
        local_ip = find_local_ip()
        listener = self._hold_listener(lambda: socket.create_server((local_ip, self._tcp_port)))
        if listener is None:
            return None
        with listener:
            listener.settimeout(SOCKET_POLL_SECONDS)
            self._on_event(StatusChanged(f"[*] Server active on {local_ip}:{self._tcp_port}."))
            threading.Thread(target=self._broadcast_address, args=(local_ip,), daemon=True).start()
            while not self._stopped.is_set():
                try:
                    connection, address = listener.accept()
                except TimeoutError:
                    continue
                connection.settimeout(None)
                self._on_event(StatusChanged(f"[+] Client connected from {address[0]}!"))
                return connection
        return None

    def _broadcast_address(self, local_ip: str) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as broadcaster:
            broadcaster.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            while self._connection is None and not self._stopped.is_set():
                try:
                    announcement = f"{local_ip}:{self._tcp_port}".encode(ADDRESS_ENCODING)
                    broadcaster.sendto(announcement, (BROADCAST_ADDRESS, self._discovery_port))
                except OSError:
                    pass  # No broadcast-capable network yet. Keep trying until a client connects.
                self._stopped.wait(DISCOVERY_INTERVAL_SECONDS)

    def _connect_to_server(self) -> socket.socket | None:
        if self._server_ip:
            address = (self._server_ip, self._tcp_port)
            self._on_event(StatusChanged(f"[*] Connecting to {address[0]}:{address[1]}..."))
        else:
            address = self._discover_server()
            if address is None or self._stopped.is_set():
                return None
            self._on_event(StatusChanged(f"[+] Found server at {address[0]}:{address[1]}! Connecting..."))
        connection = socket.create_connection(address)
        self._on_event(StatusChanged("[+] Successfully connected to server!"))
        return connection

    def _discover_server(self) -> tuple[str, int] | None:
        self._on_event(StatusChanged("[*] Searching for server on local network..."))
        try:
            listener = self._hold_listener(self._bind_discovery_listener)
        except OSError as error:
            self._on_event(StatusChanged(f"[!] UDP Bind error: {error}"))
            return None
        if listener is None:
            return None
        with listener:
            listener.settimeout(SOCKET_POLL_SECONDS)
            while not self._stopped.is_set():
                try:
                    datagram, _ = listener.recvfrom(DISCOVERY_DATAGRAM_BYTES)
                except TimeoutError:
                    continue
                address = parse_announcement(datagram)
                if address is not None:
                    return address
        return None

    def _hold_listener(self, open_listener: Callable[[], socket.socket]) -> socket.socket | None:
        with self._listener_lock:
            if self._stopped.is_set():
                return None
            self._listener = open_listener()
            return self._listener

    def _bind_discovery_listener(self) -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            listener.bind(("", self._discovery_port))
        except OSError:
            listener.close()
            raise
        return listener

    def _receive_until_closed(self, connection: socket.socket) -> None:
        assembler = AttachmentAssembler()
        while not self._stopped.is_set():
            payload = _read_frame(connection)
            if payload is None:
                return
            plaintext, shown = self._open(self._cipher, payload)
            message = decode_message(plaintext)
            if is_shown_as_ciphertext(message):
                self._on_event(shown)
            finished = None
            match message:
                case Text(body):
                    self._on_event(TextReceived(body))
                case TransferStart():
                    finished = assembler.start(message)
                case Chunk():
                    finished = assembler.add_chunk(message)
                case Disconnect():
                    self._on_event(StatusChanged("[*] You have been disconnected."))
                    return
            if finished is not None:
                self._on_event(AttachmentReceived(finished))

    def _send(self, message: Message) -> None:
        connection, cipher = self._connection, self._cipher
        if connection is None or cipher is None or self._stopped.is_set():
            raise NotConnectedError("No active connection!")
        with self._frame_lock:
            payload, shown = self._seal(cipher, encode_message(message))
            connection.sendall(frame_payload(payload))
        if is_shown_as_ciphertext(message):
            self._on_event(shown)


def parse_announcement(datagram: bytes) -> tuple[str, int] | None:
    """Any machine on the network can send to the discovery port, so anything but `ip:port` is ignored."""
    ip, _, port = datagram.decode(ADDRESS_ENCODING, errors="replace").rpartition(":")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not port.isascii() or not port.isdigit() or not 0 < int(port) <= MAX_PORT:
        return None
    return ip, int(port)


def _associated_data(sender: Role, sequence: int) -> bytes:
    """Binds a frame to who sent it and where it sits in the stream, so a replayed or reflected frame fails its tag."""
    return sender.value.encode(ADDRESS_ENCODING) + sequence.to_bytes(SEQUENCE_BYTES, BYTE_ORDER)


def _read_frame(connection: socket.socket) -> bytes | None:
    header = _read_exactly(connection, FRAME_LENGTH_BYTES)
    if header is None:
        return None
    size = int.from_bytes(header, BYTE_ORDER)
    if size > MAX_FRAME_BYTES:
        raise ValueError(f"frame of {size} bytes is over the {MAX_FRAME_BYTES} byte limit")
    return _read_exactly(connection, size)


def _read_exactly(connection: socket.socket, size: int) -> bytes | None:
    received = bytearray()
    while len(received) < size:
        piece = connection.recv(size - len(received))
        if not piece:
            return None
        received.extend(piece)
    return bytes(received)
