"""One side of a session. `on_event` is called from background threads."""

import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass

from secure_p2p.channel import SecureChannel
from secure_p2p.cipher import KeyLength
from secure_p2p.discovery import (
    DATAGRAM_BYTES,
    DISCOVERY_PORT,
    announce_server,
    bind_announcement_listener,
    find_local_ip,
    parse_announcement,
)
from secure_p2p.protocol import (
    Attachment,
    AttachmentAssembler,
    Chunk,
    Disconnect,
    Message,
    Role,
    Text,
    TransferStart,
    decode_message,
    encode_message,
    is_shown_as_ciphertext,
    split_attachment,
)

TCP_PORT = 5000
# A waiting server announces itself, and a waiting peer notices close(), this often.
SOCKET_POLL_SECONDS = 1.0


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


@dataclass(frozen=True)
class TextReceived:
    body: str


@dataclass(frozen=True)
class AttachmentReceived:
    attachment: Attachment


PeerEvent = StatusChanged | Connected | Closed | CiphertextShown | TextReceived | AttachmentReceived


class NotConnectedError(RuntimeError):
    pass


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
        self._on_event = on_event
        self._tcp_port = tcp_port
        self._discovery_port = discovery_port
        self._server_ip = server_ip
        self._stopped = threading.Event()
        self._connection: socket.socket | None = None
        # Set once the password is confirmed, so having a channel means the chat is open.
        self._channel: SecureChannel | None = None
        # close() closes this under the lock, so a new session can bind the port as soon as close() returns.
        self._listener: socket.socket | None = None
        self._listener_lock = threading.Lock()
        self._attachment_lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        return self._channel is not None and not self._stopped.is_set()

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
                self._channel = self._open_channel(self._connection)
                self._on_event(Connected())
                self._receive_until_closed(self._channel)
        except (OSError, ValueError) as error:
            if not self._stopped.is_set():
                self._report(self._describe_failure(error))
        finally:
            self._stopped.set()
            if self._connection is not None:
                self._connection.close()
            self._on_event(Closed())

    def _report(self, status: str) -> None:
        self._on_event(StatusChanged(status))

    def _describe_failure(self, error: Exception) -> str:
        if self._connection is not None:
            return f"[!] Disconnected. Error: {error}"
        if self._role is Role.SERVER:
            return f"[!] Server error: {error}"
        return f"[!] Connection failed: {error}"

    def _open_channel(self, connection: socket.socket) -> SecureChannel:
        channel = SecureChannel.agree(connection, self._role, self._key_length, self._password)
        if self._role is Role.CLIENT:
            self._report(f"[*] The server chose {channel.key_length.value}-bit.")
        channel.confirm_password()
        return channel

    def _accept_client(self) -> socket.socket | None:
        local_ip = find_local_ip()
        listener = self._hold_listener(lambda: socket.create_server((local_ip, self._tcp_port)))
        if listener is None:
            return None
        with listener:
            listener.settimeout(SOCKET_POLL_SECONDS)
            self._report(f"[*] Server active on {local_ip}:{self._tcp_port}.")
            while not self._stopped.is_set():
                announce_server(local_ip, self._tcp_port, self._discovery_port)
                try:
                    connection, address = listener.accept()
                except TimeoutError:
                    continue
                connection.settimeout(None)
                self._report(f"[+] Client connected from {address[0]}!")
                return connection
        return None

    def _connect_to_server(self) -> socket.socket | None:
        if self._server_ip:
            address = (self._server_ip, self._tcp_port)
            self._report(f"[*] Connecting to {address[0]}:{address[1]}...")
        else:
            address = self._discover_server()
            if address is None or self._stopped.is_set():
                return None
            self._report(f"[+] Found server at {address[0]}:{address[1]}! Connecting...")
        connection = socket.create_connection(address)
        self._report("[+] Successfully connected to server!")
        return connection

    def _discover_server(self) -> tuple[str, int] | None:
        self._report("[*] Searching for server on local network...")
        try:
            listener = self._hold_listener(lambda: bind_announcement_listener(self._discovery_port))
        except OSError as error:
            self._report(f"[!] UDP Bind error: {error}")
            return None
        if listener is None:
            return None
        with listener:
            listener.settimeout(SOCKET_POLL_SECONDS)
            while not self._stopped.is_set():
                try:
                    datagram, _ = listener.recvfrom(DATAGRAM_BYTES)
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

    def _receive_until_closed(self, channel: SecureChannel) -> None:
        assembler = AttachmentAssembler()
        while not self._stopped.is_set():
            received = channel.receive()
            if received is None:
                return
            payload, plaintext = received
            message = decode_message(plaintext)
            if is_shown_as_ciphertext(message):
                self._on_event(CiphertextShown(payload))
            finished = None
            match message:
                case Text(body):
                    self._on_event(TextReceived(body))
                case TransferStart():
                    finished = assembler.start(message)
                case Chunk():
                    finished = assembler.add_chunk(message)
                case Disconnect():
                    self._report("[*] You have been disconnected.")
                    return
            if finished is not None:
                self._on_event(AttachmentReceived(finished))

    def _send(self, message: Message) -> None:
        channel = self._channel
        if channel is None or self._stopped.is_set():
            raise NotConnectedError("No active connection!")
        payload = channel.send(encode_message(message))
        if is_shown_as_ciphertext(message):
            self._on_event(CiphertextShown(payload))
