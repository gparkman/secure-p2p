"""One side of a session. `on_event` is called from background threads."""

import errno
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from secure_p2p.channel import SecureChannel, hang_up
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
    Heartbeat,
    MalformedMessageError,
    Message,
    Role,
    Text,
    TransferStart,
    decode_message,
    encode_message,
    split_attachment,
)

TCP_PORT = 5000
# A waiting server announces itself, and a waiting peer notices close(), this often.
SOCKET_POLL_SECONDS = 1.0
HEARTBEAT_INTERVAL_SECONDS = 5.0
SILENCE_LIMIT_SECONDS = 15.0
CONNECT_TIMEOUT_SECONDS = 10.0
# The server checks one client at a time, so a client waits longer than the server spends on a silent stranger.
SERVER_HANDSHAKE_SECONDS = 5.0
CLIENT_HANDSHAKE_SECONDS = 15.0
# Slows down anyone guessing passwords, because a wrong one doesn't stop the server.
FAILED_HANDSHAKE_PAUSE_SECONDS = 1.0
# How long a side that leaves waits for the other to read the last messages and hang up.
GOODBYE_SECONDS = 2.0
CONNECTION_LOST = "The connection was lost."


@dataclass(frozen=True)
class StatusChanged:
    text: str


@dataclass(frozen=True)
class Connected:
    key_length: KeyLength
    """The host's choice, which the client follows."""


@dataclass(frozen=True)
class Closed:
    pass


@dataclass(frozen=True)
class TextSent:
    body: str
    ciphertext: bytes


@dataclass(frozen=True)
class TextReceived:
    body: str
    ciphertext: bytes


@dataclass(frozen=True)
class AttachmentSent:
    """Reported once the header is sent, so its ciphertext is the header's. The chunks follow."""

    attachment: Attachment
    ciphertext: bytes


@dataclass(frozen=True)
class AttachmentReceived:
    attachment: Attachment
    ciphertext: bytes


PeerEvent = StatusChanged | Connected | Closed | TextSent | TextReceived | AttachmentSent | AttachmentReceived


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
        self._is_leaving = False
        self._connection: socket.socket | None = None
        # Set once the password is confirmed, so having a channel means the chat is open.
        self._channel: SecureChannel | None = None
        # close() closes this under the lock, so a new session can bind the port as soon as close() returns.
        self._listener: socket.socket | None = None
        self._socket_lock = threading.Lock()
        self._attachment_lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        return self._channel is not None and not self._is_leaving and not self._stopped.is_set()

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True).start()

    def send_text(self, body: str) -> None:
        self._on_event(TextSent(body, self._send(Text(body))))

    def send_attachment(self, attachment: Attachment) -> None:
        # One attachment at a time, so two transfers never interleave their chunks.
        with self._attachment_lock:
            messages = split_attachment(attachment)
            self._on_event(AttachmentSent(attachment, self._send(next(messages))))
            for chunk in messages:
                self._send(chunk)

    def close(self, should_notify_peer: bool = False) -> None:
        if should_notify_peer and self.is_connected:
            self._say_goodbye()
        self._stopped.set()
        with self._socket_lock:
            if self._listener is not None:
                self._listener.close()
        if self._connection is not None:
            hang_up(self._connection)
            self._connection.close()

    def _say_goodbye(self) -> None:
        """Closing with unread data resets the connection, which can destroy the last messages in both directions. So
        this side only stops sending, and the peer thread keeps reading until the other side hangs up."""
        self._is_leaving = True
        try:
            self._send(Disconnect())
            self._connection.shutdown(socket.SHUT_WR)
        except (OSError, NotConnectedError):
            return  # The peer is already gone, which is what closing wants anyway.
        self._stopped.wait(GOODBYE_SECONDS)

    def _run(self) -> None:
        try:
            self._channel = self._accept_client() if self._role is Role.SERVER else self._connect_to_server()
            if self._channel is not None:
                self._on_event(Connected(self._channel.key_length))
                threading.Thread(target=self._send_heartbeats, daemon=True).start()
                self._receive_until_closed(self._channel)
        except (OSError, ValueError) as error:
            if not self._stopped.is_set() and not self._is_leaving:
                self._report(self._describe_failure(error))
        finally:
            self._stopped.set()
            if self._connection is not None:
                self._connection.close()
            self._on_event(Closed())

    def _report(self, status: str) -> None:
        self._on_event(StatusChanged(status))

    def _describe_failure(self, error: Exception) -> str:
        if self._channel is not None:
            return f"Disconnected. {_explain(error)}"
        if self._role is Role.SERVER:
            return f"Could not host. {_explain(error)}"
        return f"Could not connect. {_explain(error)}"

    def _open_channel(self, connection: socket.socket, time_limit: float) -> SecureChannel:
        with self._socket_lock:
            if self._stopped.is_set():
                connection.close()
                raise ConnectionAbortedError("the session was closed while connecting")
            self._connection = connection
        connection.settimeout(time_limit)
        deadline = time.monotonic() + time_limit
        channel = SecureChannel.agree(connection, self._role, self._key_length, self._password, deadline)
        channel.confirm_password(deadline)
        # From here on, heartbeats keep a healthy connection from ever being silent this long.
        connection.settimeout(SILENCE_LIMIT_SECONDS)
        return channel

    def _accept_client(self) -> SecureChannel | None:
        local_ip = find_local_ip()
        listener = self._hold_listener(lambda: socket.create_server((local_ip, self._tcp_port)))
        if listener is None:
            return None
        with listener:
            listener.settimeout(SOCKET_POLL_SECONDS)
            self._report(f"Hosting on {local_ip}:{self._tcp_port}. Waiting for someone to connect...")
            while not self._stopped.is_set():
                announce_server(local_ip, self._tcp_port, self._discovery_port)
                try:
                    connection, address = listener.accept()
                except TimeoutError:
                    continue
                try:
                    channel = self._open_channel(connection, SERVER_HANDSHAKE_SECONDS)
                except (OSError, ValueError) as error:
                    connection.close()
                    if not self._stopped.is_set():
                        is_too_slow = isinstance(error, TimeoutError)
                        reason = "They took too long to send the password." if is_too_slow else _explain(error)
                        self._report(f"Turned away {address[0]}. {reason} Still waiting...")
                        self._stopped.wait(FAILED_HANDSHAKE_PAUSE_SECONDS)
                    continue
                self._report(f"Connected to {address[0]}")
                return channel
        return None

    def _connect_to_server(self) -> SecureChannel | None:
        if self._server_ip:
            address = (self._server_ip, self._tcp_port)
            self._report(f"Connecting to {address[0]}:{address[1]}...")
        else:
            address = self._discover_server()
            if address is None or self._stopped.is_set():
                return None
            self._report(f"Found the host at {address[0]}:{address[1]}. Connecting...")
        connection = socket.create_connection(address, CONNECT_TIMEOUT_SECONDS)
        channel = self._open_channel(connection, CLIENT_HANDSHAKE_SECONDS)
        self._report(f"Connected to {address[0]}")
        return channel

    def _discover_server(self) -> tuple[str, int] | None:
        self._report("Searching for the host on the local network...")
        try:
            listener = self._hold_listener(lambda: bind_announcement_listener(self._discovery_port))
        except OSError as error:
            self._report(f"Could not search the local network. {_explain(error)}")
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
        with self._socket_lock:
            if self._stopped.is_set():
                return None
            self._listener = open_listener()
            return self._listener

    def _receive_until_closed(self, channel: SecureChannel) -> None:
        assembler = AttachmentAssembler()
        header_ciphertext = b""
        while not self._stopped.is_set():
            try:
                received = channel.receive()
            except TimeoutError as error:
                raise ConnectionError(
                    f"Nothing arrived for {SILENCE_LIMIT_SECONDS:.0f} seconds, so the connection was lost."
                ) from error
            if received is None:
                raise ConnectionError(CONNECTION_LOST)
            ciphertext, plaintext = received
            message = decode_message(plaintext)
            finished = None
            match message:
                case Text(body):
                    self._on_event(TextReceived(body, ciphertext))
                case TransferStart():
                    header_ciphertext = ciphertext
                    finished = assembler.start(message)
                case Chunk():
                    finished = assembler.add_chunk(message)
                case Disconnect():
                    self._report("The other side disconnected.")
                    return
                case Heartbeat():
                    pass  # Its arrival already restarted the silence limit.
            if finished is not None:
                self._on_event(AttachmentReceived(finished, header_ciphertext))

    def _send_heartbeats(self) -> None:
        while not self._stopped.wait(HEARTBEAT_INTERVAL_SECONDS):
            try:
                self._send(Heartbeat())
            except (OSError, NotConnectedError):
                return  # The peer thread reports the lost connection.

    def _send(self, message: Message) -> bytes:
        channel = self._channel
        is_too_late = self._is_leaving and not isinstance(message, Disconnect)
        if channel is None or self._stopped.is_set() or is_too_late:
            raise NotConnectedError("No active connection!")
        return channel.send(encode_message(message))


def _explain(error: Exception) -> str:
    """Replaces the errors people actually meet, which each OS words differently, with plain sentences."""
    match error:
        case ConnectionRefusedError():
            return "Nobody is hosting there right now."
        case TimeoutError():
            return "Nobody answered. Check the IP and port."
        case ConnectionResetError() | ConnectionAbortedError() | BrokenPipeError():
            return CONNECTION_LOST
        case MalformedMessageError():
            return "Both people need the same version of the app."
        case socket.gaierror():
            return "That IP isn't valid."
        case OSError(errno=errno.EADDRINUSE):
            return "That port is already in use. Pick another one."
        case PermissionError():
            return "This computer doesn't allow that port. Pick another one."
        case OSError(errno=errno.ENETUNREACH | errno.EHOSTUNREACH | errno.EADDRNOTAVAIL):
            return "This computer can't reach that IP."
    return str(error)
