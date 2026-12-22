from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum, IntEnum

CHUNK_SIZE = 64 * 1024
# Room for one chunk plus its type byte, IV, padding and tag. Anything bigger comes from a broken or hostile peer.
MAX_FRAME_BYTES = 2 * CHUNK_SIZE
VOICE_FILE_NAME = "voice_message.wav"
FRAME_LENGTH_BYTES = 4
IS_VOICE_BYTES = 1
NAME_LENGTH_BYTES = 2
SIZE_BYTES = 8
SALT_BYTES = 16
SESSION_ID_BYTES = 16
KEY_LENGTH_BYTES = 2
SETUP_BYTES = SALT_BYTES + SESSION_ID_BYTES + KEY_LENGTH_BYTES
BYTE_ORDER = "big"
TEXT_ENCODING = "utf-8"


class Role(Enum):
    SERVER = "server"
    CLIENT = "client"

    @property
    def other(self) -> "Role":
        return Role.CLIENT if self is Role.SERVER else Role.SERVER


class MessageType(IntEnum):
    TEXT = 0
    FILE_HEADER = 1
    CHUNK = 2
    DISCONNECT = 3
    HEARTBEAT = 4


@dataclass(frozen=True)
class Attachment:
    name: str
    content: bytes
    is_voice: bool = False
    caption: str = ""

    @classmethod
    def voice(cls, wav_bytes: bytes) -> "Attachment":
        return cls(VOICE_FILE_NAME, wav_bytes, is_voice=True)


@dataclass(frozen=True)
class Text:
    body: str


@dataclass(frozen=True)
class TransferStart:
    name: str
    size: int
    is_voice: bool
    caption: str = ""


@dataclass(frozen=True)
class Chunk:
    content: bytes


@dataclass(frozen=True)
class Disconnect:
    pass


@dataclass(frozen=True)
class Heartbeat:
    """Says the sender is still there, so a quiet chat can be told apart from a dead connection."""


Message = Text | TransferStart | Chunk | Disconnect | Heartbeat


class MalformedMessageError(ValueError):
    pass


class FrameTooLargeError(ValueError):
    pass


def is_shown_as_ciphertext(message: Message) -> bool:
    """Chunks would flood the ciphertext log, and a disconnect or heartbeat has nothing to show."""
    return isinstance(message, (Text, TransferStart))


def encode_message(message: Message) -> bytes:
    match message:
        case Text(body):
            return bytes([MessageType.TEXT]) + body.encode(TEXT_ENCODING)
        case TransferStart(name, size, is_voice, caption):
            name_bytes = name.encode(TEXT_ENCODING)
            return (
                bytes([MessageType.FILE_HEADER, is_voice])
                + len(name_bytes).to_bytes(NAME_LENGTH_BYTES, BYTE_ORDER)
                + name_bytes
                + size.to_bytes(SIZE_BYTES, BYTE_ORDER)
                + caption.encode(TEXT_ENCODING)
            )
        case Chunk(content):
            return bytes([MessageType.CHUNK]) + content
        case Disconnect():
            return bytes([MessageType.DISCONNECT])
        case Heartbeat():
            return bytes([MessageType.HEARTBEAT])


def decode_message(plaintext: bytes) -> Message:
    if not plaintext:
        raise MalformedMessageError("empty message")
    body = plaintext[1:]
    try:
        message_type = MessageType(plaintext[0])
    except ValueError as error:
        raise MalformedMessageError(f"unknown message type {plaintext[0]}") from error
    match message_type:
        case MessageType.TEXT:
            return Text(body.decode(TEXT_ENCODING))
        case MessageType.FILE_HEADER:
            name_start = IS_VOICE_BYTES + NAME_LENGTH_BYTES
            if len(body) < name_start:
                raise MalformedMessageError("file header too short")
            name_end = name_start + int.from_bytes(body[IS_VOICE_BYTES:name_start], BYTE_ORDER)
            size_end = name_end + SIZE_BYTES
            size = int.from_bytes(body[name_end:size_end], BYTE_ORDER)
            caption = body[size_end:].decode(TEXT_ENCODING)
            if body[0]:
                return TransferStart(VOICE_FILE_NAME, size, is_voice=True, caption=caption)
            return TransferStart(body[name_start:name_end].decode(TEXT_ENCODING), size, is_voice=False, caption=caption)
        case MessageType.CHUNK:
            return Chunk(body)
        case MessageType.DISCONNECT:
            return Disconnect()
        case MessageType.HEARTBEAT:
            return Heartbeat()


def split_attachment(attachment: Attachment) -> Iterator[Message]:
    yield TransferStart(attachment.name, len(attachment.content), attachment.is_voice, attachment.caption)
    for offset in range(0, len(attachment.content), CHUNK_SIZE):
        yield Chunk(attachment.content[offset : offset + CHUNK_SIZE])


class AttachmentAssembler:
    def __init__(self):
        self._transfer: TransferStart | None = None
        self._received = bytearray()

    def start(self, header: TransferStart) -> Attachment | None:
        self._transfer = header
        self._received = bytearray()
        return self._finish_if_complete()

    def add_chunk(self, chunk: Chunk) -> Attachment | None:
        if self._transfer is None:
            return None
        self._received.extend(chunk.content)
        return self._finish_if_complete()

    def _finish_if_complete(self) -> Attachment | None:
        if len(self._received) < self._transfer.size:
            return None
        header = self._transfer
        attachment = Attachment(header.name, bytes(self._received), header.is_voice, header.caption)
        self._transfer = None
        self._received = bytearray()
        return attachment


@dataclass(frozen=True)
class SessionSetup:
    """The server's first frame, sent unencrypted."""

    salt: bytes
    session_id: bytes
    key_length: int


def encode_setup(setup: SessionSetup) -> bytes:
    return setup.salt + setup.session_id + setup.key_length.to_bytes(KEY_LENGTH_BYTES, BYTE_ORDER)


def decode_setup(payload: bytes) -> SessionSetup:
    if len(payload) != SETUP_BYTES:
        raise MalformedMessageError(f"setup frame is {len(payload)} bytes, not {SETUP_BYTES}")
    session_id_end = SALT_BYTES + SESSION_ID_BYTES
    return SessionSetup(
        payload[:SALT_BYTES], payload[SALT_BYTES:session_id_end], int.from_bytes(payload[session_id_end:], BYTE_ORDER)
    )


def frame_payload(payload: bytes) -> bytes:
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"that is {len(payload)} bytes encrypted, over the {MAX_FRAME_BYTES} byte limit")
    return len(payload).to_bytes(FRAME_LENGTH_BYTES, BYTE_ORDER) + payload
