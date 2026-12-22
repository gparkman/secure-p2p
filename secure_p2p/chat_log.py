import tkinter as tk
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from tkinter import ttk

from PIL import Image, ImageTk

from secure_p2p.protocol import Attachment
from secure_p2p.theme import (
    BOLD_FONT,
    BOX_BACKGROUND,
    BOX_STYLE,
    FONT,
    ICON_BUTTON_STYLE,
    MUTED_TEXT_COLOR,
    SELECTION_COLOR,
    TEXT_COLOR,
    THEIR_NAME_COLOR,
    YOUR_NAME_COLOR,
    Theme,
    px,
)

YOU = "You"
BOX_PADDING = 6
MESSAGE_GAP = 12
LINE_GAP = 2
ROW_GAP = 6
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp"}
THUMBNAIL_SIZE = (px(96), px(96))
MAX_SHOWN_HEX_CHARS = 1000
BYTES_PER_KB = 1024
MAX_SHOWN_NAME_CHARACTERS = 50
YOUR_NAME_TAG = "your name"
THEIR_NAME_TAG = "their name"
MESSAGE_START_TAG = "message start"
STATUS_TAG = "status"
CIPHERTEXT_TAG = "ciphertext"
PIECE_TAG = "piece"
PIECE_CHARACTERS = 200


def format_size(byte_count: int) -> str:
    if byte_count < BYTES_PER_KB:
        return f"{byte_count} bytes"
    if byte_count < BYTES_PER_KB**2:
        return f"{byte_count / BYTES_PER_KB:.0f} KB"
    return f"{byte_count / BYTES_PER_KB**2:.1f} MB"


def shorten_name(file_name: str) -> str:
    """Cuts the middle out of a long name, which would push the buttons beside it out of the window."""
    if len(file_name) <= MAX_SHOWN_NAME_CHARACTERS:
        return file_name
    half = MAX_SHOWN_NAME_CHARACTERS // 2
    return f"{file_name[:half]}...{file_name[-half:]}"


def insert_in_pieces(text: tk.Text, body: str, *tags: str) -> None:
    """Tk measures everything up to the next change of tags for each line it draws. On macOS one long paragraph could
    freeze the window for minutes, so an invisible tag on every other piece keeps that short."""
    for start in range(0, len(body), PIECE_CHARACTERS):
        is_odd_piece = start // PIECE_CHARACTERS % 2 == 1
        text.insert(tk.END, body[start : start + PIECE_CHARACTERS], (*tags, PIECE_TAG) if is_odd_piece else tags)


def is_image(file_name: str) -> bool:
    return Path(file_name).suffix.lower() in IMAGE_EXTENSIONS


def load_thumbnail(image_file: Path | BytesIO, size: tuple[int, int] = THUMBNAIL_SIZE) -> Image.Image | None:
    try:
        with Image.open(image_file) as image:
            image.thumbnail(size)
            return image.convert("RGBA")
    # Pillow raises many exception types for corrupt files. Any of them only costs the preview, not the row.
    except Exception:
        return None


class ChatLog:
    def __init__(
        self,
        parent: tk.Misc,
        theme: Theme,
        on_play: Callable[[Attachment], None],
        on_download: Callable[[Attachment], None],
    ):
        self._theme = theme
        self._on_play = on_play
        self._on_download = on_download
        # Tk shows an image only while Python still holds a reference to it.
        self._thumbnails: list[ImageTk.PhotoImage] = []
        self.frame = ttk.Frame(parent, style=BOX_STYLE, padding=px(BOX_PADDING))
        self._text = tk.Text(
            self.frame,
            wrap=tk.WORD,
            width=1,
            height=1,
            bg=BOX_BACKGROUND,
            fg=TEXT_COLOR,
            selectbackground=SELECTION_COLOR,
            font=FONT,
            state=tk.DISABLED,
            borderwidth=0,
            highlightthickness=0,
            spacing1=px(LINE_GAP),
        )
        self._text.tag_config(MESSAGE_START_TAG, spacing1=px(MESSAGE_GAP))
        self._text.tag_config(YOUR_NAME_TAG, foreground=YOUR_NAME_COLOR, font=BOLD_FONT)
        self._text.tag_config(THEIR_NAME_TAG, foreground=THEIR_NAME_COLOR, font=BOLD_FONT)
        self._text.tag_config(STATUS_TAG, foreground=MUTED_TEXT_COLOR)
        self._text.tag_config(CIPHERTEXT_TAG, foreground=MUTED_TEXT_COLOR, wrap=tk.CHAR)
        self._text.pack(fill=tk.BOTH, expand=True)
        # The message box grows when something is attached, which would hide the latest message.
        self._text.bind("<Configure>", lambda _: self._text.see(tk.END))

    def add_status(self, line: str) -> None:
        with self._open_for_append() as text:
            insert_in_pieces(text, line + "\n", STATUS_TAG)

    def add_message(self, speaker: str, body: str, ciphertext: bytes) -> None:
        with self._open_for_append() as text:
            self._insert_name(speaker)
            insert_in_pieces(text, body + "\n")
            self._insert_ciphertext(ciphertext)

    def add_attachment(self, speaker: str, attachment: Attachment, ciphertext: bytes) -> None:
        row = self._make_attachment_row(attachment)
        with self._open_for_append() as text:
            self._insert_name(speaker)
            if attachment.caption:
                insert_in_pieces(text, attachment.caption + "\n")
            text.window_create(tk.END, window=row)
            text.insert(tk.END, "\n")
            self._insert_ciphertext(ciphertext)

    @contextmanager
    def _open_for_append(self) -> Iterator[tk.Text]:
        self._text.config(state=tk.NORMAL)
        try:
            yield self._text
        finally:
            self._text.see(tk.END)
            self._text.config(state=tk.DISABLED)

    def _insert_name(self, speaker: str) -> None:
        name_tag = YOUR_NAME_TAG if speaker == YOU else THEIR_NAME_TAG
        self._text.insert(tk.END, f"[{speaker}]:", (name_tag, MESSAGE_START_TAG))
        self._text.insert(tk.END, " ", MESSAGE_START_TAG)

    def _insert_ciphertext(self, ciphertext: bytes) -> None:
        shown = ciphertext.hex()
        hidden_count = len(shown) - MAX_SHOWN_HEX_CHARS
        if hidden_count > 0:
            shown = f"{shown[:MAX_SHOWN_HEX_CHARS]}... ({hidden_count} more hex characters)"
        self._text.insert(tk.END, f"[CIPHERTEXT] {shown}\n", CIPHERTEXT_TAG)

    def _make_attachment_row(self, attachment: Attachment) -> tk.Frame:
        # Without its own cursor, the row shows the text cursor over its buttons.
        row = tk.Frame(self._text, bg=BOX_BACKGROUND, cursor="arrow")
        if is_image(attachment.name):
            self._add_thumbnail(row, attachment.content)
        name = "Voice recording" if attachment.is_voice else shorten_name(attachment.name)
        description = f"{name}, {format_size(len(attachment.content))}"
        tk.Label(row, text=description, font=FONT, fg=TEXT_COLOR, bg=BOX_BACKGROUND).pack(side=tk.LEFT)
        if attachment.is_voice:
            self._add_icon_button(row, "play", lambda: self._on_play(attachment))
        self._add_icon_button(row, "download", lambda: self._on_download(attachment))
        # Gives the row its real height now, or scrolling to the end stops short of it.
        row.update_idletasks()
        return row

    def _add_icon_button(self, row: tk.Frame, icon: str, command: Callable[[], None]) -> None:
        button = ttk.Button(row, image=self._theme.icons[icon], command=command, style=ICON_BUTTON_STYLE)
        button.pack(side=tk.LEFT, padx=(px(ROW_GAP), 0), pady=px(LINE_GAP))

    def _add_thumbnail(self, row: tk.Frame, image_bytes: bytes) -> None:
        image = load_thumbnail(BytesIO(image_bytes))
        if image is None:
            return
        thumbnail = ImageTk.PhotoImage(image, master=row)
        self._thumbnails.append(thumbnail)
        tk.Label(row, image=thumbnail, bg=BOX_BACKGROUND, borderwidth=0).pack(side=tk.LEFT, padx=(0, px(ROW_GAP)))
