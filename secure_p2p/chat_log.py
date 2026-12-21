import tkinter as tk
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageTk

from secure_p2p.peer import CiphertextShown, Role
from secure_p2p.protocol import Attachment
from secure_p2p.theme import (
    ACCENT_BLUE,
    BOLD_FONT,
    BOX_BACKGROUND,
    FONT,
    ROLE_COLORS,
    SMALL_FONT,
    TEXT_COLOR,
    WINDOW_BACKGROUND,
    make_button,
)

LOG_HEIGHT_LINES = 12
LINE_SPACING = 2
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp"}
THUMBNAIL_SIZE = (90, 90)
ROW_GAP = 10
ROW_BUTTON_WIDTH = 8
PLAY_BUTTON_WIDTH = 10
MAX_SHOWN_HEX_CHARS = 1000
PLAIN_TAG = "plain"


def _make_log_frame(parent: tk.Misc, title: str, **text_options) -> tuple[tk.Frame, tk.Text]:
    frame = tk.Frame(parent, bg=WINDOW_BACKGROUND)
    tk.Label(frame, text=title, font=BOLD_FONT, bg=WINDOW_BACKGROUND, fg=TEXT_COLOR).pack(anchor=tk.W)
    text = tk.Text(
        frame,
        wrap=tk.WORD,
        height=LOG_HEIGHT_LINES,
        bg=BOX_BACKGROUND,
        fg=TEXT_COLOR,
        insertbackground=TEXT_COLOR,
        state=tk.DISABLED,
        font=FONT,
        highlightbackground=WINDOW_BACKGROUND,
        **text_options,
    )
    text.pack(fill=tk.BOTH, expand=True)
    return frame, text


@contextmanager
def _open_for_append(text: tk.Text) -> Iterator[tk.Text]:
    text.config(state=tk.NORMAL)
    try:
        yield text
    finally:
        text.see(tk.END)
        text.config(state=tk.DISABLED)


def load_thumbnail(image_bytes: bytes) -> Image.Image | None:
    try:
        image = Image.open(BytesIO(image_bytes))
        image.thumbnail(THUMBNAIL_SIZE)
        return image.convert("RGBA")
    # Pillow raises many exception types for corrupt files. Any of them only costs the preview, not the row.
    except Exception:
        return None


class PlaintextLog:
    def __init__(
        self,
        parent: tk.Misc,
        on_play: Callable[[Attachment], None],
        on_download: Callable[[Attachment], None],
    ):
        self.frame, self._text = _make_log_frame(
            parent, "Plaintext Chat Log", spacing1=LINE_SPACING, spacing3=LINE_SPACING
        )
        self._on_play = on_play
        self._on_download = on_download
        # Tk shows an image only while Python still holds a reference to it.
        self._thumbnails: list[ImageTk.PhotoImage] = []
        for role, color in ROLE_COLORS.items():
            self._text.tag_config(role.value, foreground=color)
        self._text.tag_config(PLAIN_TAG, foreground=TEXT_COLOR)

    def add_status(self, line: str) -> None:
        with _open_for_append(self._text) as text:
            text.insert(tk.END, line + "\n", PLAIN_TAG)

    def add_message(self, speaker: str, body: str, role: Role) -> None:
        with _open_for_append(self._text) as text:
            text.insert(tk.END, speaker, role.value)
            text.insert(tk.END, body + "\n", PLAIN_TAG)

    def add_attachment(self, speaker: str, attachment: Attachment, role: Role) -> None:
        row = tk.Frame(self._text, bg=BOX_BACKGROUND)
        label = "Voice Recording" if attachment.is_voice else attachment.name
        tk.Label(
            row,
            text=f"[{label}] ({len(attachment.content)} bytes)",
            anchor="w",
            font=FONT,
            fg=TEXT_COLOR,
            bg=BOX_BACKGROUND,
        ).pack(side=tk.LEFT, padx=(0, ROW_GAP))
        if attachment.is_voice:
            make_button(
                row,
                "▶ Play",
                lambda: self._on_play(attachment),
                color=ACCENT_BLUE,
                font=SMALL_FONT,
                surrounding_background=BOX_BACKGROUND,
                width=PLAY_BUTTON_WIDTH,
            ).pack(side=tk.LEFT, padx=(0, ROW_GAP))
        elif Path(attachment.name).suffix.lower() in IMAGE_EXTENSIONS:
            self._add_thumbnail(row, attachment.content)
        make_button(
            row,
            "Download",
            lambda: self._on_download(attachment),
            font=SMALL_FONT,
            surrounding_background=BOX_BACKGROUND,
            width=ROW_BUTTON_WIDTH,
        ).pack(side=tk.LEFT)
        with _open_for_append(self._text) as text:
            text.insert(tk.END, speaker, role.value)
            text.window_create(tk.END, window=row)
            text.insert(tk.END, "\n")

    def _add_thumbnail(self, row: tk.Frame, image_bytes: bytes) -> None:
        image = load_thumbnail(image_bytes)
        if image is None:
            return
        thumbnail = ImageTk.PhotoImage(image)
        self._thumbnails.append(thumbnail)
        tk.Label(row, image=thumbnail, bg=BOX_BACKGROUND).pack(side=tk.LEFT, padx=(0, ROW_GAP))


class CiphertextLog:
    def __init__(self, parent: tk.Misc):
        self.frame, self._text = _make_log_frame(parent, "Ciphertext Chat Log")

    def add_frame(self, frame: CiphertextShown) -> None:
        with _open_for_append(self._text) as text:
            text.insert(tk.END, describe_frame(frame) + "\n")


def describe_frame(frame: CiphertextShown) -> str:
    shown = frame.payload.hex()
    if len(shown) > MAX_SHOWN_HEX_CHARS:
        hidden_count = len(shown) - MAX_SHOWN_HEX_CHARS
        shown = shown[:MAX_SHOWN_HEX_CHARS] + f"\n... [Truncated {hidden_count} hex chars for UI performance]"
    return f"[{frame.sender.value} #{frame.sequence} | key {frame.generation} | IV {frame.iv.hex()}]\n{shown}"
