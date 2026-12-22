import tkinter as tk
from collections.abc import Callable, Sequence
from pathlib import Path
from tkinter import ttk

from PIL import ImageTk

from secure_p2p.chat_log import BOX_PADDING, ROW_GAP, format_size, is_image, load_thumbnail, shorten_name
from secure_p2p.icons import draw_sound_bars
from secure_p2p.protocol import Attachment
from secure_p2p.theme import (
    BOX_BACKGROUND,
    BOX_STYLE,
    FONT,
    ICON_BUTTON_STYLE,
    ICON_SIZE,
    MUTED_TEXT_COLOR,
    SELECTION_COLOR,
    TEXT_COLOR,
    Theme,
    px,
)

PLACEHOLDER = "Type a message..."
# Without room above and below, macOS cuts off the bottom of the letters.
PLACEHOLDER_PADDING = 3
TEXT_HEIGHT_LINES = 3
PREVIEW_SIZE = (px(32), px(24))
SHIFT_KEY_MASK = 0x0001

# A file is read only when it's sent. A voice clip is already in memory.
StagedMedia = Path | Attachment


class MessageBox:
    """The text being typed, what's attached to it, and the buttons that attach things."""

    def __init__(
        self,
        parent: tk.Misc,
        theme: Theme,
        on_send: Callable[[], None],
        on_attach: Callable[[], None],
        on_record: Callable[[], None],
    ):
        self.staged: StagedMedia | None = None
        self._on_send = on_send
        self._microphone_icon = theme.icons["record"]
        # Tk shows an image only while Python still holds a reference to it.
        self._preview_image: ImageTk.PhotoImage | None = None
        self._sound_bars: ImageTk.PhotoImage | None = None
        self.frame = ttk.Frame(parent, style=BOX_STYLE, padding=px(BOX_PADDING))

        self._attachment_row = tk.Frame(self.frame, bg=BOX_BACKGROUND)
        self._preview = tk.Label(self._attachment_row, bg=BOX_BACKGROUND, borderwidth=0)
        ttk.Button(
            self._attachment_row,
            image=theme.icons["remove"],
            command=lambda: self.stage(None),
            style=ICON_BUTTON_STYLE,
        ).pack(side=tk.RIGHT)
        self._attachment_label = tk.Label(self._attachment_row, font=FONT, fg=TEXT_COLOR, bg=BOX_BACKGROUND)
        self._attachment_label.pack(side=tk.RIGHT, padx=(0, px(ROW_GAP)))

        self._text = tk.Text(
            self.frame,
            wrap=tk.WORD,
            width=1,
            height=TEXT_HEIGHT_LINES,
            bg=BOX_BACKGROUND,
            fg=TEXT_COLOR,
            insertbackground=TEXT_COLOR,
            selectbackground=SELECTION_COLOR,
            font=FONT,
            borderwidth=0,
            highlightthickness=0,
        )
        self._text.pack(fill=tk.X)
        self._text.bind("<Return>", self._on_return_key)
        self._text.bind("<<Modified>>", self._on_text_changed)
        self._placeholder = tk.Label(
            self._text,
            text=PLACEHOLDER,
            font=FONT,
            fg=MUTED_TEXT_COLOR,
            bg=BOX_BACKGROUND,
            borderwidth=0,
            padx=0,
            pady=PLACEHOLDER_PADDING,
        )
        self._placeholder.bind("<Button-1>", lambda _: self._text.focus_set())
        self._show_or_hide_placeholder()

        buttons = tk.Frame(self.frame, bg=BOX_BACKGROUND)
        buttons.pack(fill=tk.X, pady=(px(ROW_GAP), 0))
        ttk.Button(buttons, image=theme.icons["attach"], command=on_attach, style=ICON_BUTTON_STYLE).pack(side=tk.LEFT)
        self._record_button = ttk.Button(
            buttons, image=self._microphone_icon, command=on_record, style=ICON_BUTTON_STYLE
        )
        self._record_button.pack(side=tk.LEFT, padx=px(ROW_GAP))

    @property
    def text(self) -> str:
        return self._text.get("1.0", tk.END).strip()

    @text.setter
    def text(self, body: str) -> None:
        self._text.delete("1.0", tk.END)
        self._text.insert("1.0", body)

    def focus(self) -> None:
        self._text.focus_set()

    def stage(self, staged: StagedMedia | None) -> None:
        self.staged = staged
        if staged is None:
            self._attachment_row.pack_forget()
            return
        if isinstance(staged, Attachment):
            description = f"Voice recording, {format_size(len(staged.content))}"
        else:
            description = f"{shorten_name(staged.name)}, {format_size(staged.stat().st_size)}"
        self._attachment_label.config(text=description)
        self._show_preview(staged)
        self._attachment_row.pack(anchor=tk.W, pady=(0, px(ROW_GAP)), before=self._text)
        self.focus()  # So Return sends it.

    def show_sound_bars(self, loudnesses: Sequence[float]) -> None:
        self._sound_bars = ImageTk.PhotoImage(draw_sound_bars(loudnesses, px(ICON_SIZE)), master=self._record_button)
        self._record_button.config(image=self._sound_bars)

    def show_microphone(self) -> None:
        self._record_button.config(image=self._microphone_icon)

    def _show_preview(self, staged: StagedMedia) -> None:
        image = load_thumbnail(staged, PREVIEW_SIZE) if isinstance(staged, Path) and is_image(staged.name) else None
        if image is None:
            self._preview.pack_forget()
            return
        self._preview_image = ImageTk.PhotoImage(image, master=self._preview)
        self._preview.config(image=self._preview_image)
        self._preview.pack(side=tk.LEFT, padx=(0, px(ROW_GAP)))

    def _on_return_key(self, event: tk.Event) -> str | None:
        if event.state & SHIFT_KEY_MASK:
            return None  # Shift+Return adds a new line.
        self._on_send()
        return "break"

    def _on_text_changed(self, _: tk.Event) -> None:
        # Tk reports only the first change until the flag is cleared.
        self._text.edit_modified(False)
        self._show_or_hide_placeholder()

    def _show_or_hide_placeholder(self) -> None:
        if self._text.compare("end-1c", "==", "1.0"):
            self._placeholder.place(x=1, y=1 - PLACEHOLDER_PADDING)
        else:
            self._placeholder.place_forget()
