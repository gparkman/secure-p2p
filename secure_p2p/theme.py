import tkinter as tk
from collections.abc import Callable

from secure_p2p.protocol import Role

WINDOW_BACKGROUND = "#e4e4e0"
BOX_BACKGROUND = "#FFFFFF"
BUTTON_BACKGROUND = "#e0e0e0"
RECORDING_BUTTON_BACKGROUND = "#ffcccc"
ACCENT_BLUE = "#003366"
ACCENT_RED = "#8B0000"
TEXT_COLOR = "black"
MUTED_TEXT_COLOR = "gray"
ROLE_COLORS = {Role.SERVER: ACCENT_BLUE, Role.CLIENT: ACCENT_RED}

FONT_FAMILY = "Segoe UI"
FONT = (FONT_FAMILY, 10)
BOLD_FONT = (FONT_FAMILY, 10, "bold")
SMALL_FONT = (FONT_FAMILY, 8)
ENTRY_FONT = (FONT_FAMILY, 11)
BUTTON_BORDER_WIDTH = 2


def make_button(
    parent: tk.Misc,
    text: str,
    command: Callable[[], None],
    color: str = TEXT_COLOR,
    font: tuple = FONT,
    surrounding_background: str = WINDOW_BACKGROUND,
    **options,
) -> tk.Button:
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=BUTTON_BACKGROUND,
        fg=color,
        disabledforeground=MUTED_TEXT_COLOR,
        relief=tk.RAISED,
        bd=BUTTON_BORDER_WIDTH,
        font=font,
        highlightbackground=surrounding_background,
        **options,
    )
