import ctypes
import sys
import tkinter as tk
from tkinter import ttk

from PIL import Image, ImageDraw, ImageTk

from secure_p2p.icons import DRAW_BY_NAME, draw_icon

WINDOW_BACKGROUND = "#1e1e1e"
BOX_BACKGROUND = "#2d2d2d"
BUTTON_BACKGROUND = "#2b2b2b"
HOVERED_BUTTON_BACKGROUND = "#383838"
DISABLED_BACKGROUND = "#282828"
BORDER_COLOR = "#343434"
BOTTOM_LINE_COLOR = "#a0a0a0"
FOCUS_COLOR = "#a0a0a0"
TEXT_COLOR = "#ffffff"
MUTED_TEXT_COLOR = "#808080"
DISABLED_TEXT_COLOR = "#767676"
DISABLED_ENTRY_TEXT_COLOR = "#9d9d9d"
SELECTION_COLOR = "#264f78"
ACCENT_BLUE = "#5b96e6"
YOUR_NAME_COLOR = "#e91e63"
THEIR_NAME_COLOR = "#547a60"

# Each system's own interface font and size.
FONT_FAMILY, FONT_SIZE = (".AppleSystemUIFont", 13) if sys.platform == "darwin" else ("Segoe UI", 9)
FONT = (FONT_FAMILY, FONT_SIZE)
BOLD_FONT = (FONT_FAMILY, FONT_SIZE, "bold")

BUTTON_STYLE = "TButton"
ACCENT_BUTTON_STYLE = "Accent.TButton"
ICON_BUTTON_STYLE = "Icon.TButton"
BOX_STYLE = "Box.TFrame"

# The part of a drawn border that Tk keeps unstretched at every edge.
FIXED_EDGE = 5
# Tk repeats the middle to fill a widget. A small tile would take thousands of draws and freeze the window.
TILE_SIZE = 64
SMOOTHING = 4
ICON_SIZE = 16
RADIO_SIZE = 13
RADIO_DOT_INSET = 3.5
RADIO_GAP = 4
DWM_USE_DARK_TITLE_BAR = 20
DWM_WINDOW_CORNERS = 33
DWM_SQUARE_CORNERS = 1
CLASS_ICONS = (-14, -34)
EXTENDED_STYLE = -20
DIALOG_FRAME = 0x0001
# Redraws the frame and leaves the size, position, order and focus alone.
FRAME_CHANGED_ONLY = 0x0037


def _claim_sharp_text() -> float:
    """Windows stretches a window, and blurs its text, unless the program says it scales itself."""
    if sys.platform != "win32":
        return 1.0
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
    return ctypes.windll.shcore.GetScaleFactorForDevice(0) / 100


# This must run before the first window opens.
DISPLAY_SCALE = _claim_sharp_text()


def px(length: float) -> int:
    return round(length * DISPLAY_SCALE)


# Without these, the image adds its border to the padding and a widget can't be smaller than its image.
STRETCHED = {"border": px(FIXED_EDGE), "padding": 0, "width": 2 * px(FIXED_EDGE), "height": 2 * px(FIXED_EDGE)}


class Theme:
    """Styles every ttk widget with drawn images, which macOS shows as they are. Its own buttons ignore colors."""

    def __init__(self, root: tk.Tk):
        self._root = root
        self._style = ttk.Style(root)
        self._style.theme_use("clam")
        # Tk shows an image only while Python still holds a reference to it.
        self._images: list[ImageTk.PhotoImage] = []
        self.icons = {name: self._keep(draw_icon(name, px(ICON_SIZE))) for name in DRAW_BY_NAME}
        root.config(bg=WINDOW_BACKGROUND)
        self._style.configure(".", background=WINDOW_BACKGROUND, foreground=TEXT_COLOR, font=FONT)
        self._style_buttons()
        self._style_entries()
        self._style_radios()
        self._style_boxes()
        self._style_title_bar()

    def _keep(self, image: Image.Image) -> ImageTk.PhotoImage:
        photo = ImageTk.PhotoImage(image, master=self._root)
        self._images.append(photo)
        return photo

    def _add_element(self, name: str, default: Image.Image, *by_state: tuple, **options) -> None:
        states = [(*states, self._keep(image)) for *states, image in by_state]
        self._style.element_create(name, "image", self._keep(default), *states, sticky=tk.NSEW, **options)

    def _style_buttons(self) -> None:
        self._add_element(
            "Drawn.button",
            _draw_box(BUTTON_BACKGROUND, BORDER_COLOR),
            ("disabled", _draw_box(DISABLED_BACKGROUND, BORDER_COLOR)),
            ("focus", _draw_box(BUTTON_BACKGROUND, FOCUS_COLOR)),
            ("active", _draw_box(HOVERED_BUTTON_BACKGROUND, BORDER_COLOR)),
            **STRETCHED,
        )
        self._style.layout(BUTTON_STYLE, _nest("Drawn.button", "Button.padding", "Button.label"))
        self._style.configure(BUTTON_STYLE, padding=(px(9), px(3)), anchor=tk.CENTER, width=0)
        self._style.configure(ICON_BUTTON_STYLE, padding=px(4))
        self._style.configure(ACCENT_BUTTON_STYLE, foreground=ACCENT_BLUE)
        for style_name in (BUTTON_STYLE, ACCENT_BUTTON_STYLE):
            self._style.map(style_name, foreground=[("disabled", DISABLED_TEXT_COLOR)], background=[])

    def _style_entries(self) -> None:
        self._add_element(
            "Drawn.field",
            _draw_box(BOX_BACKGROUND, BORDER_COLOR, BOTTOM_LINE_COLOR),
            ("disabled", _draw_box(DISABLED_BACKGROUND, BORDER_COLOR)),
            ("focus", _draw_box(BOX_BACKGROUND, BORDER_COLOR, ACCENT_BLUE)),
            **STRETCHED,
        )
        self._style.layout("TEntry", _nest("Drawn.field", "Entry.padding", "Entry.textarea"))
        self._style.configure(
            "TEntry", padding=(px(6), px(3)), insertcolor=TEXT_COLOR, selectbackground=SELECTION_COLOR
        )
        self._style.map("TEntry", foreground=[("disabled", DISABLED_ENTRY_TEXT_COLOR)])

    def _style_radios(self) -> None:
        self._add_element(
            "Round.indicator",
            _draw_radio(MUTED_TEXT_COLOR),
            ("disabled", "selected", _draw_radio(DISABLED_TEXT_COLOR, DISABLED_TEXT_COLOR)),
            ("disabled", _draw_radio(DISABLED_TEXT_COLOR)),
            ("selected", _draw_radio(ACCENT_BLUE, ACCENT_BLUE)),
            ("focus", _draw_radio(TEXT_COLOR)),
        )
        self._style.layout(
            "TRadiobutton",
            [("Round.indicator", {"side": tk.LEFT, "sticky": ""}), ("Radiobutton.label", {"side": tk.LEFT})],
        )
        self._style.map("TRadiobutton", foreground=[("disabled", DISABLED_TEXT_COLOR)], background=[])

    def _style_boxes(self) -> None:
        self._add_element(
            "Drawn.box",
            _draw_box(BOX_BACKGROUND, BORDER_COLOR, BOTTOM_LINE_COLOR),
            **STRETCHED,
        )
        self._style.layout(BOX_STYLE, _nest("Drawn.box"))

    def _style_title_bar(self) -> None:
        self._root.update_idletasks()
        if sys.platform == "darwin":
            self._root.tk.call("::tk::unsupported::MacWindowStyle", "appearance", self._root, "darkaqua")
        elif sys.platform == "win32":
            window = ctypes.windll.user32.GetParent(self._root.winfo_id())
            for attribute, value in ((DWM_USE_DARK_TITLE_BAR, 1), (DWM_WINDOW_CORNERS, DWM_SQUARE_CORNERS)):
                setting = ctypes.c_int(value)
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    window, attribute, ctypes.byref(setting), ctypes.sizeof(setting)
                )
            _remove_title_bar_icon(window)


def _remove_title_bar_icon(window: int) -> None:
    """Windows leaves out the icon and its space only for a dialog frame whose window class has no icon either."""
    user32 = ctypes.windll.user32
    style = user32.GetWindowLongW(window, EXTENDED_STYLE)
    user32.SetWindowLongW(window, EXTENDED_STYLE, style | DIALOG_FRAME)
    # Clearing these before the frame changes makes Windows draw its own icon.
    for icon in CLASS_ICONS:
        user32.SetClassLongPtrW(ctypes.c_void_p(window), icon, None)
    user32.SetWindowPos(window, None, 0, 0, 0, 0, FRAME_CHANGED_ONLY)


def _nest(*elements: str) -> list:
    """A ttk layout with each element inside the one before it."""
    *outer, innermost = elements
    layout = [(innermost, {"sticky": tk.NSEW})]
    for element in reversed(outer):
        layout = [(element, {"sticky": tk.NSEW, "children": layout})]
    return layout


def _draw_box(fill: str, border: str, bottom_line: str | None = None) -> Image.Image:
    side = 2 * px(FIXED_EDGE) + TILE_SIZE
    image = Image.new("RGB", (side, side), fill)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, side - 1, side - 1), outline=border, width=px(1))
    if bottom_line is not None:
        draw.rectangle((0, side - px(1), side - 1, side - 1), bottom_line)
    return image


def _draw_radio(ring: str, dot: str | None = None) -> Image.Image:
    side, gap = px(RADIO_SIZE), px(RADIO_GAP)
    image = Image.new("RGB", ((side + gap) * SMOOTHING, side * SMOOTHING), WINDOW_BACKGROUND)
    draw = ImageDraw.Draw(image)
    last = side * SMOOTHING - 1
    draw.ellipse((0, 0, last, last), WINDOW_BACKGROUND, ring, px(1) * SMOOTHING)
    if dot is not None:
        inset = px(RADIO_DOT_INSET) * SMOOTHING
        draw.ellipse((inset, inset, last - inset, last - inset), dot)
    return image.resize((side + gap, side), Image.Resampling.LANCZOS)
