"""White button icons, drawn on a 24-unit grid. Drawing them large and shrinking them smooths the edges."""

from collections.abc import Callable, Sequence

from PIL import Image, ImageDraw

GRID_UNITS = 24
PIXELS_PER_UNIT = 16
LINE_UNITS = 2
ICON_COLOR = "white"
BAR_UNITS = 3
BAR_GAP_UNITS = 5
QUIET_BAR_UNITS = 6

Points = list[tuple[float, float]]


class _Pen:
    def __init__(self, image: Image.Image):
        self._draw = ImageDraw.Draw(image)

    def line(self, points: Points) -> None:
        self._draw.line(_scale(points), ICON_COLOR, LINE_UNITS * PIXELS_PER_UNIT, joint="curve")

    def shape(self, points: Points) -> None:
        self._draw.polygon(_scale(points), ICON_COLOR)

    def bar(self, corners: Points) -> None:
        self._draw.rounded_rectangle(_scale(corners), BAR_UNITS * PIXELS_PER_UNIT / 2, ICON_COLOR)

    def pill(self, corners: Points, radius: float) -> None:
        self._draw.rounded_rectangle(
            _scale(corners), radius * PIXELS_PER_UNIT, outline=ICON_COLOR, width=LINE_UNITS * PIXELS_PER_UNIT
        )

    def lower_half_circle(self, corners: Points) -> None:
        self._draw.arc(_scale(corners), 0, 180, ICON_COLOR, LINE_UNITS * PIXELS_PER_UNIT)


def _scale(points: Points) -> Points:
    return [(x * PIXELS_PER_UNIT, y * PIXELS_PER_UNIT) for x, y in points]


def _draw_plus(pen: _Pen) -> None:
    pen.line([(12, 3), (12, 21)])
    pen.line([(3, 12), (21, 12)])


def _draw_cross(pen: _Pen) -> None:
    pen.line([(5, 5), (19, 19)])
    pen.line([(19, 5), (5, 19)])


def _draw_microphone(pen: _Pen) -> None:
    pen.pill([(7, 1), (17, 16)], radius=5)
    pen.lower_half_circle([(3.5, 3), (20.5, 20)])
    pen.line([(12, 19), (12, 22)])
    pen.line([(7, 22), (17, 22)])


def _draw_play(pen: _Pen) -> None:
    pen.shape([(6, 4), (20, 12), (6, 20)])


def _draw_download(pen: _Pen) -> None:
    pen.line([(12, 2), (12, 15)])
    pen.line([(6.5, 10), (12, 15.5), (17.5, 10)])
    pen.line([(4, 14), (4, 22)])
    pen.line([(20, 14), (20, 22)])
    pen.line([(3, 21), (21, 21)])


DRAW_BY_NAME: dict[str, Callable[[_Pen], None]] = {
    "attach": _draw_plus,
    "remove": _draw_cross,
    "record": _draw_microphone,
    "play": _draw_play,
    "download": _draw_download,
}


def draw_icon(name: str, size: int) -> Image.Image:
    side = GRID_UNITS * PIXELS_PER_UNIT
    image = Image.new("RGBA", (side, side), (255, 255, 255, 0))
    DRAW_BY_NAME[name](_Pen(image))
    return image.resize((size, size), Image.Resampling.LANCZOS)


def draw_sound_bars(loudnesses: Sequence[float], height: int) -> Image.Image:
    """One bar for each loudness from 0 to 1."""
    step = BAR_UNITS + BAR_GAP_UNITS
    units_wide = step * len(loudnesses) - BAR_GAP_UNITS
    image = Image.new("RGBA", (units_wide * PIXELS_PER_UNIT, GRID_UNITS * PIXELS_PER_UNIT), (255, 255, 255, 0))
    pen = _Pen(image)
    for index, loudness in enumerate(loudnesses):
        left = index * step
        # The square root lifts normal speech, which is far quieter than the loudest sound a microphone takes.
        length = QUIET_BAR_UNITS + loudness**0.5 * (GRID_UNITS - QUIET_BAR_UNITS)
        top = (GRID_UNITS - length) / 2
        pen.bar([(left, top), (left + BAR_UNITS, top + length)])
    return image.resize((round(height * units_wide / GRID_UNITS), height), Image.Resampling.LANCZOS)
