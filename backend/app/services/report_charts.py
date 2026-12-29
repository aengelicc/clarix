"""Charts for the PDF and Word reports.

A chart is a list of simple shapes. The PDF draws them as vectors, and Word gets
them as a picture, so both files show the same chart. Sizes are in points, from
the top left corner.
"""
import io
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Literal

FONTS = Path(__file__).parent.parent / "data" / "fonts"
FONT_FILES = {"sans": "IBMPlexSans-Regular.ttf", "bold": "IBMPlexSans-SemiBold.ttf", "mono": "IBMPlexMono-Regular.ttf"}

INK, MUTED, LINE, NAVY = "#1b2433", "#5a6677", "#dfe4ea", "#13233f"
# From dark to light, because severity is an order. Every use has a label too.
SEVERITY_COLORS = {"critical": "#8f1d18", "high": "#cf3f2a", "medium": "#ee9558", "low": "#9aa7b8", "info": "#c5ccd6"}
_PICTURE_SCALE = 4  # pixels for each point, about 290 dpi
_BAR = 14.0

Anchor = Literal["start", "middle", "end"]


@dataclass
class Rect:
    x: float
    y: float
    width: float
    height: float
    color: str
    radius: float = 0


@dataclass
class Text:
    x: float
    y: float  # of the baseline
    text: str
    size: float = 8.5
    color: str = INK
    bold: bool = False
    anchor: Anchor = "start"


@dataclass
class Chart:
    width: float
    height: float
    description: str  # the numbers in words, for people who cannot see the chart
    shapes: list[Rect | Text] = field(default_factory=list)


@dataclass
class Part:
    label: str
    value: int
    color: str


@cache
def _font(name: str, size: float):
    from PIL import ImageFont
    return ImageFont.truetype(str(FONTS / FONT_FILES[name]), size)


def text_width(text: str, size: float, bold: bool = False) -> float:
    return _font("bold" if bold else "sans", 100).getlength(text) * size / 100


def _fit(text: str, size: float, width: float) -> str:
    """Shorten from the left, because the end of a path says most."""
    if text_width(text, size) <= width:
        return text
    while text and text_width("…" + text, size) > width:
        text = text[1:]
    return "…" + text


def _on(color: str) -> str:
    """Text that can be read on this color."""
    r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
    return INK if 0.299 * r + 0.587 * g + 0.114 * b > 135 else "#ffffff"


def _legend(chart: Chart, parts: Sequence[Part], y: float, with_values: bool) -> float:
    """Draw the legend and return where it ends."""
    x = 0.0
    for p in parts:
        label = f"{p.label}: {p.value:,}" if with_values else p.label
        width = 12 + text_width(label, 8.5) + 16
        if x and x + width - 16 > chart.width:
            x, y = 0.0, y + 14
        chart.shapes += [Rect(x, y, 8, 8, p.color, 2), Text(x + 12, y + 7.2, label, color=MUTED)]
        x += width
    return y + 14


def _segments(chart: Chart, parts: Sequence[Part], x: float, y: float, width: float, height: float, total: int, numbers: bool) -> None:
    """One bar cut into parts, with a small gap between them."""
    shown = [p for p in parts if p.value]
    if not shown or not total:
        return
    room = width - 1.5 * (len(shown) - 1)
    sizes = [max(1.5, room * p.value / total) for p in shown]
    # The smallest parts are drawn wider than they are, so the widest one gives that back.
    over = sum(sizes) - room * sum(p.value for p in shown) / total
    sizes[sizes.index(max(sizes))] -= over
    for p, size in zip(shown, sizes, strict=True):
        chart.shapes.append(Rect(x, y, size, height, p.color, min(2.5, size / 2)))
        label = f"{p.value:,}"
        if numbers and text_width(label, 9, True) + 10 < size:
            chart.shapes.append(Text(x + 5, y + height / 2 + 3.2, label, 9, _on(p.color), True))
        x += size + 1.5


def whole(parts: Sequence[Part], width: float) -> Chart:
    """One bar for a whole that is split into parts, with the numbers in the legend."""
    total = sum(p.value for p in parts)
    chart = Chart(width, 0, ", ".join(f"{p.label}: {p.value:,}" for p in parts))
    _segments(chart, parts, 0, 0, width, 24, total, True)
    chart.height = _legend(chart, [p for p in parts if p.value], 32, True) - 2
    return chart


def bars(parts: Sequence[Part], width: float, label_width: float = 78) -> Chart:
    """A bar for each part, from one baseline, with its number at the end."""
    top = max((p.value for p in parts), default=0) or 1
    chart = Chart(width, 22 * len(parts), ", ".join(f"{p.label}: {p.value:,}" for p in parts))
    room = width - label_width - 42
    for n, p in enumerate(parts):
        y = 22 * n + 4
        chart.shapes.append(Text(label_width - 8, y + 10, _fit(p.label, 8.5, label_width - 8), anchor="end"))
        size = max(1.5, room * p.value / top) if p.value else 0
        if size:
            radius = min(2.5, size / 2)
            chart.shapes += [Rect(label_width, y, size, _BAR, p.color, radius), Rect(label_width, y, size - radius, _BAR, p.color)]
        chart.shapes.append(Text(label_width + size + 5, y + 10, f"{p.value:,}", 8.5, bold=True))
    chart.shapes.append(Rect(label_width - 0.75, 0, 0.75, chart.height, LINE))
    return chart


def stacked(rows: Sequence[tuple[str, Sequence[Part]]], width: float, label_width: float = 120, share: bool = False) -> Chart:
    """A bar for each row, cut into the same kinds of parts. With `share`, every bar has the full length."""
    used = {p.label for _, parts in rows for p in parts if p.value}
    names = {p.label: p for _, parts in rows for p in parts if p.label in used}
    chart = Chart(width, 0, "; ".join(f"{name}: " + ", ".join(f"{p.label} {p.value:,}" for p in parts if p.value) for name, parts in rows))
    y = _legend(chart, [Part(p.label, 0, p.color) for p in names.values()], 0, False) + 6
    totals = [sum(p.value for p in parts) for _, parts in rows]
    room = width - label_width - 40
    for (name, parts), total in zip(rows, totals, strict=True):
        chart.shapes.append(Text(label_width - 8, y + 10, _fit(name, 8.5, label_width - 8), anchor="end"))
        size = room if share else room * total / (max(totals) or 1)
        _segments(chart, parts, label_width, y, max(size, 3) if total else 0, _BAR, total, share)
        chart.shapes.append(Text(label_width + size + 5, y + 10, f"{total:,}", 8.5, bold=True))
        y += 22
    chart.height = y
    return chart


def score(value: int, width: float) -> Chart:
    """The risk score on its scale. The worst security finding decides the band."""
    bands = (("Low", 1, "low"), ("Medium", 25, "medium"), ("High", 50, "high"), ("Critical", 75, "critical"))
    now = next((name for name, start, _ in reversed(bands) if value >= start), "None")
    chart = Chart(width, 56, f"Risk score {value} of 100, in the band {now}")
    at = min(max(width * value / 100, 2.5), width - 2.5)
    for n, (name, _, severity) in enumerate(bands):
        x = width / 4 * n
        chart.shapes.append(Rect(x + (0.75 if n else 0), 22, width / 4 - 1.5, 12, SEVERITY_COLORS[severity], 2.5))
        chart.shapes.append(Text(x + width / 8, 47, name, 8.5, INK if name == now else MUTED, name == now, "middle"))
    label = f"{value}"
    middle = min(max(at, text_width(label, 13, True) / 2), width - text_width(label, 13, True) / 2)
    chart.shapes += [Rect(at - 2.5, 18, 5, 20, "#ffffff", 2.5), Rect(at - 1.25, 16, 2.5, 22, INK, 1.25),
                     Text(middle, 12, label, 13, bold=True, anchor="middle")]
    return chart


def draw_pdf(chart: Chart, canvas, fonts: dict[str, str]) -> None:
    """Draw on a ReportLab canvas, whose origin is at the bottom left of the chart."""
    for s in chart.shapes:
        canvas.setFillColor(s.color)
        if isinstance(s, Rect):
            canvas.roundRect(s.x, chart.height - s.y - s.height, s.width, s.height, s.radius, stroke=0, fill=1)
        else:
            canvas.setFont(fonts["bold" if s.bold else "sans"], s.size)
            draw = {"start": canvas.drawString, "middle": canvas.drawCentredString, "end": canvas.drawRightString}[s.anchor]
            draw(s.x, chart.height - s.y, s.text)


def draw_png(chart: Chart) -> bytes:
    from PIL import Image, ImageDraw
    k = _PICTURE_SCALE
    image = Image.new("RGB", (math.ceil(chart.width * k), math.ceil(chart.height * k)), "#ffffff")
    draw = ImageDraw.Draw(image)
    for s in chart.shapes:
        if isinstance(s, Rect):
            draw.rounded_rectangle((s.x * k, s.y * k, (s.x + s.width) * k - 1, (s.y + s.height) * k - 1), s.radius * k, s.color)
        else:
            draw.text((s.x * k, s.y * k), s.text, s.color, _font("bold" if s.bold else "sans", s.size * k),
                      {"start": "ls", "middle": "ms", "end": "rs"}[s.anchor])
    out = io.BytesIO()
    image.save(out, "PNG", optimize=True)
    return out.getvalue()
