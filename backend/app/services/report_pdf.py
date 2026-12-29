"""Writes a report as PDF, with ReportLab.

The pages are laid out once, because a report can have hundreds of them. The
table of contents comes before the sections it lists, so its page numbers are a
separate drawing that is filled in at the end.
"""
import io
from collections.abc import Iterable, Iterator
from functools import cache
from html import escape
from typing import Any

from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    LongTable,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
)
from reportlab.platypus import Table as Grid

from app.services import report_content as rc
from app.services.report_charts import FONT_FILES, FONTS, INK, LINE, MUTED, NAVY, SEVERITY_COLORS, Chart, draw_pdf

_MARGIN = 54.0
_FONT = {"sans": "ClarixSans", "bold": "ClarixSans-Bold", "mono": "ClarixMono"}
_PALE = "#f4f6f9"
_ROWS = 200  # in one table, because a very long one is slow to split into pages
_TOC_ROW = 21.0


@cache
def _characters() -> frozenset[int]:
    """Register the fonts, and return the characters that all of them have."""
    known = []
    for name, file in FONT_FILES.items():
        font = TTFont(_FONT[name], str(FONTS / file))
        pdfmetrics.registerFont(font)
        known.append(set(font.face.charToGlyph))
    pdfmetrics.registerFontFamily(_FONT["sans"], normal=_FONT["sans"], bold=_FONT["bold"], italic=_FONT["sans"], boldItalic=_FONT["bold"])
    return frozenset(set.intersection(*known))


def _style(name: str, font: str = "sans", size: float = 9, leading: float = 12.5, color: str = INK, **more: Any) -> ParagraphStyle:
    return ParagraphStyle(name, fontName=_FONT[font], fontSize=size, leading=leading, textColor=HexColor(color), **more)


_S = {s.name: s for s in (
    _style("body", spaceAfter=6), _style("note", size=8, leading=11, color=MUTED, spaceAfter=6),
    _style("lead", "bold", 13.5, 18.5, NAVY, spaceAfter=5), _style("label", "bold", 8.5, 11, MUTED, spaceBefore=4, spaceAfter=3),
    _style("h1", "bold", 17, 22, NAVY, spaceBefore=16, spaceAfter=6), _style("h2", "bold", 11.5, 15, NAVY, spaceBefore=10, spaceAfter=4),
    _style("bullet", leftIndent=12, bulletIndent=2, spaceAfter=3),
    _style("cell", size=8, leading=10.5), _style("cell-mono", "mono", 7, 10), _style("head", "bold", 8, 10.5, "#ffffff"),
    _style("tile", "bold", 21, 25), _style("tile-label", size=8, leading=10.5, color=MUTED),
    _style("place", "mono", 7.5, 10.5), _style("tags", size=7.5, leading=10, color=MUTED, spaceAfter=2),
    _style("finding", size=8.5, leading=11.5, spaceAfter=2), _style("extra", size=8, leading=10.8, color="#38445a", leftIndent=10, spaceAfter=1.5),
)}


class _Banner(Flowable):
    """Color up to the edges of the first page."""

    def __init__(self, banner: rc.Banner, clean):
        super().__init__()
        self.banner, self.clean = banner, clean

    def wrap(self, width, height):
        self.name = Paragraph(self.clean(self.banner.project), _style("name", "bold", 21, 25, "#ffffff"))
        _, self.name_height = self.name.wrap(width, height)
        self.width, self.height = width, 40 + self.name_height
        return width, self.height + 12

    def draw(self):
        c = self.canv
        c.saveState()
        c.setFillColor(HexColor(NAVY))
        c.rect(-_MARGIN, 12, letter[0], self.height + _MARGIN, stroke=0, fill=1)
        c.setFillColor(HexColor("#cf3f2a"))
        c.rect(-_MARGIN, 12, letter[0], 3, stroke=0, fill=1)
        c.setFillColor(HexColor("#b6c6de"))
        c.setFont(_FONT["bold"], 9)
        c.drawString(0, self.height + 14, self.banner.title)
        c.drawRightString(self.width, self.height + 14, "Clarix")
        self.name.drawOn(c, 0, self.height + 6 - self.name_height)
        c.setFillColor(HexColor("#dce4f0"))
        c.setFont(_FONT["sans"], 8.5)
        c.drawString(0, 26, "   |   ".join(self.banner.details))
        c.restoreState()


class _Drawing(Flowable):
    def __init__(self, chart: Chart):
        super().__init__()
        self.chart, self.width, self.height = chart, chart.width, chart.height

    def draw(self):
        draw_pdf(self.chart, self.canv, _FONT)


class _Heading(Paragraph):
    """A heading that also becomes a bookmark."""

    def __init__(self, text: str, level: int, key: str, plain: str):
        super().__init__(text, _S[f"h{level}"])
        self.level, self.key, self.plain = level, key, plain
        self.keepWithNext = True


class _FindingHead(Flowable):
    """The severity, number and place of a finding, under a thin line."""

    def __init__(self, number: int, severity: str, place: str):
        super().__init__()
        self.number, self.severity = number, severity
        self.place = Paragraph(place, _S["place"])
        self.keepWithNext = True

    def getSpaceBefore(self):
        return 7

    def wrap(self, width, height):
        self.width = width
        _, h = self.place.wrap(width - 92, height)
        self.height = max(h, 12) + 6
        return width, self.height

    def draw(self):
        c, top = self.canv, self.height
        c.bookmarkHorizontal(f"f{self.number}", 0, top)
        c.setFillColor(HexColor(LINE))
        c.rect(0, top - 0.6, self.width, 0.6, stroke=0, fill=1)
        color = SEVERITY_COLORS[self.severity]
        c.setFillColor(HexColor(color))
        c.roundRect(0, top - 17, 46, 12, 2.5, stroke=0, fill=1)
        c.setFillColor(white if self.severity in ("critical", "high") else HexColor(INK))
        c.setFont(_FONT["bold"], 7)
        c.drawCentredString(23, top - 13.4, self.severity.capitalize())
        c.setFillColor(HexColor(MUTED))
        c.drawString(52, top - 13.4, f"#{self.number}")
        self.place.drawOn(c, 92, top - 5.5 - self.place.height)


class _Contents(Flowable):
    def __init__(self, sections: list[tuple[str, str]]):
        super().__init__()
        self.sections = sections

    def wrap(self, width, height):
        self.width, self.height = width, _TOC_ROW * len(self.sections)
        return width, self.height

    def draw(self):
        c = self.canv
        for n, (key, title) in enumerate(self.sections):
            y = self.height - _TOC_ROW * (n + 1)
            c.setFillColor(HexColor(INK))
            c.setFont(_FONT["sans"], 10)
            c.drawString(0, y + 7, title)
            c.setFillColor(HexColor(LINE))
            c.rect(0, y, self.width, 0.6, stroke=0, fill=1)
            c.linkRect("", key, (0, y, self.width, y + _TOC_ROW), relative=1, thickness=0)
        c.doForm("page-numbers")


class _Template(BaseDocTemplate):
    def __init__(self, out: io.BytesIO, title: str, footer: str):
        super().__init__(out, pagesize=letter, leftMargin=_MARGIN, rightMargin=_MARGIN, topMargin=_MARGIN, bottomMargin=_MARGIN,
                         title=title, author="Clarix", lang="en-US")
        self.pages: dict[str, int] = {}
        self.footer = footer
        frame = Frame(_MARGIN, _MARGIN, rc.PAGE_WIDTH, letter[1] - 2 * _MARGIN, 0, 0, 0, 0)
        self.addPageTemplates(PageTemplate(frames=[frame], onPage=self._footer))

    def _footer(self, c, _) -> None:
        c.saveState()
        c.setFillColor(HexColor(MUTED))
        c.setFont(_FONT["sans"], 7.5)
        c.drawString(_MARGIN, 30, self.footer)
        c.drawRightString(letter[0] - _MARGIN, 30, f"Page {c.getPageNumber()}")
        c.restoreState()

    def afterFlowable(self, flowable) -> None:
        if isinstance(flowable, _Heading):
            self.pages[flowable.key] = self.canv.getPageNumber()
            self.canv.bookmarkPage(flowable.key, "XYZ", left=0, top=min(letter[1], self.frame._y + flowable.height + 20))
            self.canv.addOutlineEntry(flowable.plain, flowable.key, flowable.level - 1, closed=True)


class _Writer:
    def __init__(self, document: rc.Document):
        self.known = _characters()
        self.document = document
        self.sections = [(f"s{n}", b.text) for n, b in enumerate(document.blocks) if isinstance(b, rc.Heading) and b.level == 1 and b.text != "Contents"]

    def plain(self, text: str) -> str:
        """Text with only characters that the fonts can show."""
        return "".join(ch if ord(ch) in self.known or ch == "\n" else " " if ch.isspace() else "?" if ch.isprintable() else "" for ch in text)

    def markup(self, text: str) -> str:
        return escape(self.plain(text)).replace("\n", "<br/>")

    def paragraph(self, text: str, style: str) -> Paragraph:
        return Paragraph(self.markup(text), _S[style])

    def picture(self, picture: rc.Picture) -> list[Flowable]:
        chart = picture.chart
        for shape in chart.shapes:
            if hasattr(shape, "text"):
                shape.text = self.plain(shape.text)
        return [self.paragraph(picture.title, "label"), Spacer(0, 3), _Drawing(chart), Spacer(0, 8)]

    def table(self, table: rc.Table) -> Iterator[Flowable]:
        look: list[tuple] = [
            ("BACKGROUND", (0, 0), (-1, 0), HexColor(NAVY)), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LINEBELOW", (0, 1), (-1, -1), 0.5, HexColor(LINE)), ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        head = [self.paragraph(h, "head") for h in table.head]
        for start in range(0, len(table.rows), _ROWS):
            rows = [[self.paragraph(cell, "cell-mono" if n in table.mono else "cell") for n, cell in enumerate(row)]
                    for row in table.rows[start:start + _ROWS]]
            yield LongTable([head, *rows], [rc.PAGE_WIDTH * w for w in table.widths], repeatRows=1, splitInRow=1, style=look, hAlign="LEFT")
        yield Spacer(0, 8)

    def tiles(self, tiles: rc.Tiles) -> Flowable:
        n, gap = len(tiles.items), 8.0
        width = (rc.PAGE_WIDTH - gap * (n - 1)) / n
        cells: list[Any] = []
        look: list[tuple] = [("LEFTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                             ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, tile in enumerate(tiles.items):
            cells += [[self.paragraph(tile.value, "tile"), self.paragraph(tile.label, "tile-label")], ""]
            look += [("BACKGROUND", (2 * i, 0), (2 * i, 0), HexColor(_PALE)),
                     ("LINEABOVE", (2 * i, 0), (2 * i, 0), 2.5, HexColor(SEVERITY_COLORS.get(tile.severity, NAVY)))]
        return Grid([cells[:-1]], [x for _ in range(n) for x in (width, gap)][:-1], style=look, spaceBefore=9, spaceAfter=9)

    def risks(self, risks: rc.Risks) -> Flowable:
        rows, look = [], [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                          ("LINEBELOW", (0, 0), (-1, -1), 0.5, HexColor(LINE))]
        for n, r in enumerate(risks.items):
            rows.append([self.paragraph(r.severity.capitalize(), "tile-label"), [
                self.paragraph(r.text, "cell"),
                Paragraph(f"<font name='{_FONT['mono']}' size='7'>{self.markup(r.place)}</font>&nbsp; {self.markup(r.evidence)}", _S["tile-label"])],
                Paragraph(f"<a href='#f{r.number}'><u>#{r.number}</u></a>", _S["tile-label"])])
            look.append(("LINEBEFORE", (0, n), (0, n), 3, HexColor(SEVERITY_COLORS[r.severity])))
        return Grid(rows, [48, rc.PAGE_WIDTH - 88, 40], style=look, spaceAfter=9)

    def box(self, box: rc.Box) -> Flowable:
        text = [Paragraph(f"<font name='{_FONT['bold']}'>{self.markup(box.title)}</font>", _S["cell"]), self.paragraph(box.text, "cell")]
        return Grid([[text]], [rc.PAGE_WIDTH], style=[
            ("BACKGROUND", (0, 0), (-1, -1), HexColor("#fdf6e7")), ("LINEBEFORE", (0, 0), (0, -1), 3, HexColor("#e2a93b")),
            ("LEFTPADDING", (0, 0), (-1, -1), 11), ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)])

    def finding(self, f: rc.Finding) -> Iterator[Flowable]:
        yield _FindingHead(f.number, f.severity, self.markup(f.place))
        tags = self.paragraph("  |  ".join(f.tags), "tags")
        tags.keepWithNext = True
        yield tags
        yield self.paragraph(f.text, "finding")
        for label, text in f.extra:
            yield Paragraph(f"<font name='{_FONT['bold']}'>{self.markup(label)}:</font> {self.markup(text)}", _S["extra"])

    def story(self, blocks: Iterable[rc.Block]) -> Iterator[Flowable]:
        for n, block in enumerate(blocks):
            match block:
                case rc.Banner():
                    yield _Banner(block, self.plain_markup)
                case rc.Heading(text, level, new_page):
                    yield PageBreak() if new_page else CondPageBreak(90)
                    yield _Heading(self.markup(text), level, f"s{n}", self.plain(text))
                case rc.Para(text, style):
                    paragraph = self.paragraph(text, style)
                    paragraph.keepWithNext = style in ("label", "note")
                    yield paragraph
                case rc.Bullets(items):
                    for item in items:
                        yield Paragraph(self.markup(item), _S["bullet"], bulletText="•")
                    yield Spacer(0, 4)
                case rc.Tiles():
                    yield self.tiles(block)
                case rc.Picture():
                    yield CondPageBreak(block.chart.height + 30)
                    yield from self.picture(block)
                case rc.Pair(left, right):
                    yield Grid([[self.picture(left), "", self.picture(right)]], [left.chart.width, 24, right.chart.width], style=[
                        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)])
                case rc.Box():
                    yield self.box(block)
                case rc.Risks():
                    yield self.risks(block)
                case rc.Table():
                    yield from self.table(block)
                case rc.Finding():
                    yield from self.finding(block)
                case rc.Contents():
                    yield _Contents(self.sections)

    plain_markup = markup

    def write(self) -> bytes:
        out = io.BytesIO()
        template = _Template(out, self.plain(self.document.title), self.plain(
            f"{self.document.project}, scan of {self.document.date}. Evidence of what a scan found, not a certificate."))
        sections, plain = self.sections, self.plain

        class Numbers(Flowable):
            """Fills in the page numbers of the contents, once they are known."""

            def wrap(self, width, height):
                return 0, 0

            def draw(self):
                c, height = self.canv, _TOC_ROW * len(sections)
                c.beginForm("page-numbers", 0, 0, rc.PAGE_WIDTH, height)
                c.setFillColor(HexColor(MUTED))
                c.setFont(_FONT["sans"], 10)
                for n, (key, _) in enumerate(sections):
                    c.drawRightString(rc.PAGE_WIDTH, height - _TOC_ROW * (n + 1) + 7, plain(str(template.pages[key])))
                c.endForm()

        template.build([*self.story(self.document.blocks), Numbers()])
        return out.getvalue()


def write_pdf(document: rc.Document) -> bytes:
    return _Writer(document).write()
