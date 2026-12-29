"""Writes a report as a Word file, with python-docx. It has the same content as the PDF."""
import io
import re
from collections.abc import Sequence
from typing import Any

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from docx.text.paragraph import Paragraph

from app.services import report_content as rc
from app.services.report_charts import INK, LINE, MUTED, NAVY, SEVERITY_COLORS, draw_png

_PALE = "#f4f6f9"
# Both come with Windows and macOS. Calibri and Consolas only come with Office, which other programs on a Mac cannot use:
# Quick Look then shows a serif font.
_MONO = "Courier New"
_FONT = "Arial"


def _clean(text: str) -> str:
    return re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "\ufffd", text)


def _element(name: str, /, **attributes: Any):
    element = OxmlElement(f"w:{name}")
    for key, value in attributes.items():
        element.set(qn(f"w:{key}"), str(value))
    return element


def _set_fonts(properties, name: str) -> None:
    """One font for every kind of text. A theme would come before the name, so it goes."""
    fonts = properties.get_or_add_rFonts()
    fonts.attrib.clear()
    for kind in ("ascii", "hAnsi", "eastAsia", "cs"):
        fonts.set(qn(f"w:{kind}"), name)


def _shade(cell, color: str) -> None:
    cell._tc.get_or_add_tcPr().append(_element("shd", val="clear", color="auto", fill=color[1:]))


def _borders(cell, **edges: tuple[float, str]) -> None:
    """`edges` are top, left, bottom or right, each with a width in points and a color."""
    box = _element("tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        if edge in edges:
            width, color = edges[edge]
            box.append(_element(edge, val="single", sz=round(width * 8), space=0, color=color[1:]))
    properties = cell._tc.get_or_add_tcPr()
    shade = properties.find(qn("w:shd"))
    if shade is None:
        properties.append(box)
    else:
        shade.addprevious(box)  # the order that Word expects


class _Writer:
    def __init__(self, document: rc.Document):
        self.source = document
        self.doc = Document()
        self.end = self.doc.element.body.sectPr
        self.styles: dict[str, Any] = {}
        self.bookmarks = 0
        self._set_up()

    def _set_up(self) -> None:
        section = self.doc.sections[0]
        section.page_width, section.page_height = Pt(612), Pt(792)
        section.left_margin = section.right_margin = Pt(54)
        section.top_margin, section.bottom_margin = Pt(50), Pt(50)
        self.doc.core_properties.title = _clean(self.source.title)[:255]
        self.doc.core_properties.author = "Clarix"
        for defaults in self.doc.styles.element.iter(qn("w:rPrDefault")):
            _set_fonts(defaults.find(qn("w:rPr")), _FONT)
        self._style("Normal", 10, INK, after=6, line=1.08)
        self._style("Heading 1", 18, NAVY, bold=True, before=16, after=6)
        self._style("Heading 2", 13, NAVY, bold=True, before=10, after=4)
        self._style("List Bullet", 10, INK, after=3)
        self._style("Report Note", 9, MUTED, after=6, keep=True)
        self._style("Report Lead", 15, NAVY, bold=True, after=5)
        self._style("Report Label", 9, MUTED, bold=True, before=6, after=3, keep=True)
        self._style("Report Cell", 9, INK, after=0)
        self._style("Report Small", 8.5, MUTED, after=0)
        self._style("Finding", 9, INK, before=8, after=0, keep=True)
        self._style("Finding Tags", 8.5, MUTED, after=2, keep=True)
        self._style("Finding Text", 9.5, INK, after=2)
        self._style("Finding Detail", 9, "#38445a", after=2, indent=10)
        borders = _element("pBdr")
        borders.append(_element("top", val="single", sz=4, space=4, color=LINE[1:]))
        properties = self.styles["Finding"].element.get_or_add_pPr()
        properties.insert_element_before(borders, "w:shd", "w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:jc", "w:outlineLvl")
        # python-docx starts from a file in the mode of Word 2010, which places tables differently from later versions.
        for setting in self.doc.settings.element.iter(qn("w:compatSetting")):
            if setting.get(qn("w:name")) == "compatibilityMode":
                setting.set(qn("w:val"), "15")
        self._footer(section)

    def _style(self, name: str, size: float, color: str, *, bold: bool = False, before: float = 0, after: float = 0, line: float = 1.0,
               keep: bool = False, indent: float = 0) -> None:
        known = self.doc.styles
        style = known[name] if name in known else known.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
        style.font.size, style.font.bold = Pt(size), bold
        style.font.color.rgb = RGBColor.from_string(color[1:].upper())
        _set_fonts(style.element.get_or_add_rPr(), _FONT)
        shape = style.paragraph_format
        shape.space_before, shape.space_after, shape.line_spacing = Pt(before), Pt(after), line
        if keep:
            shape.keep_with_next = True
        if indent:
            shape.left_indent = Pt(indent)
        self.styles[name] = style

    def _footer(self, section) -> None:
        paragraph = section.footer.paragraphs[0]
        paragraph.style = self.styles["Report Small"]
        paragraph.paragraph_format.tab_stops.add_tab_stop(Pt(rc.PAGE_WIDTH), WD_TAB_ALIGNMENT.RIGHT)
        self.run(paragraph, f"{self.source.project}, scan of {self.source.date}. Evidence of what a scan found, not a certificate.\tPage ", 8, MUTED)
        for part in (_element("fldChar", fldCharType="begin"), _element("instrText"), _element("fldChar", fldCharType="end")):
            if part.tag == qn("w:instrText"):
                part.text = "PAGE"
            self.run(paragraph, "", 8, MUTED)._r.append(part)

    # --- pieces

    def run(self, paragraph, text: str, size: float | None = None, color: str | None = None, bold: bool | None = None, mono: bool = False,
            fill: str | None = None):
        run = paragraph.add_run(_clean(text))
        if mono:
            _set_fonts(run._r.get_or_add_rPr(), _MONO)
        if size:
            run.font.size = Pt(size)
        if color:
            run.font.color.rgb = RGBColor.from_string(color[1:].upper())
        if bold is not None:
            run.font.bold = bold
        if fill:
            run._r.get_or_add_rPr().append(_element("shd", val="clear", color="auto", fill=fill[1:]))
        return run

    def new(self, style: str) -> Paragraph:
        """An empty paragraph at the end. In a long file this is many times faster than `add_paragraph`."""
        element = _element("p")
        self.end.addprevious(element)
        paragraph = Paragraph(element, self.doc._body)
        paragraph._p.style = self.styles[style].style_id
        return paragraph

    def paragraph(self, text: str, style: str) -> Paragraph:
        paragraph = self.new(style)
        self.run(paragraph, text)
        return paragraph

    def bookmark(self, paragraph, name: str) -> None:
        self.bookmarks += 1
        start = _element("bookmarkStart", id=self.bookmarks, name=name)
        first = paragraph._p.find(qn("w:r"))
        first.addprevious(start)
        paragraph._p.append(_element("bookmarkEnd", id=self.bookmarks))

    def link(self, paragraph, text: str, target: str, size: float, color: str) -> None:
        run = self.run(paragraph, text, size, color)
        link = _element("hyperlink", anchor=target, history=1)
        run._r.addprevious(link)
        link.append(run._r)

    def grid(self, rows: int, widths: Sequence[float], padding: tuple[int, int] = (60, 100)):
        """A table without borders. `padding` is above and below, then left and right, in twentieths of a point."""
        table = self.doc.add_table(rows, len(widths))
        table.autofit = False
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        margins = _element("tblCellMar")
        for edge, size in (("top", padding[0]), ("left", padding[1]), ("bottom", padding[0]), ("right", padding[1])):
            margins.append(_element(edge, w=size, type="dxa"))
        properties = table._tbl.tblPr
        # Word and LibreOffice go by this. Quick Look on a Mac ignores it and makes tables narrower.
        width = properties.find(qn("w:tblW"))
        width.set(qn("w:type"), "dxa")
        width.set(qn("w:w"), str(round(sum(widths) * 20)))
        properties.append(_element("tblInd", w=0, type="dxa"))
        properties.append(properties.find(qn("w:tblLayout")))  # the order that Word expects
        properties.append(margins)
        if (look := properties.find(qn("w:tblLook"))) is not None:
            properties.append(look)
        for column, width in zip(table.columns, widths, strict=True):
            column.width = Pt(width)
            for cell in column.cells:
                cell.width = Pt(width)
        return table

    def fill(self, cell, text: str, style: str = "Report Cell", **look: Any):
        paragraph = cell.paragraphs[0]
        if paragraph.runs or paragraph._p.find(qn("w:hyperlink")) is not None:
            paragraph = cell.add_paragraph()
        paragraph._p.style = self.styles[style].style_id
        self.run(paragraph, text, **look)
        return paragraph

    def gap(self, points: float = 6) -> None:
        shape = self.new("Normal").paragraph_format
        shape.space_after, shape.line_spacing = Pt(0), Pt(points)

    def picture(self, paragraph, picture: rc.Picture) -> None:
        shape = paragraph.add_run().add_picture(io.BytesIO(draw_png(picture.chart)), width=Pt(picture.chart.width))
        for side in "TBLR":
            shape._inline.set(f"dist{side}", "0")  # programs do not agree on what a missing one means
        shape._inline.docPr.set("descr", _clean(f"{picture.title}. {picture.chart.description}"))

    # --- blocks

    def banner(self, banner: rc.Banner) -> None:
        cell = self.grid(1, [rc.PAGE_WIDTH], (200, 280)).cell(0, 0)
        _shade(cell, NAVY)
        _borders(cell, bottom=(3, "#cf3f2a"))
        self.fill(cell, f"Clarix  |  {banner.title}", size=10, color="#b6c6de", bold=True)
        self.fill(cell, banner.project, size=24, color="#ffffff", bold=True).paragraph_format.space_after = Pt(6)
        self.fill(cell, "   |   ".join(banner.details), size=9.5, color="#dce4f0")
        self.gap()

    def tiles(self, tiles: rc.Tiles) -> None:
        n = len(tiles.items)
        table = self.grid(1, [x for _ in range(n) for x in ((rc.PAGE_WIDTH - 8 * (n - 1)) / n, 8)][:-1])
        for i, tile in enumerate(tiles.items):
            cell = table.cell(0, 2 * i)
            _shade(cell, _PALE)
            _borders(cell, top=(2.5, SEVERITY_COLORS.get(tile.severity, NAVY)))
            self.fill(cell, tile.value, size=22, bold=True)
            self.fill(cell, tile.label, "Report Small")
        self.gap()

    def pair(self, pair: rc.Pair) -> None:
        table = self.grid(1, [pair.left.chart.width, 24, pair.right.chart.width], (0, 0))
        for cell, picture in ((table.cell(0, 0), pair.left), (table.cell(0, 2), pair.right)):
            self.fill(cell, picture.title, "Report Label")
            self.picture(cell.add_paragraph(style=self.styles["Report Cell"]), picture)
        self.gap()

    def box(self, box: rc.Box) -> None:
        cell = self.grid(1, [rc.PAGE_WIDTH], (100, 180)).cell(0, 0)
        _shade(cell, "#fdf6e7")
        _borders(cell, left=(3, "#e2a93b"))
        self.fill(cell, box.title, bold=True)
        self.fill(cell, box.text)
        self.gap()

    def risks(self, risks: rc.Risks) -> None:
        table = self.grid(len(risks.items), [52, rc.PAGE_WIDTH - 92, 40], (40, 100))
        for row, risk in zip(table.rows, risks.items, strict=True):
            severity, text, number = row.cells
            for cell in row.cells:
                _borders(cell, bottom=(0.5, LINE), **({"left": (3, SEVERITY_COLORS[risk.severity])} if cell is severity else {}))
            self.fill(severity, risk.severity.capitalize(), "Report Small")
            self.fill(text, risk.text)
            place = self.fill(text, risk.place, "Report Small", size=8, mono=True)
            self.run(place, f"   {risk.evidence}")
            number.paragraphs[0].style = self.styles["Report Small"]
            self.link(number.paragraphs[0], f"#{risk.number}", f"f{risk.number}", 9, "#2b62ad")
        self.gap()

    def table(self, table: rc.Table) -> None:
        grid = self.grid(1, [rc.PAGE_WIDTH * w for w in table.widths], (50, 90))
        header = grid.rows[0]
        properties = header._tr.get_or_add_trPr()
        properties.append(_element("cantSplit"))
        properties.append(_element("tblHeader"))
        for cell, text in zip(header.cells, table.head, strict=True):
            _shade(cell, NAVY)
            self.fill(cell, text, color="#ffffff", bold=True)
        for row in table.rows:
            cells = grid.add_row().cells
            for n, (cell, text) in enumerate(zip(cells, row, strict=True)):
                _borders(cell, bottom=(0.5, LINE))
                self.fill(cell, text, mono=n in table.mono, size=8 if n in table.mono else None)
        self.gap()

    def finding(self, f: rc.Finding) -> None:
        head = self.new("Finding")
        light = f.severity not in ("critical", "high")
        self.run(head, f" {f.severity.capitalize()} ", 8.5, INK if light else "#ffffff", True, fill=SEVERITY_COLORS[f.severity])
        self.run(head, f"  #{f.number}   ", color=MUTED, bold=True)
        self.run(head, f.place, 8.5, mono=True)
        self.bookmark(head, f"f{f.number}")
        self.paragraph("  |  ".join(f.tags), "Finding Tags")
        self.paragraph(f.text, "Finding Text")
        for label, text in f.extra:
            paragraph = self.new("Finding Detail")
            self.run(paragraph, f"{label}: ", bold=True)
            self.run(paragraph, text)

    def contents(self) -> None:
        for n, block in enumerate(self.source.blocks):
            if isinstance(block, rc.Heading) and block.level == 1 and block.text != "Contents":
                self.link(self.new("Report Cell"), _clean(block.text), f"s{n}", 11, "#2b62ad")

    def write(self) -> bytes:
        for n, block in enumerate(self.source.blocks):
            match block:
                case rc.Banner():
                    self.banner(block)
                case rc.Heading(text, level, new_page):
                    heading = self.paragraph(text, f"Heading {level}")
                    if new_page:
                        heading.paragraph_format.page_break_before = True
                    if level == 1:
                        self.bookmark(heading, f"s{n}")
                case rc.Para(text, style):
                    self.paragraph(text, {"body": "Normal", "lead": "Report Lead", "note": "Report Note", "label": "Report Label"}[style])
                case rc.Bullets(items):
                    for item in items:
                        self.paragraph(item, "List Bullet")
                case rc.Tiles():
                    self.tiles(block)
                case rc.Picture():
                    self.paragraph(block.title, "Report Label")
                    self.picture(self.new("Normal"), block)
                case rc.Pair():
                    self.pair(block)
                case rc.Box():
                    self.box(block)
                case rc.Risks():
                    self.risks(block)
                case rc.Table():
                    self.table(block)
                case rc.Finding():
                    self.finding(block)
                case rc.Contents():
                    self.contents()
        out = io.BytesIO()
        self.doc.save(out)
        return out.getvalue()


def write_word(document: rc.Document) -> bytes:
    return _Writer(document).write()
