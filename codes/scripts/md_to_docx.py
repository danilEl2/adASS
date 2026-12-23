"""Сборка localdocs/*.md → work/*.docx.

Пишет только латинские сдаваемые копии (Glava_*.docx, Prilozhenie_*.docx).
Пакет Ады с русскими именами и каталоги input/, work/ДД.ММ.ГГГГ/ не трогает.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import qn
from docx.shared import Cm, Pt
from latex2mathml.converter import convert as latex_to_mathml
from mathml2omml import convert as mathml_to_omml

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT / "localdocs"
OUT = ROOT / "work"
# Ширина области текста ≈ 16,5 см; рисунки чуть уже полей
FIG_WIDTH = Cm(15.0)

MATH_NS = "http://schemas.openxmlformats.org/officeDocument/2006/math"
# Mathematical Alphanumeric Symbols → ASCII + OMML sty
_MATH_ALPHA = {
    **{0x1D400 + i: ("b", chr(65 + i)) for i in range(26)},   # bold A–Z
    **{0x1D41A + i: ("b", chr(97 + i)) for i in range(26)},   # bold a–z
    **{0x1D434 + i: ("i", chr(65 + i)) for i in range(26)},   # italic A–Z
    **{0x1D44E + i: ("i", chr(97 + i)) for i in range(26)},   # italic a–z
    **{0x1D468 + i: ("bi", chr(65 + i)) for i in range(26)},  # bold-italic A–Z
    **{0x1D482 + i: ("bi", chr(97 + i)) for i in range(26)},  # bold-italic a–z
}

GLAVA1 = [
    "glava1/1.7_object.md",
    "glava1/1.8_requirements.md",
    "glava1/1.9_conclusions.md",
]
GLAVA2 = [
    "glava2/2.1_justification.md",
    "glava2/2.2_tech_stack.md",
    "glava2/2.3_method_algorithms.md",
    "glava2/2.4_architecture.md",
    "glava2/2.5_data_model.md",
    "glava2/2.6_uml.md",
    "glava2/2.7_ui.md",
    "glava2/2.8_debug.md",
    "glava2/2.9_monitoring.md",
    "glava2/2.10_quality.md",
    "glava2/2.11_conclusions.md",
]
GLAVA3 = [
    "glava3/3.1_experiment_method.md",
    "glava3/3.2_results.md",
    "glava3/3.3_efficiency.md",
    "glava3/3.4_efficiency.md",
    "glava3/3.5_deployment.md",
    "glava3/3.6_conclusions.md",
]
PRILOZHENIE_B = [
    "prilozheniya/B_rukovodstvo_operatora.md",
]
PRILOZHENIE_V = [
    "prilozheniya/V_instruktsia_razvertyvanie.md",
]
PRILOZHENIE_G = [
    "prilozheniya/G_listings.md",
]
PRILOZHENIE_D = [
    "prilozheniya/D_otchety_sopostavleniya.md",
]

ADA_PACKAGE_NAMES = {
    "2. Конструкторская часть.docx",
    "3. Экспериментальная часть.docx",
    "Приложение Б. Руководство оператора.docx",
    "Приложение В. Инструкция по развертыванию.docx",
    "Приложение Г. Листинг.docx",
    "Приложение Д. Отчеты сопоставления.docx",
}
DATE_DIR_RE = re.compile(r"^\d{2}\.\d{2}\.\d{2,4}$")


def _set_rfonts(rfonts, name: str) -> None:
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)
    rfonts.set(qn("w:cs"), name)
    rfonts.set(qn("w:eastAsia"), name)


def set_run_font(run, name: str = "Times New Roman", size: int = 14, bold: bool = False, italic: bool = False) -> None:
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    _set_rfonts(rpr.get_or_add_rFonts(), name)
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic


def add_para(
    doc: Document,
    text: str = "",
    *,
    align=None,
    size: int = 14,
    bold: bool = False,
    italic: bool = False,
    space_after: int = 6,
    font: str = "Times New Roman",
):
    p = doc.add_paragraph()
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.5
    if text:
        run = p.add_run(text)
        set_run_font(run, name=font, size=size, bold=bold, italic=italic)
    return p


INLINE_MATH_RE = re.compile(r"\\\((.+?)\\\)")
# Жирный / код / инлайн-формулы — для разбора абзаца и ячеек таблицы
RICH_TOKEN_RE = re.compile(
    r"(\*\*[^*]+\*\*|`[^`]+`|\\\(.+?\\\))",
)


def strip_md_inline(s: str) -> str:
    """Убрать markdown-разметку; инлайн-математику оставить как Unicode-приближение."""
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s)
    s = re.sub(r"(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)", r"\1", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    # \(...\) → читаемый текст без сырого LaTeX-команд где возможно
    s = INLINE_MATH_RE.sub(lambda m: _latex_fallback_plain(m.group(1)), s)
    s = s.replace(r"\[", "").replace(r"\]", "")
    return s


def _latex_fallback_plain(latex: str) -> str:
    """Простой fallback, если OMML недоступен (заголовки и т.п.)."""
    t = latex.strip()
    t = t.replace("{,}", ",")
    t = re.sub(r"\\text\{([^}]*)\}", r"\1", t)
    t = re.sub(r"\\approx", "≈", t)
    t = re.sub(r"\\cup", "∪", t)
    t = re.sub(r"\\cos", "cos", t)
    t = re.sub(r"\\tau", "τ", t)
    t = re.sub(r"\\theta", "θ", t)
    t = t.replace(r"\{", "{").replace(r"\}", "}")
    t = re.sub(r"\\([a-zA-Z]+)", r"\1", t)
    t = t.replace("{", "").replace("}", "")
    return t


def _normalize_omml_text(omml: str) -> str:
    """Заменить math-unicode на ASCII + sty; склеить соседние одинаковые runs."""

    def repl_t(match: re.Match[str]) -> str:
        open_tag, text, close = match.group(1), match.group(2), match.group(3)
        out: list[str] = []
        for ch in text:
            cp = ord(ch)
            if cp in _MATH_ALPHA:
                sty, ascii_ch = _MATH_ALPHA[cp]
                out.append(
                    f'<m:r><m:rPr><m:sty m:val="{sty}"/></m:rPr>'
                    f"<m:t>{ascii_ch}</m:t></m:r>"
                )
            else:
                esc = (
                    ch.replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                )
                out.append(f"{open_tag}{esc}{close}")
        return "".join(out)

    # Раскрыть runs, где в <m:t> есть math-alphanumeric
    omml = re.sub(
        r"(<m:r>(?:<m:rPr>.*?</m:rPr>)?<m:t>)([^<]*?)(</m:t></m:r>)",
        lambda m: repl_t(m)
        if any(ord(c) in _MATH_ALPHA for c in m.group(2))
        else m.group(0),
        omml,
        flags=re.DOTALL,
    )

    # Склеить подряд идущие upright/plain буквы (similarity и т.п.)
    def merge_plain(m: re.Match[str]) -> str:
        letters = "".join(re.findall(r"<m:t>([^<])</m:t>", m.group(0)))
        return f'<m:r><m:rPr><m:sty m:val="p"/></m:rPr><m:t>{letters}</m:t></m:r>'

    omml = re.sub(
        r'(?:<m:r><m:rPr><m:sty m:val="p"/></m:rPr><m:t>[A-Za-z]</m:t></m:r>){2,}',
        merge_plain,
        omml,
    )
    return omml


def latex_to_omml(latex: str) -> str:
    """LaTeX → OMML (`<m:oMath>...</m:oMath>`)."""
    mathml = latex_to_mathml(latex.strip())
    omml = mathml_to_omml(mathml)
    omml = _normalize_omml_text(omml)
    # гарантировать xmlns на корневом oMath для parse_xml
    if omml.startswith("<m:oMath") and "xmlns:m=" not in omml[:80]:
        omml = omml.replace("<m:oMath", f'<m:oMath xmlns:m="{MATH_NS}"', 1)
    return omml


def append_inline_omath(paragraph, latex: str) -> None:
    """Вставить инлайн-формулу Word (OMML) в абзац."""
    paragraph._p.append(parse_xml(latex_to_omml(latex)))


def add_display_formula(doc: Document, latex: str) -> None:
    """Вставить блочную формулу Word (OMML), по центру."""
    omml = latex_to_omml(latex)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.5
    # latex_to_omml уже даёт <m:oMath ...>; оборачиваем в oMathPara
    xml = f'<m:oMathPara xmlns:m="{MATH_NS}">{omml}</m:oMathPara>'
    p._p.append(parse_xml(xml))


def _append_rich_fragment(paragraph, text: str, *, size: int = 14) -> None:
    """Добавить в абзац фрагмент с **bold**, `code` и \\(...\\)."""
    parts = RICH_TOKEN_RE.split(text)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            set_run_font(run, size=size, bold=True)
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            set_run_font(run, name="Courier New", size=11)
        elif part.startswith(r"\(") and part.endswith(r"\)"):
            latex = part[2:-2]
            try:
                append_inline_omath(paragraph, latex)
            except Exception:
                run = paragraph.add_run(_latex_fallback_plain(latex))
                set_run_font(run, size=size, italic=True)
        else:
            clean = strip_md_inline(part)
            # strip_md_inline уже развернул бы \(...\), но во fragment их нет
            if clean:
                run = paragraph.add_run(clean)
                set_run_font(run, size=size)

def parse_table(lines: list[str], start: int) -> tuple[list[list[str]], int]:
    rows: list[list[str]] = []
    i = start
    while i < len(lines) and lines[i].strip().startswith("|"):
        row = [c.strip() for c in lines[i].strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", c.replace(" ", "") or "") for c in row):
            i += 1
            continue
        rows.append(row)
        i += 1
    return rows, i


def add_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.style = "Table Grid"
    for ri, row in enumerate(rows):
        for ci in range(cols):
            cell = table.rows[ri].cells[ci]
            cell.text = ""
            p = cell.paragraphs[0]
            raw = row[ci] if ci < len(row) else ""
            if INLINE_MATH_RE.search(raw) or "**" in raw or "`" in raw:
                _append_rich_fragment(p, raw, size=12)
                if ri == 0:
                    for run in p.runs:
                        run.bold = True
            else:
                run = p.add_run(strip_md_inline(raw))
                set_run_font(run, size=12, bold=(ri == 0))
    doc.add_paragraph()


def resolve_image(path_str: str, md_file: Path | None = None) -> Path | None:
    """Найти PNG по пути из Markdown (repo-relative или относительно .md)."""
    raw = path_str.strip().replace("\\", "/")
    candidates: list[Path] = []
    p = Path(raw)
    if p.is_absolute():
        candidates.append(p)
    else:
        candidates.append(ROOT / raw)
        if md_file is not None:
            candidates.append((md_file.parent / raw).resolve())
        # частый случай: ../../work/figures/... из localdocs/glavaN/
        if "work/figures/" in raw:
            tail = raw[raw.index("work/figures/") :]
            candidates.append(ROOT / tail)
    for c in candidates:
        if c.is_file():
            return c
    return None


def add_figure(doc: Document, image_path: Path, *, alt: str = "") -> None:
    """Вставить рисунок по центру; ширина ≤ 15 см, высота ≤ 18 см."""
    del alt  # подпись идёт отдельным абзацем в Markdown
    width = FIG_WIDTH
    max_h = Cm(18.0)
    try:
        from PIL import Image

        with Image.open(image_path) as im:
            px_w, px_h = im.size
        if px_w > 0:
            # EMU: 1 cm = 360000; Cm.value уже в EMU у python-docx Length
            scaled_h_emu = int(width) * px_h / px_w
            if scaled_h_emu > int(max_h):
                width = Cm(18.0 * px_w / px_h)
    except Exception:
        pass
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run()
    run.add_picture(str(image_path), width=width)


def add_caption(doc: Document, text: str) -> None:
    """Подпись к рисунку: курсив, по центру; инлайн-формулы — OMML."""
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(10)
    p.paragraph_format.line_spacing = 1.5
    _append_rich_fragment(p, text, size=12)
    for run in p.runs:
        run.italic = True
        run.font.size = Pt(12)


def add_rich_para(doc: Document, text: str, *, size: int = 14, first_line_indent: bool = True) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.5
    if first_line_indent:
        p.paragraph_format.first_line_indent = Cm(1.25)
    _append_rich_fragment(p, text, size=size)

def md_to_doc(doc: Document, md_text: str, *, md_file: Path | None = None) -> None:
    lines = md_text.splitlines()
    i = 0
    in_code = False
    code_buf: list[str] = []
    in_mermaid = False

    while i < len(lines):
        raw = lines[i].rstrip()

        if raw.startswith("```"):
            fence = raw[3:].strip().lower()
            if not in_code:
                in_code = True
                in_mermaid = fence.startswith("mermaid")
                code_buf = []
            else:
                if in_mermaid:
                    add_para(
                        doc,
                        "[Рисунок: схема / диаграмма — см. исходный Markdown в localdocs/]",
                        italic=True,
                        size=12,
                        align=WD_ALIGN_PARAGRAPH.CENTER,
                    )
                else:
                    for cl in code_buf:
                        add_para(doc, cl, size=10, font="Courier New", space_after=0)
                in_code = False
                in_mermaid = False
                code_buf = []
            i += 1
            continue

        if in_code:
            code_buf.append(raw)
            i += 1
            continue

        if not raw.strip():
            i += 1
            continue

        img = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)\s*$", raw.strip())
        if img:
            alt, href = img.group(1), img.group(2)
            path = resolve_image(href, md_file)
            if path is not None:
                add_figure(doc, path, alt=alt)
            else:
                add_para(
                    doc,
                    f"[Рисунок не найден: {href}]",
                    italic=True,
                    size=12,
                    align=WD_ALIGN_PARAGRAPH.CENTER,
                )
            i += 1
            continue

        # Подпись вида *Рисунок N — …*
        cap = re.match(r"^\*(Рисунок\s+.+)\*\s*$", raw.strip())
        if cap:
            add_caption(doc, cap.group(1))
            i += 1
            continue

        if raw.strip().startswith("|") and i + 1 < len(lines) and lines[i + 1].strip().startswith("|"):
            rows, i = parse_table(lines, i)
            add_table(doc, rows)
            continue

        if raw.startswith("# "):
            add_para(
                doc,
                strip_md_inline(raw[2:].strip()),
                size=14,
                bold=True,
                align=WD_ALIGN_PARAGRAPH.LEFT,
                space_after=10,
            )
            i += 1
            continue
        if raw.startswith("## "):
            add_para(doc, strip_md_inline(raw[3:].strip()), size=14, bold=True, space_after=8)
            i += 1
            continue
        if raw.startswith("### "):
            add_para(doc, strip_md_inline(raw[4:].strip()), size=14, bold=True, italic=True, space_after=6)
            i += 1
            continue

        m = re.match(r"^(\d+)\.\s+(.*)$", raw)
        if m:
            add_rich_para(doc, f"{m.group(1)}. {m.group(2)}", first_line_indent=False)
            i += 1
            continue
        if re.match(r"^[-*]\s+", raw):
            add_rich_para(doc, "• " + re.sub(r"^[-*]\s+", "", raw), first_line_indent=False)
            i += 1
            continue

        if raw.strip().startswith("\\["):
            buf = [raw]
            i += 1
            while i < len(lines) and "\\]" not in lines[i]:
                buf.append(lines[i].rstrip())
                i += 1
            if i < len(lines):
                buf.append(lines[i].rstrip())
                i += 1
            formula = " ".join(buf).replace("\\[", "").replace("\\]", "").strip()
            add_display_formula(doc, formula)
            continue

        add_rich_para(doc, raw)
        i += 1


def new_doc() -> Document:
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2)
    section.bottom_margin = Cm(2)
    section.left_margin = Cm(3)
    section.right_margin = Cm(1.5)
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(14)
    rpr = style.element.get_or_add_rPr()
    _set_rfonts(rpr.get_or_add_rFonts(), "Times New Roman")
    # Иначе пустые runs и OMML наследуют Calibri 11 / en-US шаблона python-docx.
    styles_elm = doc.styles.element
    nsmap_w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    doc_defaults = styles_elm.find(qn("w:docDefaults"))
    if doc_defaults is not None:
        rpr_default = doc_defaults.find(qn("w:rPrDefault"))
        if rpr_default is not None:
            rpr_elm = rpr_default.find(qn("w:rPr"))
            if rpr_elm is None:
                rpr_elm = parse_xml(f'<w:rPr xmlns:w="{nsmap_w}"/>')
                rpr_default.append(rpr_elm)
            rfonts = rpr_elm.find(qn("w:rFonts"))
            if rfonts is None:
                rfonts = parse_xml(f'<w:rFonts xmlns:w="{nsmap_w}"/>')
                rpr_elm.append(rfonts)
            _set_rfonts(rfonts, "Times New Roman")
            for tag, val in (("w:sz", "28"), ("w:szCs", "28")):
                node = rpr_elm.find(qn(tag))
                if node is None:
                    node = parse_xml(f'<{tag} xmlns:w="{nsmap_w}" w:val="{val}"/>')
                    rpr_elm.append(node)
                else:
                    node.set(qn("w:val"), val)
            lang = rpr_elm.find(qn("w:lang"))
            if lang is None:
                lang = parse_xml(f'<w:lang xmlns:w="{nsmap_w}"/>')
                rpr_elm.append(lang)
            lang.set(qn("w:val"), "ru-RU")
            lang.set(qn("w:eastAsia"), "ru-RU")
    return doc


def assert_safe_out_dir(out: Path) -> None:
    resolved = out.resolve()
    parts = {p.lower() for p in resolved.parts}
    if "input" in parts:
        raise SystemExit("md_to_docx.py не пишет в input/")
    if DATE_DIR_RE.match(resolved.name):
        raise SystemExit(
            "md_to_docx.py не пишет в каталог пакета Ады "
            f"({resolved.name}). Текст пакета правьте patch_docx_text.py."
        )


def build(files: list[str], title: str, out_path: Path) -> None:
    doc = new_doc()
    add_para(doc, title, size=16, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=18)
    for rel in files:
        md_path = LOCAL / rel
        md_to_doc(doc, md_path.read_text(encoding="utf-8"), md_file=md_path)
        doc.add_paragraph()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out_path)
    print(f"saved {out_path} ({out_path.stat().st_size} bytes)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Сборка localdocs → work/*.docx")
    parser.add_argument("--out", type=Path, default=OUT, help="Каталог вывода (по умолчанию work/)")
    args = parser.parse_args()
    out: Path = args.out
    assert_safe_out_dir(out)
    for name in ADA_PACKAGE_NAMES:
        if (out / name).exists() and out.resolve() != OUT.resolve():
            raise SystemExit(
                f"в {out} лежит пакет Ады ({name}); md_to_docx.py его не перезаписывает"
            )

    build(
        GLAVA1,
        "ГЛАВА 1. АНАЛИТИЧЕСКАЯ ЧАСТЬ (п. 1.7–1.9, схемы объекта)",
        out / "Glava_1_Analiticheskaya_chast.docx",
    )
    build(GLAVA2, "ГЛАВА 2. КОНСТРУКТОРСКАЯ ЧАСТЬ", out / "Glava_2_Konstruktorskaya_chast.docx")
    build(
        GLAVA3,
        "ГЛАВА 3. ЭКСПЕРИМЕНТАЛЬНАЯ (ТЕХНОЛОГИЧЕСКАЯ) ЧАСТЬ",
        out / "Glava_3_Eksperimentalnaya_chast.docx",
    )
    build(
        PRILOZHENIE_B,
        "ПРИЛОЖЕНИЕ Б",
        out / "Prilozhenie_B_Rukovodstvo_operatora.docx",
    )
    build(
        PRILOZHENIE_V,
        "ПРИЛОЖЕНИЕ В",
        out / "Prilozhenie_V_Instruktsia_po_razvertyvaniyu.docx",
    )
    build(
        PRILOZHENIE_G,
        "ПРИЛОЖЕНИЕ Г. ЛИСТИНГИ ОСНОВНЫХ ПРОГРАММНЫХ МОДУЛЕЙ",
        out / "Prilozhenie_G_Listings.docx",
    )
    build(
        PRILOZHENIE_D,
        "ПРИЛОЖЕНИЕ Д. ОТЧЕТЫ СОПОСТАВЛЕНИЯ",
        out / "Prilozhenie_D_Otchety_sopostavleniya.docx",
    )

    doc = new_doc()
    add_para(doc, "ПРАКТИЧЕСКАЯ ЧАСТЬ ВКР", size=18, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=6)
    add_para(
        doc,
        "Главы 2–3: конструкторская и экспериментальная части",
        size=14,
        italic=True,
        align=WD_ALIGN_PARAGRAPH.CENTER,
        space_after=18,
    )
    add_para(doc, "ГЛАВА 2. КОНСТРУКТОРСКАЯ ЧАСТЬ", size=16, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=12)
    for rel in GLAVA2:
        md_path = LOCAL / rel
        md_to_doc(doc, md_path.read_text(encoding="utf-8"), md_file=md_path)
        doc.add_paragraph()
    add_para(
        doc,
        "ГЛАВА 3. ЭКСПЕРИМЕНТАЛЬНАЯ (ТЕХНОЛОГИЧЕСКАЯ) ЧАСТЬ",
        size=16,
        bold=True,
        align=WD_ALIGN_PARAGRAPH.CENTER,
        space_after=12,
    )
    for rel in GLAVA3:
        md_path = LOCAL / rel
        md_to_doc(doc, md_path.read_text(encoding="utf-8"), md_file=md_path)
        doc.add_paragraph()
    comb = out / "Prakticheskaya_chast_glavy_2_3.docx"
    doc.save(comb)
    print(f"saved {comb} ({comb.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
