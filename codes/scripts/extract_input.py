#!/usr/bin/env python3
"""
Извлекает текст из input/ (docx, pdf) в codes/extracted/ как Markdown + index.json.

Формат удобен для чтения человеком и ИИ:
- YAML frontmatter (источник, тип, число страниц/абзацев)
- маркеры страниц PDF: <!-- page:N -->
- таблицы docx как Markdown-таблицы
- заголовки docx по стилям Heading*
- формулы Word (OMML) в тексте абзацев и ячеек
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = ROOT / "input" / "vkr"  # главы/референсы ВКР; весь input/ — через --input
DEFAULT_OUT = ROOT / "codes" / "extracted"


def slugify(name: str) -> str:
    stem = Path(name).stem
    stem = re.sub(r"[^\w\-]+", "_", stem, flags=re.UNICODE)
    stem = re.sub(r"_+", "_", stem).strip("_")
    return stem or "document"


def escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", "<br>")


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
M_NS = "http://schemas.openxmlformats.org/officeDocument/2006/math"


def _local(tag: str) -> str:
    return tag.split("}")[-1] if tag.startswith("{") else tag


def omml_to_text(el) -> str:
    """OMML → читаемая строка: v_i, τ, дроби, скобки."""
    tag = _local(el.tag)
    if tag in {"t"} and el.text:
        return el.text
    if tag in {"ctrlPr", "rPr", "sSubPr", "sSupPr", "sSubSupPr", "fPr", "dPr", "boxPr", "funcPr"}:
        return ""
    if tag == "sSub":
        base = omml_to_text(el.find(f"{{{M_NS}}}e")) if el.find(f"{{{M_NS}}}e") is not None else ""
        sub = omml_to_text(el.find(f"{{{M_NS}}}sub")) if el.find(f"{{{M_NS}}}sub") is not None else ""
        if not sub:
            return base
        return f"{base}_{sub}" if len(sub) == 1 else f"{base}_{{{sub}}}"
    if tag == "sSup":
        base = omml_to_text(el.find(f"{{{M_NS}}}e")) if el.find(f"{{{M_NS}}}e") is not None else ""
        sup = omml_to_text(el.find(f"{{{M_NS}}}sup")) if el.find(f"{{{M_NS}}}sup") is not None else ""
        if not sup:
            return base
        return f"{base}^{sup}" if len(sup) == 1 else f"{base}^{{{sup}}}"
    if tag == "sSubSup":
        base = omml_to_text(el.find(f"{{{M_NS}}}e")) if el.find(f"{{{M_NS}}}e") is not None else ""
        sub = omml_to_text(el.find(f"{{{M_NS}}}sub")) if el.find(f"{{{M_NS}}}sub") is not None else ""
        sup = omml_to_text(el.find(f"{{{M_NS}}}sup")) if el.find(f"{{{M_NS}}}sup") is not None else ""
        sub_s = f"_{sub}" if len(sub) == 1 else (f"_{{{sub}}}" if sub else "")
        sup_s = f"^{sup}" if len(sup) == 1 else (f"^{{{sup}}}" if sup else "")
        return f"{base}{sub_s}{sup_s}"
    if tag == "f":
        num = omml_to_text(el.find(f"{{{M_NS}}}num")) if el.find(f"{{{M_NS}}}num") is not None else ""
        den = omml_to_text(el.find(f"{{{M_NS}}}den")) if el.find(f"{{{M_NS}}}den") is not None else ""
        return f"({num})/({den})"
    if tag == "d":
        dpr = el.find(f"{{{M_NS}}}dPr")
        beg, end, sep = "(", ")", ","
        if dpr is not None:
            beg_el = dpr.find(f"{{{M_NS}}}begChr")
            end_el = dpr.find(f"{{{M_NS}}}endChr")
            sep_el = dpr.find(f"{{{M_NS}}}sepChr")
            if beg_el is not None and beg_el.get(f"{{{M_NS}}}val") is not None:
                beg = beg_el.get(f"{{{M_NS}}}val")
            if end_el is not None and end_el.get(f"{{{M_NS}}}val") is not None:
                end = end_el.get(f"{{{M_NS}}}val")
            if sep_el is not None and sep_el.get(f"{{{M_NS}}}val") is not None:
                sep = sep_el.get(f"{{{M_NS}}}val")
        parts = [omml_to_text(child) for child in el if _local(child.tag) == "e"]
        return f"{beg}{sep.join(parts)}{end}"
    return "".join(omml_to_text(child) for child in el)


def paragraph_text_with_math(p_elm) -> str:
    """Текст абзаца Word вместе с формулами OMML (python-docx p.text их пропускает)."""
    parts: list[str] = []

    def walk(node) -> None:
        tag = _local(node.tag)
        if tag in {"oMath", "oMathPara"}:
            parts.append(omml_to_text(node))
            return
        if tag == "t" and node.text:
            parts.append(node.text)
            return
        if tag == "tab":
            parts.append("\t")
            return
        if tag in {"br", "cr"}:
            parts.append("\n")
            return
        for child in node:
            walk(child)

    walk(p_elm)
    return "".join(parts)


def heading_level(style_name: str | None) -> int | None:
    if not style_name:
        return None
    m = re.match(r"Heading\s*(\d+)", style_name, re.I)
    if m:
        return min(int(m.group(1)), 6)
    # русские стили Word
    m = re.match(r"Заголовок\s*(\d+)", style_name, re.I)
    if m:
        return min(int(m.group(1)), 6)
    return None


def extract_docx(path: Path) -> tuple[str, dict]:
    from docx import Document
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    doc = Document(str(path))
    blocks: list[str] = []
    para_count = 0
    table_count = 0

    def emit_paragraph(p: Paragraph) -> None:
        nonlocal para_count
        text = paragraph_text_with_math(p._p).strip()
        if not text:
            return
        para_count += 1
        level = heading_level(p.style.name if p.style else None)
        if level:
            blocks.append(f"{'#' * level} {text}")
        else:
            blocks.append(text)
        blocks.append("")

    def cell_text(cell) -> str:
        chunks = [paragraph_text_with_math(p._p).strip() for p in cell.paragraphs]
        return "\n".join(chunk for chunk in chunks if chunk)

    def emit_table(t: Table) -> None:
        nonlocal table_count
        table_count += 1
        rows = []
        for row in t.rows:
            cells = [escape_md_cell(cell_text(c)) for c in row.cells]
            rows.append(cells)
        if not rows:
            return
        width = max(len(r) for r in rows)
        rows = [r + [""] * (width - len(r)) for r in rows]
        header = rows[0]
        blocks.append(f"<!-- table:{table_count} -->")
        blocks.append("| " + " | ".join(header) + " |")
        blocks.append("| " + " | ".join("---" for _ in header) + " |")
        for r in rows[1:]:
            blocks.append("| " + " | ".join(r) + " |")
        blocks.append("")

    # body: paragraphs + tables in document order
    body = doc.element.body
    for child in body.iterchildren():
        tag = child.tag.split("}")[-1]
        if tag == "p":
            emit_paragraph(Paragraph(child, doc))
        elif tag == "tbl":
            emit_table(Table(child, doc))

    meta = {
        "format": "docx",
        "paragraphs": para_count,
        "tables": table_count,
        "chars": sum(len(b) for b in blocks),
    }
    return "\n".join(blocks).strip() + "\n", meta


def extract_pdf(path: Path) -> tuple[str, dict]:
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    blocks: list[str] = []
    nonempty = 0

    for i, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        # чуть подчистить хвостовые пробелы по строкам
        lines = [ln.rstrip() for ln in text.split("\n")]
        cleaned = "\n".join(lines).strip()
        blocks.append(f"<!-- page:{i} -->")
        blocks.append(f"## Страница {i}")
        blocks.append("")
        if cleaned:
            nonempty += 1
            blocks.append(cleaned)
        else:
            blocks.append("*(текст на странице не извлечён — возможно скан)*")
        blocks.append("")

    meta = {
        "format": "pdf",
        "pages": len(reader.pages),
        "pages_with_text": nonempty,
        "chars": sum(len(b) for b in blocks),
    }
    return "\n".join(blocks).strip() + "\n", meta


def write_markdown(
    out_path: Path,
    *,
    source_name: str,
    source_rel: str,
    body: str,
    meta: dict,
) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    front = [
        "---",
        f'source: "{source_name}"',
        f'source_path: "{source_rel}"',
        f'extracted_at: "{now}"',
        f'format: "{meta["format"]}"',
    ]
    for key in ("pages", "pages_with_text", "paragraphs", "tables", "chars"):
        if key in meta:
            front.append(f"{key}: {meta[key]}")
    front.append("---")
    front.append("")
    front.append(f"# {source_name}")
    front.append("")
    out_path.write_text("\n".join(front) + body, encoding="utf-8")


def build_readme(entries: list[dict], out_dir: Path) -> None:
    lines = [
        "# Извлечённые материалы из `input/`",
        "",
        "Сырые файлы лежат локально в `input/` (не в git).",
        "Здесь — текст в Markdown для чтения и работы агента.",
        "",
        "| Файл | Формат | Объём | Markdown |",
        "| --- | --- | --- | --- |",
    ]
    for e in entries:
        vol = (
            f"{e.get('pages', '—')} стр."
            if e["format"] == "pdf"
            else f"{e.get('paragraphs', '—')} абз., {e.get('tables', 0)} табл."
        )
        lines.append(
            f"| `{e['source']}` | {e['format']} | {vol} | [{e['md_name']}](./{e['md_name']}) |"
        )
    lines += [
        "",
        "## Обновление",
        "",
        "```powershell",
        "python codes/scripts/extract_input.py",
        "```",
        "",
        "Индекс: [index.json](./index.json)",
        "",
    ]
    (out_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract input/ docs to Markdown")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--only",
        nargs="*",
        help="Обработать только указанные имена файлов",
    )
    args = parser.parse_args()

    in_dir: Path = args.input
    out_dir: Path = args.out

    if not in_dir.is_dir():
        print(f"Нет папки input: {in_dir}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    # Рекурсивно: input/ разбит на vkr/, norms/, …
    files = sorted(
        p
        for p in in_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in {".docx", ".pdf"}
    )
    if args.only:
        wanted = {name.lower() for name in args.only}
        files = [p for p in files if p.name.lower() in wanted]

    if not files:
        print("Нет docx/pdf для обработки", file=sys.stderr)
        return 1

    entries: list[dict] = []
    for path in files:
        print(f"→ {path.name}")
        try:
            if path.suffix.lower() == ".docx":
                body, meta = extract_docx(path)
            else:
                body, meta = extract_pdf(path)
        except Exception as exc:  # noqa: BLE001 — отчёт по каждому файлу
            print(f"  ошибка: {exc}", file=sys.stderr)
            entries.append(
                {
                    "source": path.name,
                    "format": path.suffix.lower().lstrip("."),
                    "error": str(exc),
                    "md_name": None,
                }
            )
            continue

        md_name = f"{slugify(path.name)}.md"
        out_path = out_dir / md_name
        try:
            source_rel = str(path.relative_to(ROOT)).replace("\\", "/")
        except ValueError:
            source_rel = str(path)

        write_markdown(
            out_path,
            source_name=path.name,
            source_rel=source_rel,
            body=body,
            meta=meta,
        )
        entry = {
            "source": path.name,
            "source_path": source_rel,
            "md_name": md_name,
            "md_path": f"codes/extracted/{md_name}",
            **meta,
        }
        entries.append(entry)
        print(f"  ok → {out_path.relative_to(ROOT)} ({meta.get('chars', 0)} chars)")

    index = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_dir": "input",
        "output_dir": "codes/extracted",
        "documents": entries,
    }
    (out_dir / "index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    build_readme(entries, out_dir)
    print(f"\nГотово: {len(entries)} файл(ов) → {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
