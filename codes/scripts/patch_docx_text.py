#!/usr/bin/env python3
"""Точечная замена текста в docx без пересборки стилей.

Меняет только текстовые узлы w:t. styles.xml, нумерация, рисунки и OMML
не переписываются. python-docx Document.save() не используется.
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

from lxml import etree

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NSMAP_W = {"w": W}


def _local(tag: str) -> str:
    return tag.split("}")[-1] if tag.startswith("{") else tag


def _in_math(node: etree._Element) -> bool:
    cur = node
    while cur is not None:
        if _local(cur.tag) in {"oMath", "oMathPara"}:
            return True
        cur = cur.getparent()
    return False


def _rpr_key(run: etree._Element | None) -> bytes:
    if run is None:
        return b""
    rpr = run.find(f"{{{W}}}rPr")
    if rpr is None:
        return b""
    return etree.tostring(rpr)


def _runs_of_text_nodes(nodes: list[etree._Element]) -> list[etree._Element | None]:
    runs: list[etree._Element | None] = []
    for node in nodes:
        parent = node.getparent()
        runs.append(parent if parent is not None and _local(parent.tag) == "r" else None)
    return runs


def replace_in_paragraph(paragraph: etree._Element, old: str, new: str) -> int:
    """Заменить old→new внутри абзаца. Возвращает число замен."""
    nodes = [
        n
        for n in paragraph.xpath(".//w:t", namespaces=NSMAP_W)
        if not _in_math(n)
    ]
    if not nodes or not old:
        return 0
    texts = [n.text or "" for n in nodes]
    joined = "".join(texts)
    if old not in joined:
        return 0

    count = 0
    # Идём с конца, чтобы смещения уже сделанных замен не сдвигали следующие.
    starts: list[int] = []
    pos = 0
    while True:
        found = joined.find(old, pos)
        if found < 0:
            break
        starts.append(found)
        pos = found + len(old)
    if not starts:
        return 0

    for start in reversed(starts):
        texts = [n.text or "" for n in nodes]
        joined = "".join(texts)
        end = start + len(old)
        # карта символов → индекс узла
        owner: list[int] = []
        for i, chunk in enumerate(texts):
            owner.extend([i] * len(chunk))
        if end > len(owner):
            raise RuntimeError("внутренняя ошибка смещения замены")
        first = owner[start]
        last = owner[end - 1]
        runs = _runs_of_text_nodes(nodes)
        keys = {_rpr_key(runs[i]) for i in range(first, last + 1)}
        if len(keys) > 1:
            snippet = joined[max(0, start - 20) : min(len(joined), end + 20)]
            raise RuntimeError(
                "фрагмент пересекает runs с разным оформлением, замена отменена: "
                f"…{snippet}…"
            )
        prefix = joined[:start]
        suffix = joined[end:]
        rebuilt = prefix + new + suffix
        # Разложить rebuilt по тем же узлам: всё в first, остальные затронутые очистить
        # только если они целиком внутри замены; иначе сохранить хвосты.
        # Проще и безопаснее: переписать текст узлов first..last, сохранив
        # символы вне [start, end).
        cursor = 0
        for i, node in enumerate(nodes):
            chunk = texts[i]
            a, b = cursor, cursor + len(chunk)
            cursor = b
            if b <= start or a >= end:
                continue
            left = chunk[: max(0, start - a)] if a < start else ""
            right = chunk[max(0, end - a) :] if b > end else ""
            if i == first:
                node.text = left + new + right
            else:
                node.text = left + right
            if node.text and (node.text[0] == " " or node.text[-1] == " "):
                node.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        count += 1
        nodes = [
            n
            for n in paragraph.xpath(".//w:t", namespaces=NSMAP_W)
            if not _in_math(n)
        ]
    return count


def patch_document_xml(xml_bytes: bytes, pairs: list[tuple[str, str]]) -> tuple[bytes, int]:
    root = etree.fromstring(xml_bytes)
    total = 0
    for old, new in pairs:
        n_here = 0
        for p in root.xpath("//w:p", namespaces=NSMAP_W):
            n_here += replace_in_paragraph(p, old, new)
        if n_here == 0:
            raise RuntimeError(f"не найдено: {old!r}")
        total += n_here
    out = etree.tostring(
        root,
        xml_declaration=True,
        encoding="UTF-8",
        standalone=True,
    )
    return out, total


def patch_docx(path: Path, pairs: list[tuple[str, str]], dest: Path | None = None) -> int:
    dest = dest or path
    with zipfile.ZipFile(path, "r") as zin:
        items = {info.filename: zin.read(info.filename) for info in zin.infolist()}
        infos = list(zin.infolist())
    if "word/document.xml" not in items:
        raise RuntimeError(f"нет word/document.xml в {path}")
    new_xml, total = patch_document_xml(items["word/document.xml"], pairs)
    items["word/document.xml"] = new_xml
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    with zipfile.ZipFile(tmp, "w") as zout:
        for info in infos:
            zout.writestr(info, items[info.filename])
    tmp.replace(dest)
    return total


def parse_pair(raw: str) -> tuple[str, str]:
    if "=>" not in raw:
        raise argparse.ArgumentTypeError("ожидается OLD=>NEW")
    old, new = raw.split("=>", 1)
    if not old:
        raise argparse.ArgumentTypeError("пустой OLD")
    return old, new


def main() -> int:
    parser = argparse.ArgumentParser(description="Замена текста в docx без смены стилей")
    parser.add_argument("docx", type=Path)
    parser.add_argument(
        "--replace",
        action="append",
        required=True,
        type=parse_pair,
        help="OLD=>NEW, можно несколько раз",
    )
    parser.add_argument("--out", type=Path, default=None, help="Куда писать (по умолчанию тот же файл)")
    args = parser.parse_args()
    path = args.docx
    if not path.is_file():
        print(f"нет файла {path}", file=sys.stderr)
        return 1
    if "input" in path.resolve().parts:
        print("нельзя править input/: это исходники Ады", file=sys.stderr)
        return 1
    try:
        n = patch_docx(path, args.replace, args.out)
    except Exception as exc:  # noqa: BLE001
        print(f"ошибка: {exc}", file=sys.stderr)
        return 1
    print(f"замен: {n} → {args.out or path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
