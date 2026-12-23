#!/usr/bin/env python3
"""Проверка, что правка docx не сменила оформление относительно эталона."""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

KEEP_PREFIXES = (
    "word/styles.xml",
    "word/stylesWithEffects.xml",
    "word/numbering.xml",
    "word/fontTable.xml",
    "word/theme/",
    "word/header",
    "word/footer",
    "word/media/",
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inventory(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.endswith("/"):
                continue
            if name == "word/document.xml" or name.startswith(KEEP_PREFIXES) or name in {
                "word/styles.xml",
                "word/numbering.xml",
                "word/fontTable.xml",
            }:
                out[name] = _sha(z.read(name))
    return out


def compare(orig: Path, new: Path) -> list[str]:
    a = inventory(orig)
    b = inventory(new)
    problems: list[str] = []
    for name in sorted(set(a) | set(b)):
        if name == "word/document.xml":
            continue
        if name not in a:
            problems.append(f"добавлен {name}")
        elif name not in b:
            problems.append(f"пропал {name}")
        elif a[name] != b[name]:
            problems.append(f"изменился {name}")
    if "word/document.xml" not in b:
        problems.append("нет word/document.xml")
    return problems


def looks_like_python_docx_rebuild(path: Path) -> list[str]:
    flags: list[str] = []
    with zipfile.ZipFile(path) as z:
        styles = z.read("word/styles.xml").decode("utf-8", errors="replace")
        document = z.read("word/document.xml").decode("utf-8", errors="replace")
    if 'w:styleId="Heading1"' in styles and 'w:styleId="a"' not in styles:
        flags.append("styles.xml похож на шаблон python-docx (Heading1 без styleId a)")
    if 'w:val="en-US"' in styles and 'w:val="ru-RU"' not in styles:
        flags.append("язык стилей en-US")
    if "Cambria Math" not in document and "oMath" in document:
        flags.append("есть OMML, но нет Cambria Math")
    return flags


def main() -> int:
    parser = argparse.ArgumentParser(description="Сверка оформления docx с эталоном")
    parser.add_argument("--orig", type=Path, required=True, help="Эталонный docx Ады")
    parser.add_argument("--new", type=Path, required=True, help="Рабочая копия после правки")
    args = parser.parse_args()
    if not args.orig.is_file() or not args.new.is_file():
        print("нет файла эталона или рабочей копии", file=sys.stderr)
        return 1
    problems = compare(args.orig, args.new)
    flags = looks_like_python_docx_rebuild(args.new)
    print(f"orig {args.orig}")
    print(f"new  {args.new}")
    if problems:
        print("FAIL оформление:")
        for item in problems:
            print(f"  {item}")
    else:
        print("OK styles/numbering/theme/media совпадают с эталоном")
    if flags:
        print("WARN признаки пересборки:")
        for item in flags:
            print(f"  {item}")
    if problems:
        print("FAIL")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
