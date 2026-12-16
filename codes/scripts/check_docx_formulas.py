"""Проверка формул: localdocs (LaTeX) ↔ work/*.docx (OMML)."""

from __future__ import annotations

import argparse
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT / "localdocs"
OUT = ROOT / "work"

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
M = "{http://schemas.openxmlformats.org/officeDocument/2006/math}"

INLINE_RE = re.compile(r"\\\((.+?)\\\)")
DISPLAY_RE = re.compile(r"\\\[(.+?)\\\]", re.S)
# сырой LaTeX в обычном тексте Word (не внутри нормального отображения)
RAW_LATEX_RE = re.compile(
    r"\\(tau|theta|cos|frac|approx|cup|text|cdot|sim)\b|0\{,\}"
)

DEFAULT_DOCX = [
    "Glava_1_Analiticheskaya_chast.docx",
    "Glava_2_Konstruktorskaya_chast.docx",
    "Glava_3_Eksperimentalnaya_chast.docx",
    "Prakticheskaya_chast_glavy_2_3.docx",
]


def inventory_localdocs(local: Path) -> list[tuple[Path, str, str]]:
    """Список (файл, kind, latex) из localdocs."""
    found: list[tuple[Path, str, str]] = []
    if not local.is_dir():
        return found
    for md in sorted(local.rglob("*.md")):
        text = md.read_text(encoding="utf-8")
        for m in INLINE_RE.finditer(text):
            found.append((md.relative_to(local), "inline", m.group(1).strip()))
        for m in DISPLAY_RE.finditer(text):
            found.append((md.relative_to(local), "display", m.group(1).strip()))
    return found


def bare_latex_lines(local: Path) -> list[tuple[Path, int, str]]:
    """Строки с LaTeX-командами вне \\(...\\) / \\[...\\] (эвристика)."""
    bad: list[tuple[Path, int, str]] = []
    cmd = re.compile(r"\\(tau|theta|cos|frac|approx|cup|text)\{?")
    if not local.is_dir():
        return bad
    for md in sorted(local.rglob("*.md")):
        # вырезать уже обёрнутые формулы
        text = md.read_text(encoding="utf-8")
        stripped = INLINE_RE.sub(" ", text)
        stripped = DISPLAY_RE.sub(" ", stripped)
        for i, line in enumerate(stripped.splitlines(), 1):
            if cmd.search(line) or "0{,}" in line:
                bad.append((md.relative_to(local), i, line.strip()[:120]))
    return bad


def analyze_docx(path: Path) -> dict:
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    omatch = list(root.iter(f"{M}oMath"))
    opara = list(root.iter(f"{M}oMathPara"))
    plain_chunks: list[str] = []
    for p in root.iter(f"{W}p"):
        # текст вне math
        parts: list[str] = []
        for node in p.iter():
            if node.tag == f"{M}t":
                continue
            if node.tag == f"{W}t" and node.text:
                # пропустить t, чей предок — oMath
                if any(True for _ in []):
                    pass
                parent_math = False
                cur = node
                # ElementTree не даёт parent; соберём все w:t и отдельно сырой поиск по XML
                parts.append(node.text)
        if parts:
            plain_chunks.append("".join(parts))
    xml_text = ET.tostring(root, encoding="unicode")
    # Надёжнее: сырой LaTeX в document.xml вне тегов m:*
    # Упростим — ищем в конкатенации w:t, исключая содержимое внутри oMath через повторный обход
    non_math_text: list[str] = []

    def walk(el: ET.Element, in_math: bool = False) -> None:
        tag = el.tag
        now_math = in_math or tag in (f"{M}oMath", f"{M}oMathPara")
        if tag == f"{W}t" and el.text and not now_math:
            non_math_text.append(el.text)
        for child in el:
            walk(child, now_math)

    walk(root)
    joined = "".join(non_math_text)
    raw_hits = sorted(set(RAW_LATEX_RE.findall(joined)))
    # findall с группами вернёт только имена команд; дополнительно 0{,}
    raw_snippets: list[str] = []
    for m in RAW_LATEX_RE.finditer(joined):
        start = max(0, m.start() - 20)
        end = min(len(joined), m.end() + 20)
        raw_snippets.append(joined[start:end].replace("\n", " "))
    return {
        "path": path,
        "omath": len(omatch),
        "omath_para": len(opara),
        "raw_hits": raw_hits,
        "raw_snippets": raw_snippets[:10],
        "xml_has_omath": "oMath" in xml_text,
    }


def try_convert_local(local: Path) -> list[tuple[str, str]]:
    """Попытка latex_to_omml для каждой формулы; вернуть ошибки."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from md_to_docx import latex_to_omml
    except ImportError as e:
        return [("(import)", str(e))]
    errors: list[tuple[str, str]] = []
    for rel, kind, latex in inventory_localdocs(local):
        try:
            latex_to_omml(latex)
        except Exception as exc:  # noqa: BLE001
            errors.append((f"{rel} [{kind}] {latex[:60]}", f"{type(exc).__name__}: {exc}"))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Проверка формул localdocs ↔ docx")
    parser.add_argument("--local", type=Path, default=LOCAL)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument(
        "--docx",
        nargs="*",
        default=DEFAULT_DOCX,
        help="Имена файлов в --out (по умолчанию четыре сдаваемых)",
    )
    parser.add_argument(
        "--convert-check",
        action="store_true",
        help="Прогнать все формулы localdocs через latex_to_omml",
    )
    args = parser.parse_args()

    ok = True
    formulas = inventory_localdocs(args.local)
    print(f"localdocs: {len(formulas)} формул (\\(...\\) / \\[...\\])")
    by_file: dict[str, int] = {}
    for rel, _kind, _ in formulas:
        by_file[str(rel)] = by_file.get(str(rel), 0) + 1
    for name, n in sorted(by_file.items()):
        print(f"  {name}: {n}")

    bare = bare_latex_lines(args.local)
    if bare:
        ok = False
        print(f"\nWARN: похожий сырой LaTeX вне обёрток ({len(bare)}):")
        for rel, line_no, line in bare[:20]:
            print(f"  {rel}:{line_no}: {line}")
    else:
        print("\nlocaldocs: сырого LaTeX вне \\(...\\)/\\[...\\] не найдено")

    if args.convert_check:
        print("\nconvert-check:")
        errs = try_convert_local(args.local)
        if errs:
            ok = False
            for where, err in errs:
                print(f"  FAIL {where}: {err}")
        else:
            print(f"  OK все {len(formulas)} формул → OMML")

    print("\ndocx:")
    for name in args.docx:
        path = args.out / name
        if not path.is_file():
            print(f"  MISSING {path}")
            ok = False
            continue
        info = analyze_docx(path)
        status = "OK" if info["omath"] >= 0 and not info["raw_snippets"] else "FAIL"
        if info["raw_snippets"]:
            ok = False
            status = "FAIL"
        print(f"  {status} {name}: oMath={info['omath']} oMathPara={info['omath_para']}")
        if info["raw_snippets"]:
            for snip in info["raw_snippets"]:
                print(f"    raw: …{snip}…")

    # Эвристика: если в localdocs есть формулы, в гл.2/3 должен быть OMML
    if by_file and any("glava2" in k or "glava3" in k for k in by_file):
        g2 = args.out / "Glava_2_Konstruktorskaya_chast.docx"
        if g2.is_file() and analyze_docx(g2)["omath"] == 0:
            print("\nFAIL: в localdocs есть формулы, но Glava_2 без oMath — пересоберите md_to_docx.py")
            ok = False

    print()
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
