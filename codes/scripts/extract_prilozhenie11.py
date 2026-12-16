#!/usr/bin/env python3
"""
Извлекает тактики Т1–Т10 и типовые техники из HTML Приложения 11
Методики оценки УБИ ФСТЭК (05.02.2021) → JSON/CSV для прототипа.

Источник (локально, не в git):
  input/norms/prilozhenie11/Prilozhenie_11_Metodika_UBI.html

Выход (в git):
  work/prototype/data/tactics.json
  work/prototype/data/techniques.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HTML = (
    ROOT / "input" / "norms" / "prilozhenie11" / "Prilozhenie_11_Metodika_UBI.html"
)
DEFAULT_OUT_DIR = ROOT / "work" / "prototype" / "data"

TACTIC_ID_RE = re.compile(r"^Т(\d{1,2})$")
TECH_START_RE = re.compile(r"^Т(\d{1,2})\.(\d{1,2})\.?\s*(.*)$", re.S)
NOTE_RE = re.compile(r"^Примечание\s+\d+\s*:", re.I)
HEADER_CELLS = {"N", "Тактика", "Основные техники"}


def normalize_ws(text: str) -> str:
    text = text.replace("\xa0", " ")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def tt_alt(n: int) -> str:
    return f"TT.{n:02d}"


def short_name(text: str, limit: int = 120) -> str:
    """Короткое имя техники: до первой точки-конца фразы или лимита."""
    text = normalize_ws(text)
    # отрезать «Примеры:» / «Пример:»
    cut = re.split(r"\s+Примеры?:\s*", text, maxsplit=1)[0]
    # первая законченная фраза, если не слишком короткая
    m = re.match(r"^(.{20,}?[.!?])(\s|$)", cut)
    if m and len(m.group(1)) <= limit:
        return m.group(1).rstrip(".")
    if len(cut) <= limit:
        return cut.rstrip(".")
    return cut[: limit - 1].rstrip() + "…"


def iter_table_cells(html_path: Path) -> list[str]:
    try:
        from bs4 import BeautifulSoup
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Нужен beautifulsoup4: pip install beautifulsoup4"
        ) from exc

    raw = html_path.read_text(encoding="utf-8", errors="replace")
    soup = BeautifulSoup(raw, "html.parser")
    root = soup.select_one("div.b-page-body") or soup.body or soup

    cells: list[str] = []
    for table in root.find_all("table"):
        text = table.get_text(" ", strip=True)
        if not re.search(r"Т\d", text):
            continue
        for cell in table.find_all(["td", "th"]):
            value = normalize_ws(cell.get_text(" ", strip=True))
            if not value or value in HEADER_CELLS:
                continue
            cells.append(value)
    return cells


def _join_chunks(prev: str, chunk: str) -> str:
    """Склеить фрагменты HTML-таблицы; пробел по умолчанию, без пробела у дефиса/пунктуации."""
    if not prev:
        return chunk
    if not chunk:
        return prev
    if prev.endswith("-"):
        return normalize_ws(prev[:-1] + chunk)
    if chunk[0] in " ,.;:!?)]}…":
        return normalize_ws(prev + chunk)
    return normalize_ws(prev + " " + chunk)


def _task_looks_incomplete(text: str) -> bool:
    """Обрыв тактической задачи на границе строки/столбца HTML."""
    text = text.rstrip()
    if not text:
        return True
    if text.endswith((".", "!", "?", "…")):
        return False
    if re.search(
        r"\b(к|в|на|по|из|от|для|при|через|или|и|с|у|о|об|не|ни|а|но|что|как|это|"
        r"применение|обеспечив)$",
        text,
        re.I,
    ):
        return True
    # оборвано на местоимении только вместе с предлогом («в его», «для их»)
    if re.search(r"\b(в|для|от|из|на|о|об|про|через)\s+(его|их|ее|её)$", text, re.I):
        return True
    # одна буква на конце — обрыв слова; «их»/«её» сюда не входят
    last = text.split()[-1]
    return len(last) == 1


def parse_cells(cells: list[str]) -> list[dict]:
    tactics: dict[int, dict] = {}
    current_tactic: int | None = None
    current_tech: tuple[int, int] | None = None
    mode: str | None = None  # "name_pending" | "task" | "tech" | None
    # вёрстка «задача | техника» в соседних столбцах
    dual_columns = False
    dual_task_conts = 0

    def ensure_tactic(n: int) -> dict:
        nonlocal current_tactic, current_tech, mode, dual_columns, dual_task_conts
        if n not in tactics:
            tactics[n] = {
                "id": f"T{n}",
                "id_alt": tt_alt(n),
                "name": "",
                "task": "",
                "notes": [],
                "techniques": {},
            }
        if current_tactic != n:
            current_tech = None
            mode = None
            dual_columns = False
            dual_task_conts = 0
        current_tactic = n
        return tactics[n]

    def append_tech_text(t_num: int, tech_num: int, chunk: str) -> None:
        nonlocal mode
        tac = ensure_tactic(t_num)
        techs = tac["techniques"]
        key = (t_num, tech_num)
        if key not in techs:
            techs[key] = {"id": f"T{t_num}.{tech_num}", "text": chunk}
        else:
            techs[key]["text"] = _join_chunks(techs[key]["text"], chunk)
        mode = "tech"

    def append_task(n: int, chunk: str) -> None:
        nonlocal mode
        tac = tactics[n]
        tac["task"] = _join_chunks(tac["task"], chunk)
        mode = "task"

    for cell in cells:
        m_tac = TACTIC_ID_RE.match(cell)
        if m_tac:
            ensure_tactic(int(m_tac.group(1)))
            mode = "name_pending"
            dual_columns = False
            continue

        m_tech = TECH_START_RE.match(cell)
        if m_tech:
            t_num, tech_num = int(m_tech.group(1)), int(m_tech.group(2))
            rest = normalize_ws(m_tech.group(3))
            ensure_tactic(t_num)
            current_tech = (t_num, tech_num)
            # после первого продолжения задачи чередование столбцов больше не нужно
            if dual_task_conts >= 1:
                dual_columns = False
            if rest:
                append_tech_text(t_num, tech_num, rest)
            else:
                mode = "tech"
            continue

        if NOTE_RE.match(cell):
            if current_tactic is not None:
                tactics[current_tactic]["notes"].append(cell)
            mode = None
            current_tech = None
            dual_columns = False
            continue

        if cell.startswith("Тактическая задача"):
            if current_tactic is None:
                continue
            append_task(current_tactic, cell)
            dual_task_conts = 0
            # чередование только если задача оборвана и техника уже в соседнем столбце
            dual_columns = current_tech is not None and _task_looks_incomplete(cell)
            continue

        if mode == "name_pending" and current_tactic is not None:
            if not tactics[current_tactic]["name"]:
                tactics[current_tactic]["name"] = cell
                mode = None
                continue

        # явный пример техники
        if current_tech is not None and re.match(r"^Примеры?\b", cell, re.I):
            append_tech_text(current_tech[0], current_tech[1], cell)
            continue

        # чередование столбцов «задача | техника» (обычно 1 продолжение задачи)
        if dual_columns and current_tactic is not None and current_tech is not None:
            if mode == "tech":
                append_task(current_tactic, cell)
                dual_task_conts += 1
                if dual_task_conts >= 1 and not _task_looks_incomplete(
                    tactics[current_tactic]["task"]
                ):
                    dual_columns = False
            else:
                append_tech_text(current_tech[0], current_tech[1], cell)
            continue

        if mode == "task" and current_tactic is not None:
            append_task(current_tactic, cell)
            continue

        if mode == "tech" and current_tech is not None:
            append_tech_text(current_tech[0], current_tech[1], cell)
            continue

        if current_tech is not None:
            append_tech_text(current_tech[0], current_tech[1], cell)
            continue

        if current_tactic is not None and tactics[current_tactic]["task"]:
            append_task(current_tactic, cell)
            continue

        if current_tactic is not None and not tactics[current_tactic]["name"]:
            tactics[current_tactic]["name"] = cell

    result: list[dict] = []
    for n in sorted(tactics):
        tac = tactics[n]
        techniques = []
        for key in sorted(tac["techniques"]):
            tech = tac["techniques"][key]
            text = normalize_ws(tech["text"])
            # убрать случайно попавшие куски чужой задачи
            text = re.sub(
                r"\s*Тактическая задача:.*$",
                "",
                text,
                flags=re.S,
            )
            techniques.append(
                {
                    "id": tech["id"],
                    "name": short_name(text),
                    "text": text,
                }
            )
        name = normalize_ws(tac["name"])
        task = normalize_ws(tac["task"])
        # примеры техник, попавшие в задачу из соседнего столбца — обрезать
        task = re.sub(r"\s+Примеры?\s*[:：].*$", "", task, flags=re.I | re.S)
        tech_blob = " ".join(t["text"] for t in techniques)
        combined = normalize_ws(" ".join(p for p in (name, task, tech_blob) if p))
        result.append(
            {
                "id": tac["id"],
                "id_alt": tac["id_alt"],
                "name": name,
                "task": task,
                "text": combined,
                "notes": tac["notes"],
                "techniques": techniques,
            }
        )
    return result


def write_outputs(tactics: list[dict], out_dir: Path, source: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "tactics.json"
    csv_path = out_dir / "techniques.csv"

    payload = {
        "meta": {
            "description": (
                "Перечень основных тактик и типовых техник (Приложение 11 "
                "Методики оценки угроз безопасности информации, ФСТЭК России 05.02.2021)"
            ),
            "source_html": str(source.relative_to(ROOT)).replace("\\", "/"),
            "source_url": "https://bazanpa.ru/fstek-rossii-metodika-ot05022021-h5090794/prilozhenie11/",
            "extracted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tactics_count": len(tactics),
            "techniques_count": sum(len(t["techniques"]) for t in tactics),
        },
        "tactics": tactics,
    }
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "tactic_id",
                "tactic_id_alt",
                "tactic_name",
                "technique_id",
                "technique_name",
                "technique_text",
            ],
        )
        writer.writeheader()
        for tac in tactics:
            for tech in tac["techniques"]:
                writer.writerow(
                    {
                        "tactic_id": tac["id"],
                        "tactic_id_alt": tac["id_alt"],
                        "tactic_name": tac["name"],
                        "technique_id": tech["id"],
                        "technique_name": tech["name"],
                        "technique_text": tech["text"],
                    }
                )
    return json_path, csv_path


def validate(tactics: list[dict]) -> list[str]:
    warnings: list[str] = []
    ids = [t["id"] for t in tactics]
    expected = [f"T{i}" for i in range(1, 11)]
    if ids != expected:
        warnings.append(f"ожидались {expected}, получены {ids}")

    expected_counts = {
        1: 20,
        2: 14,
        3: 16,
        4: 7,
        5: 13,
        6: 9,
        7: 29,
        8: 8,
        9: 14,
        10: 15,
    }
    for tac in tactics:
        n = int(tac["id"][1:])
        got = len(tac["techniques"])
        exp = expected_counts.get(n)
        if exp is not None and got != exp:
            warnings.append(f"{tac['id']}: техник {got}, ожидалось ~{exp}")
        if not tac["name"]:
            warnings.append(f"{tac['id']}: пустое имя")
        nums = [int(t["id"].split(".")[1]) for t in tac["techniques"]]
        if nums != list(range(1, len(nums) + 1)):
            warnings.append(f"{tac['id']}: номера техник не подряд: {nums}")
        for tech in tac["techniques"]:
            if len(tech["text"]) < 20:
                warnings.append(f"{tech['id']}: слишком короткий текст ({len(tech['text'])})")
    return warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract FSTEC Appendix 11 tactics/techniques")
    parser.add_argument("--html", type=Path, default=DEFAULT_HTML)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args(argv)

    if not args.html.is_file():
        print(f"Нет файла: {args.html}", file=sys.stderr)
        return 1

    cells = iter_table_cells(args.html)
    tactics = parse_cells(cells)
    warnings = validate(tactics)
    json_path, csv_path = write_outputs(tactics, args.out_dir, args.html)

    total_tech = sum(len(t["techniques"]) for t in tactics)
    print(f"Тактик: {len(tactics)}; техник: {total_tech}")
    for tac in tactics:
        print(f"  {tac['id']} ({tac['id_alt']}): {tac['name'][:60]}… — {len(tac['techniques'])} техн.")
    print(f"JSON: {json_path}")
    print(f"CSV:  {csv_path}")
    if warnings:
        print("Предупреждения:")
        for w in warnings:
            print(f"  - {w}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
