"""Extract ATT&CK ↔ FSTEC technique mapping from saved Lukatsky HTML into CSV/XLSX.

Source page: https://lukatsky.ru/mapping-attack-to-fstek
Default input: input/refs/mapping-lukatsky/*.html
Optional: --extra-md (WebFetch/markdown dump with | Тx.y | name | Tx | rows)
Default output: input/refs/mapping-lukatsky/attack_fstec_mapping.xlsx (+ .csv)

Names for known FSTEC IDs are enriched from work/prototype/data/techniques.csv when present.
Note: offline HTML/DataTables saves are often partial; original author XLSX is Telegram-only.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HTML_DIR = ROOT / "input" / "refs" / "mapping-lukatsky"
DEFAULT_OUT = DEFAULT_HTML_DIR / "attack_fstec_mapping.xlsx"
DEFAULT_TECH = ROOT / "work" / "prototype" / "data" / "techniques.csv"
ID_RE = re.compile(r"^[TТ]\d+\.\d+$")
# FSTEC technique id may be Latin T or Cyrillic Т in dumps.
MD_ROW_RE = re.compile(
    r"^\|\s*([TТ][\d\.]+)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|$",
    re.M,
)


def norm_fstec_id(value: str) -> str:
    value = value.strip()
    # Always store FSTEC ids with Cyrillic «Т» (as in Приложение 11).
    if re.match(r"^T\d+", value):
        return "Т" + value[1:]
    return value

def find_html(html_dir: Path) -> Path:
    candidates = sorted(html_dir.glob("*.html"))
    if not candidates:
        raise FileNotFoundError(f"No HTML in {html_dir}")
    return candidates[0]


def parse_html_table(html_path: Path) -> list[dict[str, str]]:
    soup = BeautifulSoup(
        html_path.read_text(encoding="utf-8", errors="replace"),
        "html.parser",
    )
    table = soup.find("table")
    if table is None:
        return []
    rows: list[dict[str, str]] = []
    for tr in table.find_all("tr")[1:]:
        cells = [c.get_text(" ", strip=True) for c in tr.find_all(["td", "th"])]
        if len(cells) < 3:
            continue
        fstec_id, name, attack = cells[0], cells[1], cells[2]
        if not ID_RE.match(fstec_id) and fstec_id != "Отсутствует":
            continue
        rows.append(
            {
                "fstec_id": norm_fstec_id(fstec_id),
                "fstec_name": name,
                "attack_ids": attack,
                "source": "html",
            }
        )
    return rows


def parse_markdown_rows(md_path: Path) -> list[dict[str, str]]:
    text = md_path.read_text(encoding="utf-8", errors="replace")
    rows: list[dict[str, str]] = []
    for m in MD_ROW_RE.finditer(text):
        fstec_id, name, attack = m.group(1), m.group(2).strip(), m.group(3).strip()
        if name.startswith("---"):
            continue
        rows.append(
            {
                "fstec_id": norm_fstec_id(fstec_id),
                "fstec_name": name,
                "attack_ids": attack,
                "source": "markdown",
            }
        )
    return rows


def merge_rows(*groups: list[dict[str, str]]) -> list[dict[str, str]]:
    """Prefer non-empty ATT&CK mapping; keep first good name."""
    by_id: dict[str, dict[str, str]] = {}
    for group in groups:
        for row in group:
            fid = row["fstec_id"]
            cur = by_id.get(fid)
            if cur is None:
                by_id[fid] = dict(row)
                continue
            cur_attack = cur.get("attack_ids", "")
            new_attack = row.get("attack_ids", "")
            if (
                cur_attack.lower() in {"", "отсутствует"}
                and new_attack.lower() not in {"", "отсутствует"}
            ):
                cur["attack_ids"] = new_attack
            if len(row.get("fstec_name", "")) > len(cur.get("fstec_name", "")):
                cur["fstec_name"] = row["fstec_name"]
            sources = {cur.get("source", ""), row.get("source", "")} - {""}
            cur["source"] = "+".join(sorted(sources))
    return list(by_id.values())


def enrich_names(rows: list[dict[str, str]], tech_csv: Path) -> None:
    if not tech_csv.is_file():
        return
    tech = pd.read_csv(tech_csv)
    id_col = "technique_id" if "technique_id" in tech.columns else tech.columns[0]
    name_col = "technique_name" if "technique_name" in tech.columns else tech.columns[-1]
    lookup = {
        norm_fstec_id(str(i)): str(n)
        for i, n in zip(tech[id_col], tech[name_col], strict=False)
    }
    for row in rows:
        known = lookup.get(row["fstec_id"])
        if known and (
            not row.get("fstec_name")
            or len(known) > len(row["fstec_name"])
            or row["fstec_name"].endswith(",")
        ):
            row["fstec_name"] = known


def expand_attack_ids(attack_ids: str) -> list[str]:
    if not attack_ids or attack_ids.lower() in {"отсутствует", "n/a", "-"}:
        return []
    return re.findall(r"T\d+(?:\.\d+)?", attack_ids)


def fstec_sort_key(fid: str) -> tuple[int, int]:
    m = re.match(r"Т(\d+)\.(\d+)", fid)
    if not m:
        return (999, 999)
    return int(m.group(1)), int(m.group(2))


def to_frames(rows: list[dict[str, str]]) -> tuple[pd.DataFrame, pd.DataFrame]:
    base = pd.DataFrame(rows)
    if base.empty:
        return base, pd.DataFrame(columns=["fstec_id", "fstec_name", "attack_id"])

    base = base.drop_duplicates(subset=["fstec_id"], keep="first")
    base["_sort"] = base["fstec_id"].map(fstec_sort_key)
    base = base.sort_values("_sort").drop(columns=["_sort"]).reset_index(drop=True)

    long_rows: list[dict[str, str]] = []
    for row in base.itertuples(index=False):
        ids = expand_attack_ids(row.attack_ids)
        if not ids:
            long_rows.append(
                {
                    "fstec_id": row.fstec_id,
                    "fstec_name": row.fstec_name,
                    "attack_id": "",
                }
            )
            continue
        for aid in ids:
            long_rows.append(
                {
                    "fstec_id": row.fstec_id,
                    "fstec_name": row.fstec_name,
                    "attack_id": aid,
                }
            )
    return base, pd.DataFrame(long_rows)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--html-dir", type=Path, default=DEFAULT_HTML_DIR)
    ap.add_argument("--extra-md", type=Path, action="append", default=[])
    ap.add_argument("--techniques", type=Path, default=DEFAULT_TECH)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()

    html_path = find_html(args.html_dir)
    html_rows = parse_html_table(html_path)
    md_rows: list[dict[str, str]] = []
    extra_mds = list(args.extra_md)
    snapshot = args.html_dir / "mapping_table_snapshot.md"
    if snapshot.is_file() and snapshot not in extra_mds:
        extra_mds.append(snapshot)
    for md in extra_mds:
        md_rows.extend(parse_markdown_rows(md))

    rows = merge_rows(html_rows, md_rows)
    if not rows:
        raise SystemExit(f"No mapping rows parsed from {html_path}")

    enrich_names(rows, args.techniques)
    wide, long_df = to_frames(rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    csv_path = args.out.with_suffix(".csv")
    long_csv = args.out.with_name(args.out.stem + "_long.csv")

    wide.to_csv(csv_path, index=False, encoding="utf-8-sig")
    long_df.to_csv(long_csv, index=False, encoding="utf-8-sig")
    with pd.ExcelWriter(args.out, engine="openpyxl") as writer:
        wide.to_excel(writer, sheet_name="mapping", index=False)
        long_df.to_excel(writer, sheet_name="mapping_long", index=False)

    mapped = wide["attack_ids"].fillna("").str.lower().ne("отсутствует")
    mapped &= wide["attack_ids"].fillna("").str.len().gt(0)
    print(f"html: {html_path.name} ({len(html_rows)} rows)")
    if args.extra_md:
        print(f"extra-md rows: {len(md_rows)}")
    print(f"merged: {len(wide)} (with ATT&CK: {int(mapped.sum())})")
    print(f"long pairs: {len(long_df)}")
    print(f"wrote: {args.out}")
    print(f"wrote: {csv_path}")
    print(f"wrote: {long_csv}")


if __name__ == "__main__":
    main()
