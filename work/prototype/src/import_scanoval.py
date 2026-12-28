"""Парсер HTML-отчёта ScanOVAL → список VU / полный корпус VU–TT–TH.

Офлайн: не ходит по ссылкам bdu.fstec.ru / cve.org.
Алгоритмы сопоставления не дублирует — только нормализация входа.

S1: дедуп по BDU-ID, фильтр по уровню риска, лимит top-N.
S2: обогащение коротких описаний из vulxml / vullist (`--enrich-bdu`).
S3: склейка VU(ScanOVAL) + TH(thrlist или data/bdu_corpus.json) + TT(tactics.json) → JSON-корпус.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from .host_sanitize import portable_path, redact_evidence_item, sanitize_corpus_payload

PROTO = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]

DEFAULT_HTML = (
    ROOT
    / "input"
    / "ScanOval_Report_17_11_2026_0fbf85e6-32bf-4f7c-8691-7ea0773a1e1c.html"
)
DEFAULT_OUT = PROTO / "data" / "scanoval_vulns.json"
DEFAULT_CORPUS_OUT = PROTO / "data" / "scanoval_corpus.json"
DEFAULT_VULXML = ROOT / "input" / "bdu" / "vulxml.xml.gz"
DEFAULT_VULLIST = ROOT / "input" / "bdu" / "vullist.xlsx"
DEFAULT_THRLIST = ROOT / "input" / "bdu" / "thrlist.xlsx"
DEFAULT_TACTICS = PROTO / "data" / "tactics.json"

# Порог «короткого» текста HTML: ниже — пробуем подтянуть описание из БДУ.
DEFAULT_ENRICH_MIN_LEN = 200

_WS_RE = re.compile(r"\s+")
_TAG_RE = re.compile(r"<[^>]+>")
_BDU_RE = re.compile(r"BDU:\d{4}-\d+", re.I)
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)

# Пара: основная строка таблицы + опциональная строка CPE/evidence.
_TABLE_ROW_RE = re.compile(
    r'<td class="bdu">\s*(BDU:\d{4}-\d+)\s*</td>\s*'
    r'<td class="risk[^"]*"[\s\S]*?<div[^>]*>\s*([^<]+?)\s*</div>\s*</td>\s*'
    r'<td class="desc">([\s\S]*?)</td>\s*</tr>'
    r'(?:\s*<tr[^>]*>\s*'
    r'<td class="fileslist\s+prods"[^>]*>([\s\S]*?)</td>\s*'
    r'<td class="desc\s+fileslist">([\s\S]*?)</td>\s*</tr>)?',
    re.I,
)

_REPORT_INFO_RE = re.compile(
    r'<td class="key">\s*([^<]+?)\s*</td>\s*'
    r'<td class="value">\s*([^<]*?)\s*</td>',
    re.I,
)

_STAT_ROW_RE = re.compile(
    r"<tr[^>]*>\s*"
    r"<td[^>]*>\s*<div[^>]*>\s*([^<]*?)\s*<div>\s*</td>\s*"
    r"<td>\s*(\d+)\s*</td>\s*"
    r"<td>\s*(\d+)\s*</td>",
    re.I,
)

# Карточка: BDU + название; дальше блоки «Описание» / «Меры» / «Ссылки».
_CARD_START_RE = re.compile(
    r'<td class="font10pt title key">\s*(BDU:\d{4}-\d+)\s*</td>\s*'
    r'<td class="font10pt bold value valueMargin">([\s\S]*?)</td>',
    re.I,
)

ProgressCb = Callable[[str, int, int | None], None]

RISK_CANON = {
    "критический": "Критический",
    "critical": "Критический",
    "высокий": "Высокий",
    "high": "Высокий",
    "средний": "Средний",
    "medium": "Средний",
    "moderate": "Средний",
    "низкий": "Низкий",
    "low": "Низкий",
    "недоступно": "Недоступно",
    "n/a": "Недоступно",
    "na": "Недоступно",
    "unavailable": "Недоступно",
}

RISK_RANK = {
    "Критический": 4,
    "Высокий": 3,
    "Средний": 2,
    "Низкий": 1,
    "Недоступно": 0,
}

_INFO_KEY_MAP = {
    "№ отчета": "report_id",
    "№ отчёта": "report_id",
    "№ сканирования": "scan_id",
    "Профиль": "profile",
    "Начало/завершение сканирования": "scan_window",
    "Формирование отчета": "report_formed_at",
    "Формирование отчёта": "report_formed_at",
}


def clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    text = html_lib.unescape(text)
    text = _TAG_RE.sub(" ", text)
    text = text.replace("\xa0", " ").replace("\r\n", "\n").replace("\r", "\n")
    text = _WS_RE.sub(" ", text)
    return text.strip()


def normalize_risk(raw: str) -> str:
    key = clean_text(raw).lower()
    if not key:
        return "Недоступно"
    return RISK_CANON.get(key, clean_text(raw))


def parse_risk_filter(spec: str | Sequence[str] | None) -> set[str] | None:
    """'critical,high' / 'Критический,Высокий' → множество канонических уровней."""
    if spec is None:
        return None
    if isinstance(spec, str):
        parts = [p.strip() for p in spec.replace(";", ",").split(",")]
    else:
        parts = [str(p).strip() for p in spec]
    parts = [p for p in parts if p]
    if not parts:
        return None
    out: set[str] = set()
    for part in parts:
        canon = normalize_risk(part)
        if canon not in RISK_RANK and part.lower() not in RISK_CANON:
            raise ValueError(
                f"Неизвестный уровень риска: {part!r}. "
                "Допустимо: critical/high/medium/low или "
                "Критический/Высокий/Средний/Низкий"
            )
        out.add(canon)
    return out


def _read_html(path: Path, progress: ProgressCb | None = None) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"Нет HTML ScanOVAL: {path}")
    size = path.stat().st_size
    if progress:
        progress("read", 0, size if size > 0 else None)
    # utf-8 с запасным cp1251 — отчёты ScanOVAL обычно UTF-8.
    raw = path.read_bytes()
    if progress:
        progress("read", len(raw), size if size > 0 else None)
    for enc in ("utf-8", "utf-8-sig", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def looks_like_scanoval_html(source: str | Path, *, peek_bytes: int = 256_000) -> bool:
    """Эвристика: HTML-отчёт ScanOVAL (таблица BDU / reportInfo / vulnerabilitiesTbl).

    Принимает путь к файлу или уже прочитанный текст. Для пути читает только
    начало файла — достаточно для автодетекта в GUI без полного парсинга.
    """
    text: str
    if isinstance(source, Path):
        path = source
        if not path.is_file():
            return False
        raw = path.read_bytes()[: max(4096, peek_bytes)]
        text = ""
        for enc in ("utf-8", "utf-8-sig", "cp1251"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if not text:
            text = raw.decode("utf-8", errors="replace")
    else:
        raw_s = str(source)
        # Строка-путь (без разметки) vs уже прочитанный HTML.
        maybe = Path(raw_s)
        if "<" not in raw_s[:500] and maybe.is_file():
            return looks_like_scanoval_html(maybe, peek_bytes=peek_bytes)
        text = raw_s

    sample = text[:peek_bytes]
    low = sample.lower()
    markers = (
        "vulnerabilitiestbl",
        'class="bdu"',
        "reportinfo",
        "vulnerabilitieslist",
        "scanoval",
    )
    hits = sum(1 for m in markers if m in low)
    if hits >= 2:
        return True
    # Одна сильная метка + BDU-ID в начале файла.
    if ("vulnerabilitiestbl" in low or 'class="bdu"' in low) and _BDU_RE.search(sample):
        return True
    return False


_RU_DT_RE = re.compile(
    r"(?P<d>\d{1,2})\.(?P<m>\d{1,2})\.(?P<y>\d{4})"
    r"(?:\s+(?P<H>\d{1,2}):(?P<M>\d{1,2})(?::(?P<S>\d{1,2}))?)?"
)


def parse_ru_datetime(text: str | None) -> datetime | None:
    """«17.11.2026 0:00:30» / «16.11.2026» → datetime (без TZ)."""
    if not text:
        return None
    m = _RU_DT_RE.search(str(text).strip())
    if not m:
        return None
    try:
        return datetime(
            int(m.group("y")),
            int(m.group("m")),
            int(m.group("d")),
            int(m.group("H") or 0),
            int(m.group("M") or 0),
            int(m.group("S") or 0),
        )
    except ValueError:
        return None


def parse_scan_window(
    window: str | None,
) -> tuple[datetime | None, datetime | None]:
    """«16.11.2026 23:48:25 / 17.11.2026 0:00:00» → (начало, конец)."""
    if not window:
        return None, None
    parts = re.split(r"\s*/\s*", str(window).strip(), maxsplit=1)
    start = parse_ru_datetime(parts[0] if parts else None)
    end = parse_ru_datetime(parts[1] if len(parts) > 1 else None)
    return start, end


def normalize_scan_meta(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Нормализованная мета выгрузки: id + ISO-даты для фильтров отчётов (S6)."""
    src = dict(raw or {})
    report_id = src.get("report_id")
    scan_id = src.get("scan_id")
    scan_window = src.get("scan_window")
    report_formed_at = src.get("report_formed_at")
    start_dt, end_dt = parse_scan_window(
        str(scan_window) if scan_window else None
    )
    formed_dt = parse_ru_datetime(
        str(report_formed_at) if report_formed_at else None
    )
    # Дата скана для фильтра: конец окна, иначе начало, иначе формирование отчёта.
    scan_date: date | None = None
    for dt in (end_dt, start_dt, formed_dt):
        if dt is not None:
            scan_date = dt.date()
            break
    out: dict[str, Any] = {
        "report_id": str(report_id).strip() if report_id else None,
        "scan_id": str(scan_id).strip() if scan_id else None,
        "profile": src.get("profile"),
        "scan_window": scan_window,
        "report_formed_at": report_formed_at,
        "scan_started_at": start_dt.isoformat(sep=" ") if start_dt else None,
        "scan_finished_at": end_dt.isoformat(sep=" ") if end_dt else None,
        "report_formed_at_iso": (
            formed_dt.isoformat(sep=" ") if formed_dt else None
        ),
        "scan_date": scan_date.isoformat() if scan_date else None,
    }
    return out


def attach_scan_meta_to_vulns(
    vulns: list[dict[str, Any]],
    scan_meta: dict[str, Any] | None,
) -> None:
    """Проставляет report_id / scan_id / даты скана на каждую VU (in-place)."""
    norm = normalize_scan_meta(scan_meta)
    report_id = norm.get("report_id")
    scan_id = norm.get("scan_id")
    scan_date = norm.get("scan_date")
    if not report_id and not scan_id and not scan_date:
        return
    for vul in vulns:
        if report_id and not vul.get("report_id"):
            vul["report_id"] = report_id
        if scan_id and not vul.get("scan_id"):
            vul["scan_id"] = scan_id
        if scan_date and not vul.get("scan_date"):
            vul["scan_date"] = scan_date
        if norm.get("scan_started_at") and not vul.get("scan_started_at"):
            vul["scan_started_at"] = norm["scan_started_at"]
        if norm.get("scan_finished_at") and not vul.get("scan_finished_at"):
            vul["scan_finished_at"] = norm["scan_finished_at"]
        if norm.get("report_formed_at") and not vul.get("report_formed_at"):
            vul["report_formed_at"] = norm["report_formed_at"]


def parse_report_meta(html: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    info_block = re.search(
        r'<div class="reportInfo">([\s\S]*?)</div>\s*<div class="reportStat"',
        html,
        re.I,
    )
    blob = info_block.group(1) if info_block else html[:500_000]
    for key_raw, val_raw in _REPORT_INFO_RE.findall(blob):
        key = clean_text(key_raw)
        val = clean_text(val_raw)
        mapped = _INFO_KEY_MAP.get(key)
        if mapped:
            meta[mapped] = val
        else:
            meta.setdefault("report_info_extra", {})[key] = val

    stats: dict[str, dict[str, int]] = {}
    stat_block = re.search(
        r'<div class="reportStat">([\s\S]*?)</div>\s*<div class="vulnerabilities"',
        html,
        re.I,
    )
    sblob = stat_block.group(1) if stat_block else ""
    for level_raw, found, total in _STAT_ROW_RE.findall(sblob):
        level = clean_text(level_raw)
        if not level:
            continue
        stats[level] = {"found": int(found), "total": int(total)}
    if stats:
        meta["stats"] = stats

    # ISO-поля для фильтров экрана отчётов (S6), без ломки исходных строк.
    norm = normalize_scan_meta(meta)
    for key in (
        "scan_started_at",
        "scan_finished_at",
        "report_formed_at_iso",
        "scan_date",
    ):
        if norm.get(key):
            meta[key] = norm[key]
    return meta


def iter_table_hits(html: str) -> Iterable[dict[str, Any]]:
    for m in _TABLE_ROW_RE.finditer(html):
        bdu, risk_raw, desc, cpe_raw, evidence_raw = m.groups()
        cpe = clean_text(cpe_raw)
        evidence = redact_evidence_item(clean_text(evidence_raw))
        yield {
            "id": _normalize_bdu(bdu),
            "risk": normalize_risk(risk_raw),
            "text": clean_text(desc),
            "cpe": [cpe] if cpe else [],
            "evidence": [evidence] if evidence else [],
        }


def _normalize_bdu(raw: str) -> str:
    text = clean_text(raw)
    m = _BDU_RE.search(text)
    if not m:
        return text
    # Единый вид: BDU:YYYY-NNNNN
    return "BDU:" + m.group(0).split(":", 1)[1]


def parse_cards(html: str) -> dict[str, dict[str, Any]]:
    """Карточки vulnerabilitiesList → name / text / remediation / cve."""
    idx = html.find('class="vulnerabilitiesList"')
    if idx < 0:
        return {}
    section = html[idx:]
    starts = list(_CARD_START_RE.finditer(section))
    cards: dict[str, dict[str, Any]] = {}
    for i, m in enumerate(starts):
        bdu = _normalize_bdu(m.group(1))
        name = clean_text(m.group(2))
        end = starts[i + 1].start() if i + 1 < len(starts) else len(section)
        body = section[m.end() : end]

        description = ""
        remediation = ""
        desc_m = re.search(
            r"Описание уязвимости[\s\S]*?</tr>\s*<tr>\s*"
            r'<td colspan="2">([\s\S]*?)</td>',
            body,
            re.I,
        )
        if desc_m:
            description = clean_text(desc_m.group(1))
        rem_m = re.search(
            r"Возможные меры[\s\S]*?</tr>\s*<tr>\s*"
            r'<td colspan="2">([\s\S]*?)</td>',
            body,
            re.I,
        )
        if rem_m:
            remediation = clean_text(rem_m.group(1))

        cves = sorted({c.upper() for c in _CVE_RE.findall(body)})
        card = {
            "name": name or bdu,
            "text": description,
            "remediation": remediation,
            "cve": cves,
        }
        # При дублях карточек — берём более длинное описание.
        prev = cards.get(bdu)
        if prev is None or len(card["text"]) > len(prev.get("text") or ""):
            cards[bdu] = card
        elif prev is not None:
            prev_cve = set(prev.get("cve") or [])
            prev["cve"] = sorted(prev_cve | set(cves))
            if not prev.get("remediation") and remediation:
                prev["remediation"] = remediation
            if (not prev.get("name") or prev["name"] == bdu) and name:
                prev["name"] = name
    return cards


def _higher_risk(a: str, b: str) -> str:
    return a if RISK_RANK.get(a, -1) >= RISK_RANK.get(b, -1) else b


def _merge_vul(dst: dict[str, Any], src: dict[str, Any]) -> None:
    if len(src.get("text") or "") > len(dst.get("text") or ""):
        dst["text"] = src["text"]
    if src.get("name") and (
        not dst.get("name") or dst["name"] == dst["id"] or len(src["name"]) > len(dst.get("name") or "")
    ):
        dst["name"] = src["name"]
    dst["risk"] = _higher_risk(dst.get("risk") or "Недоступно", src.get("risk") or "Недоступно")
    for key in ("cpe", "evidence", "cve"):
        merged = list(dict.fromkeys([*(dst.get(key) or []), *(src.get(key) or [])]))
        if merged:
            dst[key] = merged
    if src.get("remediation") and (
        not dst.get("remediation")
        or len(src["remediation"]) > len(dst.get("remediation") or "")
    ):
        dst["remediation"] = src["remediation"]


def _name_from_text(text: str, bdu: str) -> str:
    if not text:
        return bdu
    # Короткое имя: первое предложение / обрезка.
    cut = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
    if len(cut) > 120:
        cut = cut[:117].rstrip() + "…"
    return cut or bdu


def build_vulnerabilities(
    html: str,
    *,
    risk_filter: set[str] | None = None,
    limit: int | None = None,
    dedup: bool = True,
    use_cards: bool = True,
    progress: ProgressCb | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Разбор HTML → список VU и служебная статистика парсера."""
    if progress:
        progress("meta", 0, None)
    report_meta = parse_report_meta(html)

    if progress:
        progress("table", 0, None)
    rows = list(iter_table_hits(html))
    raw_count = len(rows)
    risk_hist = Counter(r["risk"] for r in rows)

    cards: dict[str, dict[str, Any]] = {}
    if use_cards:
        if progress:
            progress("cards", 0, None)
        cards = parse_cards(html)

    ordered: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}

    for i, row in enumerate(rows):
        bdu = _normalize_bdu(row["id"])
        rec: dict[str, Any] = {
            "id": bdu,
            "name": _name_from_text(row["text"], bdu),
            "text": row["text"] or bdu,
            "risk": row["risk"],
        }
        if row["cpe"]:
            rec["cpe"] = list(row["cpe"])
        if row["evidence"]:
            rec["evidence"] = list(row["evidence"])

        card = cards.get(bdu)
        if card:
            if card.get("name"):
                rec["name"] = card["name"]
            # Текст карточки часто короче списка — берём более длинный.
            card_text = card.get("text") or ""
            if len(card_text) > len(rec["text"]):
                rec["text"] = card_text
            elif not rec["text"] and card_text:
                rec["text"] = card_text
            if card.get("remediation"):
                rec["remediation"] = card["remediation"]
            if card.get("cve"):
                rec["cve"] = list(card["cve"])

        if not rec.get("text"):
            rec["text"] = rec["name"] or bdu

        if dedup:
            if bdu in by_id:
                _merge_vul(by_id[bdu], rec)
            else:
                by_id[bdu] = rec
                ordered.append(rec)
        else:
            ordered.append(rec)

        if progress and ((i + 1) % 200 == 0 or i + 1 == raw_count):
            progress("table", i + 1, raw_count)

    if progress:
        progress("filter", 0, None)

    vulns = ordered
    if risk_filter is not None:
        vulns = [v for v in vulns if v.get("risk") in risk_filter]

    before_limit = len(vulns)
    # Top-N: при лимите сначала более высокий риск (не «первые N строк таблицы»).
    if limit is not None and limit >= 0:
        vulns = sorted(
            vulns,
            key=lambda v: -RISK_RANK.get(v.get("risk") or "", -1),
        )
        vulns = vulns[:limit]

    if progress:
        progress("filter", len(vulns), before_limit)

    stats = {
        "rows_raw": raw_count,
        "unique_before_filter": len(ordered) if dedup else raw_count,
        "after_risk_filter": before_limit,
        "vulnerabilities_count": len(vulns),
        "risk_histogram_raw": dict(risk_hist),
        "cards_count": len(cards),
        "dedup": dedup,
        "risk_filter": sorted(risk_filter) if risk_filter else None,
        "limit": limit,
    }
    return vulns, {**report_meta, **stats}


def lookup_vulxml_by_ids(
    path: Path,
    ids: Sequence[str],
    *,
    progress: ProgressCb | None = None,
) -> dict[str, dict[str, Any]]:
    """Стриминговый поиск записей в vulxml.xml(.gz) по множеству BDU-ID."""
    from .import_bdu import clean_text as bdu_clean
    from .import_bdu import iter_vulns, vul_to_record

    want = {_normalize_bdu(i) for i in ids if i}
    if not want:
        return {}
    if not path.is_file():
        raise FileNotFoundError(f"Нет vulxml: {path}")

    found: dict[str, dict[str, Any]] = {}
    scanned = 0
    for elem in iter_vulns(path):
        scanned += 1
        ident = _normalize_bdu(bdu_clean(elem.findtext("identifier")))
        if ident not in want or ident in found:
            continue
        found[ident] = vul_to_record(elem)
        if progress and len(found) % 50 == 0:
            progress("enrich_vulxml", len(found), len(want))
        if len(found) >= len(want):
            break
    if progress:
        progress("enrich_vulxml", len(found), len(want))
    # Служебное поле для отладки объёма скана (не в JSON VU).
    _ = scanned
    return found


def lookup_vullist_by_ids(
    path: Path,
    ids: Sequence[str],
    *,
    progress: ProgressCb | None = None,
) -> dict[str, dict[str, Any]]:
    """Поиск в vullist.xlsx по идентификатору (fallback, если нет в vulxml)."""
    try:
        import openpyxl
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Нужен openpyxl: pip install openpyxl") from exc

    want = {_normalize_bdu(i) for i in ids if i}
    if not want:
        return {}
    if not path.is_file():
        raise FileNotFoundError(f"Нет vullist: {path}")

    from .import_bdu import vullist_row_to_record

    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    found: dict[str, dict[str, Any]] = {}
    try:
        sheet_name = "Уязвимости"
        ws = (
            wb[sheet_name]
            if sheet_name in wb.sheetnames
            else wb[wb.sheetnames[0]]
        )
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i < 3 or not row or row[0] is None:
                continue
            ident = _normalize_bdu(clean_text(row[0]))
            if ident not in want or ident in found:
                continue
            rec = vullist_row_to_record(row)
            if rec is None:
                continue
            found[ident] = rec
            if progress and len(found) % 50 == 0:
                progress("enrich_vullist", len(found), len(want))
            if len(found) >= len(want):
                break
    finally:
        wb.close()
    if progress:
        progress("enrich_vullist", len(found), len(want))
    return found


def _apply_bdu_record(
    vul: dict[str, Any],
    bdu: dict[str, Any],
    *,
    source: str,
    min_text_len: int,
) -> bool:
    """Подтянуть name/text/cve/cwe из записи БДУ. True — если текст обновили."""
    html_text = vul.get("text") or ""
    bdu_text = bdu.get("text") or ""
    enriched = False

    # Короткий HTML → берём более полное описание БДУ; длинный HTML не укорачиваем.
    if (
        bdu_text
        and len(html_text) < min_text_len
        and len(bdu_text) > len(html_text)
    ):
        vul["text"] = bdu_text
        enriched = True

    bdu_name = bdu.get("name") or ""
    if bdu_name and (
        not vul.get("name")
        or vul["name"] == vul.get("id")
        or len(bdu_name) > len(vul.get("name") or "")
    ):
        vul["name"] = bdu_name

    for key in ("cve", "cwe"):
        merged = list(
            dict.fromkeys([*(vul.get(key) or []), *(bdu.get(key) or [])])
        )
        if merged:
            vul[key] = merged

    if enriched:
        vul["enriched_from"] = source
    return enriched


def enrich_vulnerabilities(
    vulns: list[dict[str, Any]],
    *,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    min_text_len: int = DEFAULT_ENRICH_MIN_LEN,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    """S2: для коротких описаний HTML подтянуть текст из БДУ (офлайн).

    Порядок: vulxml → недостающие ID из vullist.
    """
    short_ids = [
        v["id"]
        for v in vulns
        if len(v.get("text") or "") < min_text_len
    ]
    # Даже для «длинных» HTML полезно добрать CVE/CWE — ищем все ID.
    all_ids = [v["id"] for v in vulns]
    stats: dict[str, Any] = {
        "enabled": True,
        "min_text_len": min_text_len,
        "short_before": len(short_ids),
        "looked_up": len(all_ids),
        "found_vulxml": 0,
        "found_vullist": 0,
        "enriched_text": 0,
        "missing": 0,
        "source_vulxml": portable_path(vulxml) if vulxml else None,
        "source_vullist": portable_path(vullist) if vullist else None,
    }
    if not all_ids:
        return stats

    by_id: dict[str, dict[str, Any]] = {}
    source_of: dict[str, str] = {}

    if vulxml is not None:
        found = lookup_vulxml_by_ids(vulxml, all_ids, progress=progress)
        stats["found_vulxml"] = len(found)
        for vid, rec in found.items():
            by_id[vid] = rec
            source_of[vid] = "vulxml"

    missing = [vid for vid in all_ids if vid not in by_id]
    if missing and vullist is not None:
        if vullist.is_file():
            found_xl = lookup_vullist_by_ids(vullist, missing, progress=progress)
            stats["found_vullist"] = len(found_xl)
            for vid, rec in found_xl.items():
                by_id[vid] = rec
                source_of[vid] = "vullist"
        else:
            stats["vullist_skipped"] = f"нет файла: {vullist}"

    enriched_n = 0
    missing_n = 0
    for vul in vulns:
        vid = vul["id"]
        bdu = by_id.get(vid)
        if not bdu:
            missing_n += 1
            continue
        if _apply_bdu_record(
            vul, bdu, source=source_of[vid], min_text_len=min_text_len
        ):
            enriched_n += 1

    stats["enriched_text"] = enriched_n
    stats["missing"] = missing_n
    stats["short_after"] = sum(
        1 for v in vulns if len(v.get("text") or "") < min_text_len
    )
    return stats


def parse_scanoval(
    path: Path,
    *,
    risk_filter: set[str] | Sequence[str] | str | None = None,
    limit: int | None = None,
    dedup: bool = True,
    use_cards: bool = True,
    enrich_bdu: bool = False,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    enrich_min_len: int = DEFAULT_ENRICH_MIN_LEN,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    """Главная точка S1(+S2): HTML → {meta, vulnerabilities}."""
    html = _read_html(path, progress=progress)

    risks = parse_risk_filter(risk_filter)
    vulns, parse_stats = build_vulnerabilities(
        html,
        risk_filter=risks,
        limit=limit,
        dedup=dedup,
        use_cards=use_cards,
        progress=progress,
    )

    enrich_stats: dict[str, Any] | None = None
    if enrich_bdu:
        # vulxml обязателен для S2; vullist — опциональный fallback (None = не трогать).
        enrich_stats = enrich_vulnerabilities(
            vulns,
            vulxml=vulxml if vulxml is not None else DEFAULT_VULXML,
            vullist=vullist,
            min_text_len=enrich_min_len,
            progress=progress,
        )

    # S6: report_id / scan_id / даты — и в meta корпуса, и на каждой VU.
    attach_scan_meta_to_vulns(vulns, parse_stats)

    meta = {
        "description": (
            "Уязвимости из HTML-отчёта ScanOVAL (выгрузка хоста). "
            "Только VU; для полного корпуса VU–TT–TH см. шаг S3."
        ),
        "source": "scanoval_html",
        "source_html": portable_path(path),
        "extracted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vulnerabilities_count": len(vulns),
        "report_id": parse_stats.get("report_id"),
        "scan_id": parse_stats.get("scan_id"),
        "profile": parse_stats.get("profile"),
        "scan_window": parse_stats.get("scan_window"),
        "report_formed_at": parse_stats.get("report_formed_at"),
        "scan_started_at": parse_stats.get("scan_started_at"),
        "scan_finished_at": parse_stats.get("scan_finished_at"),
        "report_formed_at_iso": parse_stats.get("report_formed_at_iso"),
        "scan_date": parse_stats.get("scan_date"),
        "stats": parse_stats.get("stats"),
        "parser": {
            "rows_raw": parse_stats.get("rows_raw"),
            "unique_before_filter": parse_stats.get("unique_before_filter"),
            "after_risk_filter": parse_stats.get("after_risk_filter"),
            "risk_histogram_raw": parse_stats.get("risk_histogram_raw"),
            "cards_count": parse_stats.get("cards_count"),
            "dedup": parse_stats.get("dedup"),
            "risk_filter": parse_stats.get("risk_filter"),
            "limit": parse_stats.get("limit"),
        },
    }
    if enrich_stats is not None:
        meta["enrichment"] = enrich_stats
    return sanitize_corpus_payload({"meta": meta, "vulnerabilities": vulns})


def wants_corpus_mode(*, corpus_flag: bool, out: Path) -> bool:
    """S3: явный --corpus или имя выходного файла содержит 'corpus'."""
    if corpus_flag:
        return True
    name = out.name.lower()
    return "corpus" in name


def build_scanoval_corpus(
    vu_payload: dict[str, Any],
    *,
    thrlist: Path,
    tactics_path: Path,
    threat_limit: int | None = None,
    published_only: bool = True,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    """S3: VU из ScanOVAL + TH(thrlist или bdu_corpus) + TT(tactics) → контракт pipeline."""
    from .import_bdu import (
        BUNDLED_THREAT_CORPUS,
        load_techniques_for_corpus,
        load_threats_or_bundled,
    )

    if progress:
        progress("threats", 0, None)
    threats, threats_origin = load_threats_or_bundled(
        thrlist, limit=threat_limit, published_only=published_only
    )
    if progress:
        progress("threats", len(threats), None)

    if progress:
        progress("tactics", 0, None)
    tactics = load_techniques_for_corpus(tactics_path)
    if progress:
        progress("tactics", len(tactics), None)

    vulns = list(vu_payload.get("vulnerabilities") or [])
    base_meta = dict(vu_payload.get("meta") or {})
    if threats_origin == "bdu_corpus":
        description = (
            "Корпус VU–TT–TH: уязвимости из HTML ScanOVAL + угрозы из "
            "data/bdu_corpus.json (thrlist.xlsx не найден) + тактики "
            "Приложения 11. Готов для src.cli / gui.main."
        )
        source = "scanoval_html+bdu_corpus+tactics"
        source_thrlist = portable_path(BUNDLED_THREAT_CORPUS) or "data/bdu_corpus.json"
    else:
        description = (
            "Корпус VU–TT–TH: уязвимости из HTML ScanOVAL + угрозы thrlist "
            "+ тактики Приложения 11. Готов для src.cli / gui.main."
        )
        source = "scanoval_html+thrlist+tactics"
        source_thrlist = portable_path(thrlist) or Path(thrlist).name
    base_meta.update(
        {
            "description": description,
            "source": source,
            "source_thrlist": source_thrlist,
            "source_tactics": portable_path(tactics_path) or Path(tactics_path).name,
            "threats_origin": threats_origin,
            "threat_limit": threat_limit,
            "note": (
                "expert_links пуст: для метрик Acc/P/R/F1 нужна экспертная "
                "разметка (см. sample_corpus.json / extended_corpus.json)"
            ),
        }
    )
    if threats_origin == "bdu_corpus":
        base_meta["thrlist_missing"] = portable_path(thrlist) or Path(thrlist).name
    from .converters.contract import assemble_corpus

    return sanitize_corpus_payload(
        assemble_corpus(
            vulnerabilities=vulns,
            threats=threats,
            tactics=tactics,
            expert_links=[],
            meta=base_meta,
            normalize=False,
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "ScanOVAL HTML → JSON VU (S1/S2) или полный корпус VU–TT–TH (S3: --corpus)"
        )
    )
    parser.add_argument(
        "--html",
        type=Path,
        default=DEFAULT_HTML,
        help="Путь к HTML-отчёту ScanOVAL",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help=(
            "Куда записать JSON "
            f"(по умолчанию data/scanoval_vulns.json или "
            f"data/scanoval_corpus.json при --corpus)"
        ),
    )
    parser.add_argument(
        "--risk",
        type=str,
        default=None,
        help="Фильтр уровней: critical,high или Критический,Высокий",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help=(
            "Top-N после фильтра/дедупа: не более N записей "
            "(сначала более высокий риск)"
        ),
    )
    parser.add_argument(
        "--no-dedup",
        action="store_true",
        help="Не склеивать дубли одного BDU (разные CPE/пути)",
    )
    parser.add_argument(
        "--no-cards",
        action="store_true",
        help="Не разбирать карточки vulnerabilitiesList (быстрее, меньше полей)",
    )
    parser.add_argument(
        "--enrich-bdu",
        action="store_true",
        help="S2: подтянуть короткие описания из vulxml/vullist по BDU-ID",
    )
    parser.add_argument(
        "--vulxml",
        type=Path,
        default=DEFAULT_VULXML,
        help="Путь к vulxml.xml.gz (для --enrich-bdu)",
    )
    parser.add_argument(
        "--vullist",
        type=Path,
        default=DEFAULT_VULLIST,
        help="Путь к vullist.xlsx (fallback, если ID нет в vulxml)",
    )
    parser.add_argument(
        "--enrich-min-len",
        type=int,
        default=DEFAULT_ENRICH_MIN_LEN,
        help=(
            "Порог длины текста HTML: короче — приоритет описания БДУ "
            f"(по умолчанию {DEFAULT_ENRICH_MIN_LEN})"
        ),
    )
    parser.add_argument(
        "--no-vullist",
        action="store_true",
        help="Не использовать vullist.xlsx при обогащении",
    )
    parser.add_argument(
        "--corpus",
        action="store_true",
        help="S3: добавить TH(thrlist) + TT(tactics) → полный корпус pipeline",
    )
    parser.add_argument(
        "--thrlist",
        type=Path,
        default=DEFAULT_THRLIST,
        help="Путь к thrlist.xlsx (для --corpus / S3)",
    )
    parser.add_argument(
        "--tactics",
        type=Path,
        default=DEFAULT_TACTICS,
        help="Путь к tactics.json Приложения 11 (для --corpus / S3)",
    )
    parser.add_argument(
        "--threat-limit",
        type=int,
        default=None,
        help="Ограничить число угроз в корпусе (по умолчанию все опубликованные)",
    )
    parser.add_argument(
        "--all-status",
        action="store_true",
        help="Брать угрозы со всеми статусами, не только «Опубликована»",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Не печатать прогресс",
    )
    args = parser.parse_args(argv)

    if args.limit is not None and args.limit < 0:
        print("--limit должен быть >= 0", file=sys.stderr)
        return 1
    if args.enrich_min_len < 0:
        print("--enrich-min-len должен быть >= 0", file=sys.stderr)
        return 1
    if args.threat_limit is not None and args.threat_limit < 0:
        print("--threat-limit должен быть >= 0", file=sys.stderr)
        return 1

    out = args.out
    if out is None:
        out = DEFAULT_CORPUS_OUT if args.corpus else DEFAULT_OUT
    corpus_mode = wants_corpus_mode(corpus_flag=args.corpus, out=out)

    def _progress(stage: str, cur: int, total: int | None) -> None:
        if args.quiet:
            return
        if stage == "read":
            if total:
                mb = cur / (1024 * 1024)
                total_mb = total / (1024 * 1024)
                print(f"  [read] {mb:.1f}/{total_mb:.1f} МБ", file=sys.stderr)
            else:
                print(f"  [read] {cur} байт", file=sys.stderr)
        elif total:
            print(f"  [{stage}] {cur}/{total}", file=sys.stderr)
        elif stage in ("threats", "tactics") and cur:
            print(f"  [{stage}] {cur}", file=sys.stderr)
        else:
            print(f"  [{stage}] …", file=sys.stderr)

    try:
        result = parse_scanoval(
            args.html,
            risk_filter=args.risk,
            limit=args.limit,
            dedup=not args.no_dedup,
            use_cards=not args.no_cards,
            enrich_bdu=args.enrich_bdu,
            vulxml=args.vulxml if args.enrich_bdu else None,
            vullist=(
                None
                if (not args.enrich_bdu or args.no_vullist)
                else args.vullist
            ),
            enrich_min_len=args.enrich_min_len,
            progress=None if args.quiet else _progress,
        )
        if corpus_mode:
            result = build_scanoval_corpus(
                result,
                thrlist=args.thrlist,
                tactics_path=args.tactics,
                threat_limit=args.threat_limit,
                published_only=not args.all_status,
                progress=None if args.quiet else _progress,
            )
    except FileNotFoundError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    result = sanitize_corpus_payload(result)
    out.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    meta = result["meta"]
    parser_meta = meta.get("parser") or {}
    print(
        f"rows={parser_meta.get('rows_raw')}  "
        f"unique={parser_meta.get('unique_before_filter')}  "
        f"after_risk={parser_meta.get('after_risk_filter')}  "
        f"VU={meta['vulnerabilities_count']}"
    )
    if corpus_mode:
        print(
            f"TH={meta.get('threats_count')}  "
            f"TT={meta.get('tactics_count')}  "
            f"(корпус S3)"
        )
    hist = parser_meta.get("risk_histogram_raw") or {}
    if hist:
        hist_s = ", ".join(f"{k}={v}" for k, v in sorted(hist.items(), key=lambda x: -x[1]))
        print(f"риск (сырой список): {hist_s}")
    enrich = meta.get("enrichment") or {}
    if enrich:
        print(
            f"enrich: short {enrich.get('short_before')}→{enrich.get('short_after')}  "
            f"text+={enrich.get('enriched_text')}  "
            f"vulxml={enrich.get('found_vulxml')}  "
            f"vullist={enrich.get('found_vullist')}  "
            f"missing={enrich.get('missing')}"
        )
    if meta.get("report_id"):
        print(f"report_id={meta['report_id']}  scan_id={meta.get('scan_id')}")
    print(f"JSON: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
