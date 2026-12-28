"""Импортёр БДУ ФСТЭК → JSON-корпус прототипа VU–TT–TH.

Читает локальные выгрузки (не в git):
  input/bdu/thrlist.xlsx
  input/bdu/vulxml.xml.gz
и тактики из data/tactics.json (Приложение 11).

Выборка уязвимостей стримится из gzip-XML без полной распаковки в репозиторий.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from .host_sanitize import portable_path, sanitize_corpus_payload

ROOT = Path(__file__).resolve().parents[3]
PROTO = Path(__file__).resolve().parents[1]

DEFAULT_THRLIST = ROOT / "input" / "bdu" / "thrlist.xlsx"
DEFAULT_VULXML = ROOT / "input" / "bdu" / "vulxml.xml.gz"
DEFAULT_VULLIST = ROOT / "input" / "bdu" / "vullist.xlsx"
DEFAULT_TACTICS = PROTO / "data" / "tactics.json"
DEFAULT_OUT = PROTO / "data" / "bdu_corpus.json"
# Поставленный перечень угроз (сборка из опубликованных записей thrlist).
# Читается, когда input/bdu/thrlist.xlsx не попал в выгрузку: input/ не в git.
BUNDLED_THREAT_CORPUS = PROTO / "data" / "bdu_corpus.json"

_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_CWE_RE = re.compile(r"CWE-?\d+", re.I)

# Идентификаторы демо-корпуса (гл. 3) — включаются по умолчанию.
DEMO_VUL_IDS = (
    "BDU:2019-00122",
    "BDU:2019-00764",
    "BDU:2019-01861",
    "BDU:2021-02033",
    "BDU:2021-03092",
    "BDU:2015-00285",
)

# Ключевые слова для приоритетной выборки (КИИ / телеком / АСУ ТП).
DEFAULT_KEYWORDS = (
    "SCADA",
    "ПЛК",
    "контроллер",
    "коммутатор",
    "Siemens",
    "Schneider",
    "Cisco",
    "маршрутизатор",
    "телеком",
    "АСУ",
    "industrial",
    "IEC 61850",
    "Modicon",
    "SIMATIC",
    "Scalance",
)

_WS_RE = re.compile(r"\s+")
_X000D_RE = re.compile(r"_x000[Dd]_")


def clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    text = _X000D_RE.sub("\n", text)
    text = text.replace("\xa0", " ").replace("\r\n", "\n").replace("\r", "\n")
    text = _WS_RE.sub(" ", text)
    return text.strip()


def ubi_id(raw: Any) -> str:
    """Числовой идентификатор thrlist → UBI.NNN."""
    try:
        n = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Некорректный идентификатор угрозы: {raw!r}") from exc
    return f"UBI.{n:03d}"


def load_threats(
    path: Path,
    *,
    limit: int | None = None,
    published_only: bool = True,
) -> list[dict[str, str]]:
    try:
        import openpyxl
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Нужен openpyxl: pip install openpyxl"
        ) from exc

    if not path.is_file():
        raise FileNotFoundError(f"Нет thrlist: {path}")

    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        ws = wb[wb.sheetnames[0]]
        threats: list[dict[str, str]] = []
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i < 2:
                continue
            if not row or row[0] is None:
                continue
            status = clean_text(row[10] if len(row) > 10 else "")
            if published_only and status and status.lower() != "опубликована":
                continue
            name = clean_text(row[1])
            description = clean_text(row[2])
            if not name and not description:
                continue
            threats.append(
                {
                    "id": ubi_id(row[0]),
                    "name": name or ubi_id(row[0]),
                    "text": description or name,
                }
            )
            if limit is not None and len(threats) >= limit:
                break
        return threats
    finally:
        wb.close()


def _same_path(left: Path, right: Path) -> bool:
    """Один и тот же путь. На Windows без учёта регистра, на POSIX — с учётом."""
    a = Path(left).expanduser().resolve(strict=False)
    b = Path(right).expanduser().resolve(strict=False)
    if os.name == "nt":
        return os.path.normcase(str(a)) == os.path.normcase(str(b))
    return str(a) == str(b)


def load_bundled_threats(*, limit: int | None = None) -> list[dict[str, str]]:
    """Угрозы из поставленного ``data/bdu_corpus.json`` (не из xlsx)."""
    path = BUNDLED_THREAT_CORPUS
    if not path.is_file():
        raise FileNotFoundError(
            f"Нет thrlist и нет встроенного перечня угроз: {path}"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Встроенный перечень угроз повреждён: {path} ({exc})"
        ) from exc
    raw = payload.get("threats") if isinstance(payload, dict) else None
    if not isinstance(raw, list):
        raise ValueError(f"Во встроенном корпусе нет списка threats: {path}")
    threats: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        tid = clean_text(item.get("id"))
        if not tid:
            continue
        name = clean_text(item.get("name")) or tid
        text = clean_text(item.get("text")) or name
        threats.append({"id": tid, "name": name, "text": text})
        if limit is not None and len(threats) >= limit:
            break
    if not threats:
        raise ValueError(f"Во встроенном корпусе нет угроз: {path}")
    return threats


def load_threats_or_bundled(
    path: Path,
    *,
    limit: int | None = None,
    published_only: bool = True,
    default_path: Path | None = None,
) -> tuple[list[dict[str, str]], str]:
    """Угрозы из thrlist.xlsx.

    Если нет именно файла по умолчанию (``input/bdu/thrlist.xlsx``) и
    запрошены опубликованные угрозы — берёт ``data/bdu_corpus.json``.
    Чужой отсутствующий путь и ошибка чтения xlsx сюда не подменяются.
    Возвращает ``(threats, origin)``, origin — ``thrlist`` или ``bdu_corpus``.
    """
    path = Path(path)
    default = DEFAULT_THRLIST if default_path is None else Path(default_path)
    if path.is_file():
        return (
            load_threats(path, limit=limit, published_only=published_only),
            "thrlist",
        )
    if _same_path(path, default):
        if not published_only:
            raise FileNotFoundError(
                f"Нет thrlist: {path}. Неопубликованные угрозы читаются только "
                "из этого xlsx."
            )
        try:
            return load_bundled_threats(limit=limit), "bdu_corpus"
        except FileNotFoundError:
            raise FileNotFoundError(
                f"Нет thrlist: {path}. Нет и встроенного перечня угроз: "
                f"{BUNDLED_THREAT_CORPUS}"
            ) from None
    raise FileNotFoundError(f"Нет thrlist: {path}")


def _vul_text_blob(elem: ET.Element) -> str:
    parts = [
        elem.findtext("identifier") or "",
        elem.findtext("name") or "",
        elem.findtext("description") or "",
    ]
    soft = elem.find("vulnerable_software")
    if soft is not None:
        for s in soft.findall("soft"):
            parts.append(s.findtext("name") or "")
            parts.append(s.findtext("vendor") or "")
    return " ".join(parts)


def _cve_tokens(elem: ET.Element) -> list[str]:
    ids = elem.find("identifiers")
    if ids is None:
        return []
    out: list[str] = []
    for node in ids.findall("identifier"):
        typ = (node.get("type") or "").upper()
        val = clean_text(node.text)
        if typ == "CVE" and val:
            out.append(val)
    return out


def _cwe_tokens(elem: ET.Element) -> list[str]:
    cwes = elem.find("cwes")
    if cwes is None:
        return []
    out: list[str] = []
    for node in cwes.findall("cwe"):
        val = clean_text(node.get("id") or node.text)
        if val:
            if not val.upper().startswith("CWE"):
                val = f"CWE-{val}"
            out.append(val)
    return out


def vul_to_record(elem: ET.Element) -> dict[str, Any]:
    ident = clean_text(elem.findtext("identifier"))
    name = clean_text(elem.findtext("name"))
    description = clean_text(elem.findtext("description"))
    cves = _cve_tokens(elem)
    cwes = _cwe_tokens(elem)
    # Техтокены в тексте — чтобы предобработка их сохраняла.
    extra = " ".join(cves + cwes)
    text = f"{description} {extra}".strip() if extra else description
    rec: dict[str, Any] = {
        "id": ident,
        "name": name or ident,
        "text": text or name or ident,
    }
    if cves:
        rec["cve"] = cves
    if cwes:
        rec["cwe"] = cwes
    return rec


def iter_vulns(path: Path) -> Iterable[ET.Element]:
    if not path.is_file():
        raise FileNotFoundError(f"Нет vulxml: {path}")
    opener = gzip.open if path.suffix == ".gz" or path.name.endswith(".xml.gz") else open
    with opener(path, "rb") as fh:  # type: ignore[arg-type]
        for _event, elem in ET.iterparse(fh, events=("end",)):
            if elem.tag != "vul":
                continue
            yield elem
            elem.clear()


def select_vulnerabilities(
    path: Path,
    *,
    limit: int = 50,
    ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = None,
    include_demo: bool = True,
) -> list[dict[str, Any]]:
    """Стриминговая выборка уязвимостей.

    Приоритет: явные/демо ID → keyword-совпадения → прочие до limit.
    Явные и демо-ID всегда сохраняются, даже если limit меньше их числа.
    """
    want_ids = {i.strip() for i in (ids or []) if i and i.strip()}
    if include_demo:
        want_ids.update(DEMO_VUL_IDS)

    kws_lower = [k.lower() for k in (keywords or []) if k]
    required: dict[str, dict[str, Any]] = {}
    keyword_hits: list[dict[str, Any]] = []
    filler: list[dict[str, Any]] = []

    for elem in iter_vulns(path):
        ident = clean_text(elem.findtext("identifier"))
        if not ident:
            continue

        still_need_required = len(required) < len(want_ids)
        still_need_kw = len(keyword_hits) < limit
        still_need_fill = len(filler) < limit
        if not (still_need_required or still_need_kw or still_need_fill):
            break

        blob_l = _vul_text_blob(elem).lower()
        is_required = ident in want_ids
        is_kw = bool(kws_lower) and any(k in blob_l for k in kws_lower)

        if not (is_required or (is_kw and still_need_kw) or still_need_fill):
            continue

        rec = vul_to_record(elem)
        if is_required:
            required[ident] = rec
        elif is_kw and still_need_kw:
            keyword_hits.append(rec)
        elif still_need_fill:
            filler.append(rec)

    selected: dict[str, dict[str, Any]] = dict(required)
    for pool in (keyword_hits, filler):
        for rec in pool:
            if rec["id"] in selected:
                continue
            selected[rec["id"]] = rec
            if len(selected) >= max(limit, len(required)):
                break
        if len(selected) >= max(limit, len(required)):
            break

    priority = list(DEMO_VUL_IDS) + [
        i for i in (ids or []) if i not in DEMO_VUL_IDS
    ]
    ordered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pid in priority:
        if pid in selected and pid not in seen:
            ordered.append(selected[pid])
            seen.add(pid)
    for vid in sorted(selected.keys()):
        if vid in seen:
            continue
        ordered.append(selected[vid])
        seen.add(vid)

    keep_ids = set(required)
    head = [r for r in ordered if r["id"] in keep_ids]
    tail = [r for r in ordered if r["id"] not in keep_ids]
    room = max(0, limit - len(head))
    return head + tail[:room]


def load_techniques_for_corpus(path: Path) -> list[dict[str, str]]:
    """Техники Приложения 11 — справочник варианта G, не склейка тактик."""
    if not path.is_file():
        raise FileNotFoundError(f"Нет tactics.json: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for tac in data.get("tactics") or []:
        for tech in tac.get("techniques") or []:
            tid = str(tech.get("id") or "").strip()
            if not tid or tid in seen:
                continue
            seen.add(tid)
            name = clean_text(tech.get("name")) or tid
            text = clean_text(tech.get("text")) or name
            out.append({"id": tid, "name": name, "text": text})
    if out:
        return out
    return load_tactics_for_corpus(path)


def load_tactics_for_corpus(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Нет tactics.json: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    tactics_in = data.get("tactics") or []
    out: list[dict[str, str]] = []
    for tac in tactics_in:
        tid = tac.get("id") or tac.get("id_alt")
        name = clean_text(tac.get("name"))
        text = clean_text(tac.get("text")) or name
        if not tid:
            continue
        out.append({"id": tid, "name": name or tid, "text": text})
    return out


def _extract_cves(raw: Any) -> list[str]:
    text = clean_text(raw)
    if not text:
        return []
    return sorted({m.group(0).upper() for m in _CVE_RE.finditer(text)})


def _extract_cwes(raw: Any) -> list[str]:
    text = clean_text(raw)
    if not text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for m in _CWE_RE.finditer(text):
        token = m.group(0).upper()
        digits = re.sub(r"^CWE-?", "", token)
        if not digits.isdigit():
            continue
        token = f"CWE-{digits}"
        if token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out


def vullist_row_to_record(row: Sequence[Any]) -> dict[str, Any] | None:
    """Строка листа «Уязвимости» vullist.xlsx → ``{id, name, text, …}``."""
    if not row or row[0] is None:
        return None
    ident_raw = clean_text(row[0])
    if not ident_raw:
        return None
    # Нормализация: BDU:YYYY-NNNNN
    m_bdu = re.match(r"(?i)^BDU:(\d{4}-\d+)$", ident_raw)
    if not m_bdu:
        return None
    ident = f"BDU:{m_bdu.group(1)}"

    name = clean_text(row[1] if len(row) > 1 else "")
    description = clean_text(row[2] if len(row) > 2 else "")
    vendor = clean_text(row[3] if len(row) > 3 else "")
    product = clean_text(row[4] if len(row) > 4 else "")
    version = clean_text(row[5] if len(row) > 5 else "")
    soft_type = clean_text(row[6] if len(row) > 6 else "")
    risk = clean_text(row[13] if len(row) > 13 else "")
    status = clean_text(row[27] if len(row) > 27 else "")
    cwe_desc = clean_text(row[28] if len(row) > 28 else "")
    cwe_type = clean_text(row[29] if len(row) > 29 else "")

    cves = _extract_cves(row[19] if len(row) > 19 else "")
    cwes = _extract_cwes(cwe_type or cwe_desc)

    soft_bits = " ".join(x for x in (vendor, product, version, soft_type) if x)
    extra = " ".join(cves + cwes)
    text_parts = [p for p in (description, soft_bits, extra) if p]
    text = " ".join(text_parts).strip() or name or ident

    rec: dict[str, Any] = {
        "id": ident,
        "name": name or ident,
        "text": text,
    }
    if cves:
        rec["cve"] = cves
    if cwes:
        rec["cwe"] = cwes
    if risk:
        rec["risk"] = risk
    if status:
        rec["status"] = status
    if vendor:
        rec["vendor"] = vendor
    if product:
        rec["product"] = product
    return rec


def _vullist_row_blob(row: Sequence[Any]) -> str:
    parts = [
        clean_text(row[i] if len(row) > i else "")
        for i in (0, 1, 2, 3, 4, 5, 6, 7, 19, 28, 29)
    ]
    return " ".join(p for p in parts if p)


def select_vulnerabilities_vullist(
    path: Path,
    *,
    limit: int = 50,
    ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = None,
    include_demo: bool = True,
    published_only: bool = True,
) -> list[dict[str, Any]]:
    """Выборка VU из vullist.xlsx (альтернатива vulxml).

    Приоритет тот же, что у ``select_vulnerabilities``: явные/демо ID →
    keyword → прочие до ``limit``. Лист «Уязвимости»: заголовок в строке 3,
    данные с 4-й (0-based: skip first 3).
    """
    try:
        import openpyxl
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Нужен openpyxl: pip install openpyxl") from exc

    if not path.is_file():
        raise FileNotFoundError(f"Нет vullist: {path}")

    want_ids = {i.strip() for i in (ids or []) if i and i.strip()}
    if include_demo:
        want_ids.update(DEMO_VUL_IDS)

    kws_lower = [k.lower() for k in (keywords or []) if k]
    required: dict[str, dict[str, Any]] = {}
    keyword_hits: list[dict[str, Any]] = []
    filler: list[dict[str, Any]] = []

    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        sheet_name = "Уязвимости"
        ws = wb[sheet_name] if sheet_name in wb.sheetnames else wb[wb.sheetnames[0]]
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i < 3:
                continue
            if not row or row[0] is None:
                continue

            still_need_required = len(required) < len(want_ids)
            still_need_kw = len(keyword_hits) < limit
            still_need_fill = len(filler) < limit
            if not (still_need_required or still_need_kw or still_need_fill):
                break

            status = clean_text(row[27] if len(row) > 27 else "")
            if published_only and status and status.lower() != "опубликована":
                # Демо/явные ID всё равно берём — иначе метрики демо ломаются.
                ident_peek = clean_text(row[0])
                if ident_peek not in want_ids:
                    continue

            blob_l = _vullist_row_blob(row).lower()
            ident = clean_text(row[0])
            is_required = ident in want_ids
            is_kw = bool(kws_lower) and any(k in blob_l for k in kws_lower)

            if not (is_required or (is_kw and still_need_kw) or still_need_fill):
                continue

            rec = vullist_row_to_record(row)
            if rec is None:
                continue

            if is_required:
                required[rec["id"]] = rec
            elif is_kw and still_need_kw:
                keyword_hits.append(rec)
            elif still_need_fill:
                filler.append(rec)
    finally:
        wb.close()

    selected: dict[str, dict[str, Any]] = dict(required)
    for pool in (keyword_hits, filler):
        for rec in pool:
            if rec["id"] in selected:
                continue
            selected[rec["id"]] = rec
            if len(selected) >= max(limit, len(required)):
                break
        if len(selected) >= max(limit, len(required)):
            break

    priority = list(DEMO_VUL_IDS) + [
        i for i in (ids or []) if i not in DEMO_VUL_IDS
    ]
    ordered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pid in priority:
        if pid in selected and pid not in seen:
            ordered.append(selected[pid])
            seen.add(pid)
    for vid in sorted(selected.keys()):
        if vid in seen:
            continue
        ordered.append(selected[vid])
        seen.add(vid)

    keep_ids = set(required)
    head = [r for r in ordered if r["id"] in keep_ids]
    tail = [r for r in ordered if r["id"] not in keep_ids]
    room = max(0, limit - len(head))
    return head + tail[:room]


def build_corpus(
    *,
    thrlist: Path,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    tactics_path: Path,
    vul_limit: int = 50,
    threat_limit: int | None = None,
    vul_ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = DEFAULT_KEYWORDS,
    include_demo: bool = True,
    published_only: bool = True,
) -> dict[str, Any]:
    threats = load_threats(
        thrlist, limit=threat_limit, published_only=published_only
    )
    if vullist is not None:
        vulnerabilities = select_vulnerabilities_vullist(
            vullist,
            limit=vul_limit,
            ids=vul_ids,
            keywords=keywords,
            include_demo=include_demo,
            published_only=published_only,
        )
        vu_source = "vullist"
        vu_path = vullist
    else:
        if vulxml is None:
            raise ValueError("Нужен vulxml или vullist для сборки корпуса")
        vulnerabilities = select_vulnerabilities(
            vulxml,
            limit=vul_limit,
            ids=vul_ids,
            keywords=keywords,
            include_demo=include_demo,
        )
        vu_source = "vulxml"
        vu_path = vulxml
    tactics = load_techniques_for_corpus(tactics_path)

    from .converters.contract import assemble_corpus

    return sanitize_corpus_payload(
        assemble_corpus(
        vulnerabilities=vulnerabilities,
        threats=threats,
        tactics=tactics,
        expert_links=[],
        meta={
            "description": (
                "Корпус VU–TT–TH из локальных выгрузок БДУ ФСТЭК "
                f"(thrlist + выборка {vu_source}) и техник Приложения 11"
            ),
            "source": f"bdu_thrlist+{vu_source}+tactics",
            "source_thrlist": portable_path(thrlist),
            f"source_{vu_source}": portable_path(vu_path),
            "source_tactics": portable_path(tactics_path),
            "extracted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "vul_limit": vul_limit,
            "threat_limit": threat_limit,
            "keywords": list(keywords or []),
            "include_demo": include_demo,
            "note": (
                "expert_links пуст: для метрик нужна экспертная разметка "
                "(см. sample_corpus.json)"
            ),
        },
        normalize=False,
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Импорт thrlist + выборка vulxml/vullist → JSON-корпус прототипа"
        )
    )
    parser.add_argument("--thrlist", type=Path, default=DEFAULT_THRLIST)
    parser.add_argument("--vulxml", type=Path, default=DEFAULT_VULXML)
    parser.add_argument(
        "--vullist",
        type=Path,
        default=None,
        help="C2: брать VU из vullist.xlsx вместо vulxml",
    )
    parser.add_argument(
        "--from-vullist",
        action="store_true",
        help=f"C2: VU из {DEFAULT_VULLIST.name} (путь по умолчанию)",
    )
    parser.add_argument("--tactics", type=Path, default=DEFAULT_TACTICS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--vul-limit",
        type=int,
        default=50,
        help="Максимум уязвимостей в выборке (демо-ID сохраняются)",
    )
    parser.add_argument(
        "--threat-limit",
        type=int,
        default=None,
        help="Ограничить число угроз (по умолчанию все опубликованные)",
    )
    parser.add_argument(
        "--vul-ids",
        nargs="*",
        default=None,
        help="Явные BDU-идентификаторы (дополнительно к демо)",
    )
    parser.add_argument(
        "--keyword",
        action="append",
        dest="keywords",
        default=None,
        help="Ключевое слово приоритетной выборки (можно несколько раз)",
    )
    parser.add_argument(
        "--no-keywords",
        action="store_true",
        help="Не фильтровать по ключевым словам КИИ/телеком",
    )
    parser.add_argument(
        "--no-demo",
        action="store_true",
        help="Не форсировать включение демо-ID из sample_corpus",
    )
    parser.add_argument(
        "--all-status",
        action="store_true",
        help="Брать угрозы со всеми статусами, не только «Опубликована»",
    )
    args = parser.parse_args(argv)

    if args.vul_limit < 1:
        print("--vul-limit должен быть >= 1", file=sys.stderr)
        return 1

    keywords: Sequence[str] | None
    if args.no_keywords:
        keywords = None
    elif args.keywords:
        keywords = args.keywords
    else:
        keywords = DEFAULT_KEYWORDS

    vullist_path: Path | None = args.vullist
    if args.from_vullist and vullist_path is None:
        vullist_path = DEFAULT_VULLIST

    try:
        corpus = build_corpus(
            thrlist=args.thrlist,
            vulxml=None if vullist_path is not None else args.vulxml,
            vullist=vullist_path,
            tactics_path=args.tactics,
            vul_limit=args.vul_limit,
            threat_limit=args.threat_limit,
            vul_ids=args.vul_ids,
            keywords=keywords,
            include_demo=not args.no_demo,
            published_only=not args.all_status,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    corpus = sanitize_corpus_payload(corpus)
    args.out.write_text(
        json.dumps(corpus, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    meta = corpus["meta"]
    print(
        f"VU={meta['vulnerabilities_count']}  "
        f"TH={meta['threats_count']}  "
        f"TT={meta['tactics_count']}"
    )
    demo_present = [
        v["id"] for v in corpus["vulnerabilities"] if v["id"] in DEMO_VUL_IDS
    ]
    print(f"Демо-ID в корпусе: {len(demo_present)}/{len(DEMO_VUL_IDS)}")
    print(f"Корпус: {args.out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
