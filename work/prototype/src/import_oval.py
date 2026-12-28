"""Парсер машиночитаемого OVAL / выгрузок сканеров РФ → VU (C6).

Поддерживает:
  - ``oval_definitions`` — OVAL-контент (определения уязвимостей, в т.ч. ФСТЭК/ScanOVAL);
  - ``oval_results`` — результаты оценки (как в Temp ScanOVAL / OpenSCAP).

Офлайн: не ходит по ссылкам bdu.fstec.ru / cve.org.
Алгоритмы сопоставления не дублирует — только нормализация входа в контракт VU.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from .host_sanitize import sanitize_corpus_payload

PROTO = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]

DEFAULT_OUT = PROTO / "data" / "oval_vulns.json"
DEFAULT_CORPUS_OUT = PROTO / "data" / "oval_corpus.json"
DEFAULT_VULXML = ROOT / "input" / "bdu" / "vulxml.xml.gz"
DEFAULT_VULLIST = ROOT / "input" / "bdu" / "vullist.xlsx"
DEFAULT_THRLIST = ROOT / "input" / "bdu" / "thrlist.xlsx"
DEFAULT_TACTICS = PROTO / "data" / "tactics.json"
DEFAULT_ENRICH_MIN_LEN = 200

_BDU_RE = re.compile(r"BDU:\d{4}-\d+", re.I)
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_WS_RE = re.compile(r"\s+")

ProgressCb = Callable[[str, int, int | None], None]

# Результат OVAL Results: true = уязвимость обнаружена на хосте.
_TRUE_RESULTS = frozenset({"true", "error"})  # error — тоже сигнал для оператора


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _norm_ws(text: str | None) -> str:
    return _WS_RE.sub(" ", (text or "").strip())


def _text(el: ET.Element | None) -> str:
    if el is None:
        return ""
    return _norm_ws("".join(el.itertext()))


def _child(parent: ET.Element, *names: str) -> ET.Element | None:
    want = {n.lower() for n in names}
    for child in parent:
        if _local(child.tag).lower() in want:
            return child
    return None


def _children(parent: ET.Element, *names: str) -> list[ET.Element]:
    want = {n.lower() for n in names}
    return [c for c in parent if _local(c.tag).lower() in want]


def _open_xml_bytes(path: Path) -> bytes:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Файл не найден: {path}")
    name = path.name.lower()
    raw = path.read_bytes()
    if name.endswith(".gz") or path.suffix.lower() == ".gz":
        return gzip.decompress(raw)
    # Иногда .xml уже gzip без суффикса — редко; не угадываем.
    return raw


def _peek_head(path: Path, nbytes: int = 16384) -> str:
    path = Path(path)
    name = path.name.lower()
    try:
        if name.endswith(".gz") or path.suffix.lower() == ".gz":
            with gzip.open(path, "rb") as gz:
                chunk = gz.read(nbytes)
        else:
            with path.open("rb") as fh:
                chunk = fh.read(nbytes)
    except OSError:
        return ""
    return chunk.decode("utf-8", errors="replace")


def detect_oval_flavor(path: Path) -> str | None:
    """``definitions`` | ``results`` | None — по заголовку XML (офлайн)."""
    head = _peek_head(path).lower()
    if not head.strip():
        return None
    if "oval_results" in head or "oval-results" in head:
        return "results"
    if "oval_definitions" in head or "oval-definitions" in head:
        return "definitions"
    # Отдельные пакеты без корневого имени, но с xmlns OVAL.
    if "oval.mitre.org/xmlschema/oval-results" in head:
        return "results"
    if "oval.mitre.org/xmlschema/oval-definitions" in head:
        return "definitions"
    return None


def looks_like_oval_xml(path: Path) -> bool:
    return detect_oval_flavor(path) is not None


def looks_like_vulxml(path: Path) -> bool:
    head = _peek_head(path).lower()
    return "<vul" in head or "<vulnerabilities" in head


def _extract_ids_from_text(*parts: str) -> tuple[str | None, list[str]]:
    blob = " ".join(p for p in parts if p)
    bdu = None
    m = _BDU_RE.search(blob)
    if m:
        bdu = m.group(0).upper().replace("BDU:", "BDU:")
        # нормализуем префикс
        bdu = "BDU:" + bdu.split(":", 1)[1]
    cves = list(dict.fromkeys(_CVE_RE.findall(blob)))
    return bdu, cves


def _parse_metadata(meta_el: ET.Element | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "title": "",
        "description": "",
        "references": [],
        "platforms": [],
        "products": [],
        "severity": None,
        "cve": [],
        "bdu": None,
    }
    if meta_el is None:
        return out

    title_el = _child(meta_el, "title")
    desc_el = _child(meta_el, "description")
    out["title"] = _text(title_el)
    out["description"] = _text(desc_el)

    for ref in _children(meta_el, "reference"):
        source = (ref.get("source") or ref.get("Source") or "").strip()
        ref_id = (ref.get("ref_id") or ref.get("ref_ID") or ref.get("id") or "").strip()
        ref_url = (ref.get("ref_url") or ref.get("ref_URL") or "").strip()
        if not ref_id and not source:
            continue
        out["references"].append(
            {"source": source, "ref_id": ref_id, "ref_url": ref_url}
        )
        src_l = source.lower()
        rid_u = ref_id.upper()
        if "bdu" in src_l or rid_u.startswith("BDU:"):
            if not out["bdu"]:
                bdu, _ = _extract_ids_from_text(ref_id, source)
                out["bdu"] = bdu or (ref_id if rid_u.startswith("BDU:") else None)
        if "cve" in src_l or rid_u.startswith("CVE-"):
            cve = rid_u if rid_u.startswith("CVE-") else None
            if not cve:
                _, found = _extract_ids_from_text(ref_id)
                cve = found[0] if found else None
            if cve and cve not in out["cve"]:
                out["cve"].append(cve)

    affected = _child(meta_el, "affected")
    if affected is not None:
        out["platforms"] = [_text(p) for p in _children(affected, "platform") if _text(p)]
        out["products"] = [_text(p) for p in _children(affected, "product") if _text(p)]

    # advisory / cvss (если есть в контенте ФСТЭК / Red Hat style)
    for adv in list(_children(meta_el, "advisory")) + list(
        el for el in meta_el.iter() if _local(el.tag).lower() == "advisory"
    ):
        sev = _child(adv, "severity")
        if sev is not None and _text(sev):
            out["severity"] = _text(sev)
            break
        for score in _children(adv, "score"):
            # иногда score/@cvss_score или текст
            cvss = score.get("cvss_score") or score.get("score") or _text(score)
            if cvss:
                out["cvss"] = cvss
                break

    bdu2, cves2 = _extract_ids_from_text(out["title"], out["description"])
    if not out["bdu"] and bdu2:
        out["bdu"] = bdu2
    for cve in cves2:
        if cve not in out["cve"]:
            out["cve"].append(cve)
    return out


def _severity_to_risk(sev: str | None) -> str | None:
    if not sev:
        return None
    s = sev.strip().lower()
    mapping = {
        "critical": "Критический",
        "критический": "Критический",
        "high": "Высокий",
        "высокий": "Высокий",
        "important": "Высокий",
        "medium": "Средний",
        "средний": "Средний",
        "moderate": "Средний",
        "low": "Низкий",
        "низкий": "Низкий",
        "none": "Низкий",
    }
    return mapping.get(s)


def _definition_to_vu(
    def_el: ET.Element,
    *,
    result: str | None = None,
) -> dict[str, Any] | None:
    """Одно ``<definition>`` → запись VU или None (не vulnerability / пусто)."""
    class_attr = (def_el.get("class") or def_el.get("Class") or "").strip().lower()
    oval_id = (def_el.get("id") or def_el.get("definition_id") or "").strip()
    version = (def_el.get("version") or "").strip()

    meta_el = _child(def_el, "metadata")
    # В oval_results metadata может отсутствовать — берём только id/result.
    meta = _parse_metadata(meta_el)

    # inventory / compliance / patch — не VU; прочие классы — только с BDU/CVE.
    if class_attr in {"inventory", "compliance", "patch"}:
        return None
    if class_attr and class_attr not in {"vulnerability", "miscellaneous", ""}:
        if not meta["bdu"] and not meta["cve"]:
            return None

    vu_id = meta["bdu"]
    if not vu_id and meta["cve"]:
        vu_id = meta["cve"][0]
    if not vu_id:
        vu_id = oval_id
    if not vu_id:
        return None

    name = meta["title"] or vu_id
    text_parts = [meta["description"] or meta["title"]]
    if meta["products"]:
        text_parts.append("Продукты: " + ", ".join(meta["products"]))
    if meta["platforms"]:
        text_parts.append("Платформы: " + ", ".join(meta["platforms"]))
    text = _norm_ws(" ".join(p for p in text_parts if p)) or name

    risk = _severity_to_risk(meta.get("severity"))
    record: dict[str, Any] = {
        "id": vu_id,
        "name": name,
        "text": text,
        "oval_id": oval_id or None,
        "oval_version": version or None,
        "oval_class": class_attr or None,
    }
    if meta["cve"]:
        record["cve"] = list(meta["cve"])
    if meta["products"]:
        record["cpe"] = list(meta["products"])  # эвристика; не строгий CPE
        record["products"] = list(meta["products"])
    if meta["platforms"]:
        record["platforms"] = list(meta["platforms"])
    if risk:
        record["risk"] = risk
    if meta.get("severity"):
        record["severity"] = meta["severity"]
    if meta.get("cvss"):
        record["cvss"] = meta["cvss"]
    if meta["references"]:
        # URL только как текст (офлайн) — без сетевых запросов.
        record["references"] = [
            {k: v for k, v in r.items() if v} for r in meta["references"]
        ]
    if result is not None:
        record["oval_result"] = result
    return record


def _iter_definitions(root: ET.Element) -> Iterable[ET.Element]:
    # Прямой контейнер <definitions> или любой descendant definition с id.
    for el in root.iter():
        if _local(el.tag).lower() != "definition":
            continue
        if el.get("id") or el.get("definition_id"):
            yield el


def _parse_definitions_root(
    root: ET.Element,
    *,
    limit: int | None = None,
    progress: ProgressCb | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    vulns: list[dict[str, Any]] = []
    skipped = 0
    total_defs = 0
    for def_el in _iter_definitions(root):
        total_defs += 1
        rec = _definition_to_vu(def_el)
        if rec is None:
            skipped += 1
            continue
        vulns.append(rec)
        if progress and len(vulns) % 50 == 0:
            progress("oval_definitions", len(vulns), limit)
        if limit is not None and len(vulns) >= limit:
            break
    stats = {
        "flavor": "definitions",
        "definitions_seen": total_defs,
        "skipped": skipped,
        "extracted": len(vulns),
        "limit": limit,
    }
    return vulns, stats


def _parse_results_root(
    root: ET.Element,
    *,
    only_true: bool = True,
    limit: int | None = None,
    progress: ProgressCb | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    # Индекс metadata из встроенных oval_definitions (если есть).
    meta_by_id: dict[str, ET.Element] = {}
    for def_el in _iter_definitions(root):
        did = (def_el.get("id") or "").strip()
        if did and _child(def_el, "metadata") is not None:
            meta_by_id[did] = def_el

    vulns: list[dict[str, Any]] = []
    seen = 0
    skipped_false = 0
    skipped_other = 0

    # В results: <results>/<system>/<definitions>/<definition definition_id= result=>
    for el in root.iter():
        if _local(el.tag).lower() != "definition":
            continue
        def_id = (el.get("definition_id") or el.get("id") or "").strip()
        result = (el.get("result") or "").strip().lower()
        # Пропускаем узлы из oval_definitions без result (уже в индексе).
        if not result and el.get("definition_id") is None:
            continue
        if not def_id:
            continue
        seen += 1
        if only_true and result not in _TRUE_RESULTS:
            skipped_false += 1
            continue

        source_el = meta_by_id.get(def_id, el)
        # Если в results-узле нет metadata — подставляем из индекса.
        if _child(source_el, "metadata") is None and def_id in meta_by_id:
            source_el = meta_by_id[def_id]
            # Клонируем атрибуты result на логический уровень через параметр.
        rec = _definition_to_vu(source_el, result=result or None)
        if rec is None:
            # Минимальная запись только по id результата.
            if not def_id:
                skipped_other += 1
                continue
            bdu, cves = _extract_ids_from_text(def_id)
            vu_id = bdu or (cves[0] if cves else def_id)
            rec = {
                "id": vu_id,
                "name": vu_id,
                "text": vu_id,
                "oval_id": def_id,
                "oval_result": result or None,
            }
            if cves:
                rec["cve"] = cves
        else:
            rec["oval_result"] = result or rec.get("oval_result")
            if not rec.get("oval_id"):
                rec["oval_id"] = def_id

        vulns.append(rec)
        if progress and len(vulns) % 50 == 0:
            progress("oval_results", len(vulns), limit)
        if limit is not None and len(vulns) >= limit:
            break

    stats = {
        "flavor": "results",
        "results_seen": seen,
        "skipped_not_true": skipped_false,
        "skipped_other": skipped_other,
        "extracted": len(vulns),
        "only_true": only_true,
        "limit": limit,
    }
    return vulns, stats


def _dedup_vulns(vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for vul in vulns:
        vid = str(vul.get("id") or "").strip()
        if not vid:
            continue
        if vid not in by_id:
            by_id[vid] = dict(vul)
            order.append(vid)
            continue
        # Мержим: более длинный text / доп. CVE.
        cur = by_id[vid]
        if len(vul.get("text") or "") > len(cur.get("text") or ""):
            cur["text"] = vul["text"]
            if vul.get("name"):
                cur["name"] = vul["name"]
        for key in ("cve", "cpe", "products", "platforms", "references"):
            a = list(cur.get(key) or [])
            b = list(vul.get(key) or [])
            if not b:
                continue
            merged = list(a)
            for item in b:
                if item not in merged:
                    merged.append(item)
            cur[key] = merged
        for key in ("risk", "severity", "cvss", "oval_result", "oval_id"):
            if not cur.get(key) and vul.get(key):
                cur[key] = vul[key]
    return [by_id[i] for i in order]


def parse_oval(
    path: Path,
    *,
    flavor: str | None = None,
    only_true: bool = True,
    limit: int | None = None,
    dedup: bool = True,
    risk_filter: str | Sequence[str] | None = None,
    enrich_bdu: bool = False,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    enrich_min_len: int = DEFAULT_ENRICH_MIN_LEN,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    """OVAL XML → ``{meta, vulnerabilities}``."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if progress:
        progress("read", 0, None)
    detected = flavor or detect_oval_flavor(path)
    if detected is None:
        raise ValueError(
            f"Файл не похож на OVAL (oval_definitions / oval_results): {path.name}"
        )

    raw = _open_xml_bytes(path)
    if progress:
        progress("parse", 0, None)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Некорректный XML OVAL ({path.name}): {exc}") from exc

    if detected == "results":
        vulns, parse_stats = _parse_results_root(
            root, only_true=only_true, limit=None if dedup else limit, progress=progress
        )
    else:
        vulns, parse_stats = _parse_definitions_root(
            root, limit=None if dedup else limit, progress=progress
        )

    before_dedup = len(vulns)
    if dedup:
        vulns = _dedup_vulns(vulns)
    parse_stats["before_dedup"] = before_dedup
    parse_stats["after_dedup"] = len(vulns)
    parse_stats["dedup"] = dedup

    # Фильтр риска: записи без risk оставляем (OVAL часто без severity).
    from .import_scanoval import parse_risk_filter

    risks = parse_risk_filter(risk_filter)
    if risks:
        vulns = [
            v for v in vulns if not v.get("risk") or v.get("risk") in risks
        ]
        parse_stats["risk_filter"] = sorted(risks)
        parse_stats["after_risk_filter"] = len(vulns)

    if limit is not None and limit >= 0:
        vulns = vulns[:limit]
    parse_stats["limit"] = limit
    parse_stats["final"] = len(vulns)

    enrich_stats: dict[str, Any] | None = None
    if enrich_bdu:
        from .import_scanoval import enrich_vulnerabilities

        enrich_stats = enrich_vulnerabilities(
            vulns,
            vulxml=vulxml if vulxml is not None else DEFAULT_VULXML,
            vullist=vullist,
            min_text_len=enrich_min_len,
            progress=progress,
        )

    meta: dict[str, Any] = {
        "description": (
            "Уязвимости из машиночитаемого OVAL "
            f"({detected}: definitions/results). Только VU; "
            "полный корпус — через --corpus / converters."
        ),
        "source": f"oval_{detected}",
        "source_oval": str(path).replace("\\", "/"),
        "oval_flavor": detected,
        "extracted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vulnerabilities_count": len(vulns),
        "parser": parse_stats,
    }
    if enrich_stats is not None:
        meta["enrichment"] = enrich_stats

    return {"meta": meta, "vulnerabilities": vulns}


def build_oval_corpus(
    vu_payload: dict[str, Any],
    *,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    threat_limit: int | None = None,
    published_only: bool = True,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    """C6: VU(OVAL) + TH + TT → полный корпус (переиспользует склейку ScanOVAL S3)."""
    from .import_scanoval import build_scanoval_corpus

    corpus = build_scanoval_corpus(
        vu_payload,
        thrlist=Path(thrlist) if thrlist else DEFAULT_THRLIST,
        tactics_path=Path(tactics_path) if tactics_path else DEFAULT_TACTICS,
        threat_limit=threat_limit,
        published_only=published_only,
        progress=progress,
    )
    meta = dict(corpus.get("meta") or {})
    meta["description"] = (
        "Корпус VU–TT–TH: уязвимости из OVAL (definitions/results) + угрозы thrlist "
        "+ тактики Приложения 11. Готов для src.cli / gui.main."
    )
    src = meta.get("source") or ""
    if isinstance(src, str) and "scanoval" in src:
        meta["source"] = src.replace("scanoval", "oval")
    else:
        flavor = (vu_payload.get("meta") or {}).get("oval_flavor") or "oval"
        meta["source"] = f"oval_{flavor}+thrlist+tactics"
    meta["source_oval"] = (vu_payload.get("meta") or {}).get("source_oval")
    meta["oval_flavor"] = (vu_payload.get("meta") or {}).get("oval_flavor")
    corpus["meta"] = meta
    return corpus


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="C6: OVAL XML → VU / корпус VU–TT–TH (офлайн)"
    )
    parser.add_argument("--xml", type=Path, required=True, help="OVAL XML / .xml.gz")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--flavor",
        choices=("definitions", "results"),
        default=None,
        help="Принудительно: definitions | results (иначе автодетект)",
    )
    parser.add_argument(
        "--all-results",
        action="store_true",
        help="Для results: не фильтровать только result=true",
    )
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--no-dedup", action="store_true")
    parser.add_argument("--risk", default=None, help="Как ScanOVAL: critical,high")
    parser.add_argument("--enrich-bdu", action="store_true")
    parser.add_argument("--corpus", action="store_true")
    parser.add_argument("--thrlist", type=Path, default=None)
    parser.add_argument("--tactics", type=Path, default=None)
    parser.add_argument("--threat-limit", type=int, default=None)
    args = parser.parse_args(argv)

    try:
        payload = parse_oval(
            args.xml,
            flavor=args.flavor,
            only_true=not args.all_results,
            limit=args.limit,
            dedup=not args.no_dedup,
            risk_filter=args.risk,
            enrich_bdu=args.enrich_bdu,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    out = args.out
    if args.corpus or "corpus" in out.name.lower():
        corpus = build_oval_corpus(
            payload,
            thrlist=args.thrlist,
            tactics_path=args.tactics,
            threat_limit=args.threat_limit,
        )
        out = out if args.out != DEFAULT_OUT else DEFAULT_CORPUS_OUT
        data = corpus
    else:
        data = payload

    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, dict):
        data = sanitize_corpus_payload(data)
    out.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    meta = data.get("meta") or {}
    n_vu = len(data.get("vulnerabilities") or [])
    n_th = len(data.get("threats") or []) if "threats" in data else 0
    n_tt = len(data.get("tactics") or []) if "tactics" in data else 0
    print(f"VU={n_vu}  TH={n_th}  TT={n_tt}  flavor={meta.get('oval_flavor')}")
    print(f"Записано: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
