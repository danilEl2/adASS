"""Диспетчер: путь/формат → JSON-корпус VU–TT–TH (C1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from . import bdu, oval, partial, scanoval
from .contract import (
    assemble_corpus,
    empty_corpus,
    merge_entity_list,
    resolve_entity_key,
    validate_corpus_shape,
)
from .detect import SourceKind, describe_source_kind, detect_source_kind
from ..host_sanitize import sanitize_corpus_payload

PROTO = Path(__file__).resolve().parents[2]
DEFAULT_TACTICS = PROTO / "data" / "tactics.json"
DEFAULT_THRLIST = bdu.DEFAULT_THRLIST


def convert_to_corpus(
    path: Path,
    *,
    kind: SourceKind | str | None = None,
    entity_kind: str | None = None,
    base_corpus: dict[str, Any] | None = None,
    # общие
    as_full_corpus: bool = False,
    # ScanOVAL / VU filters
    risk_filter: str | Sequence[str] | None = None,
    limit: int | None = None,
    dedup: bool = True,
    enrich_bdu: bool = False,
    # BDU sample
    vul_limit: int = 50,
    threat_limit: int | None = None,
    include_demo: bool = True,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    vulxml: Path | None = None,
) -> dict[str, Any]:
    """Преобразовать входной файл в корпус (полный или частичный).

    Параметры:
      path: входной файл
      kind: явный SourceKind (иначе автодетект)
      entity_kind: для частичных JSON/CSV — VU/TH/TT
      base_corpus: база, в которую подставить частичную выгрузку
      as_full_corpus: для ScanOVAL / OVAL / vulxml / vullist / частичных CSV·JSON
          — сразу склеить недостающие стороны (thrlist + tactics)
    """
    path = Path(path)
    if isinstance(kind, str):
        kind = SourceKind(kind)
    detected = kind or detect_source_kind(path, entity_hint=entity_kind)

    if detected == SourceKind.JSON_CORPUS:
        return validate_corpus_shape(partial.load_json_corpus(path))

    if detected == SourceKind.JSON_PARTIAL:
        if as_full_corpus:
            from ..build_corpus import build_from_partial_file

            return build_from_partial_file(
                path,
                entity_kind=entity_kind,
                base_corpus=base_corpus,
                thrlist=thrlist or DEFAULT_THRLIST,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                threat_limit=threat_limit,
            )
        if not entity_kind:
            raise ValueError(
                "Для частичного JSON укажите entity_kind=VU|TH|TT "
                f"(файл: {path.name})"
            )
        items = partial.load_partial_json(path, entity_kind)
        return _partial_into_corpus(
            items, entity_kind, base_corpus=base_corpus, source="json_partial"
        )

    if detected == SourceKind.CSV_PARTIAL:
        if as_full_corpus:
            from ..build_corpus import build_from_partial_file

            return build_from_partial_file(
                path,
                entity_kind=entity_kind or "VU",
                base_corpus=base_corpus,
                thrlist=thrlist or DEFAULT_THRLIST,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                threat_limit=threat_limit,
            )
        if not entity_kind:
            raise ValueError(
                "Для CSV укажите entity_kind=VU|TH|TT "
                f"(файл: {path.name})"
            )
        items = partial.load_entity_csv(path)
        return _partial_into_corpus(
            items, entity_kind, base_corpus=base_corpus, source="csv_partial"
        )

    if detected == SourceKind.SCANOVAL_HTML:
        if as_full_corpus:
            return scanoval.convert_scanoval_corpus(
                path,
                risk_filter=risk_filter,
                limit=limit,
                dedup=dedup,
                enrich_bdu=enrich_bdu,
                thrlist=thrlist or DEFAULT_THRLIST,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                threat_limit=threat_limit,
            )
        vu_payload = scanoval.convert_scanoval_vu(
            path,
            risk_filter=risk_filter,
            limit=limit,
            dedup=dedup,
            enrich_bdu=enrich_bdu,
        )
        corpus = empty_corpus(meta=vu_payload.get("meta"))
        if base_corpus:
            for key in ("vulnerabilities", "threats", "tactics", "expert_links"):
                value = base_corpus.get(key)
                if isinstance(value, list):
                    corpus[key] = list(value)
            if isinstance(base_corpus.get("meta"), dict):
                merged = dict(base_corpus["meta"])
                merged.update(corpus["meta"])
                corpus["meta"] = merged
        return merge_entity_list(
            corpus,
            "vulnerabilities",
            vu_payload.get("vulnerabilities") or [],
            normalize=False,
        )

    if detected == SourceKind.THRLIST_XLSX:
        threats = bdu.convert_thrlist(path, limit=threat_limit)
        if as_full_corpus:
            raise ValueError(
                "Один thrlist.xlsx не образует полный корпус VU–TT–TH. "
                "Используйте convert_bdu_corpus (vulxml + thrlist + tactics) "
                "или загрузите VU/TT отдельно."
            )
        return _partial_into_corpus(
            threats, "threats", base_corpus=base_corpus, source="thrlist_xlsx"
        )

    if detected == SourceKind.VULXML:
        if as_full_corpus:
            return bdu.convert_bdu_corpus(
                thrlist=thrlist or DEFAULT_THRLIST,
                vulxml=path,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                vul_limit=vul_limit if limit is None else limit,
                threat_limit=threat_limit,
                include_demo=include_demo,
            )
        vulns = bdu.convert_vulxml_sample(
            path,
            limit=vul_limit if limit is None else limit,
            include_demo=include_demo,
        )
        return _partial_into_corpus(
            vulns, "vulnerabilities", base_corpus=base_corpus, source="vulxml"
        )

    if detected == SourceKind.VULLIST_XLSX:
        if as_full_corpus:
            return bdu.convert_bdu_corpus(
                thrlist=thrlist or DEFAULT_THRLIST,
                vullist=path,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                vul_limit=vul_limit if limit is None else limit,
                threat_limit=threat_limit,
                include_demo=include_demo,
            )
        vulns = bdu.convert_vullist(
            path,
            limit=vul_limit if limit is None else limit,
            include_demo=include_demo,
        )
        return _partial_into_corpus(
            vulns, "vulnerabilities", base_corpus=base_corpus, source="vullist_xlsx"
        )

    if detected == SourceKind.OVAL_XML:
        if as_full_corpus:
            return oval.convert_oval_corpus(
                path,
                risk_filter=risk_filter,
                limit=limit,
                dedup=dedup,
                enrich_bdu=enrich_bdu,
                thrlist=thrlist or DEFAULT_THRLIST,
                tactics_path=tactics_path or DEFAULT_TACTICS,
                threat_limit=threat_limit,
            )
        vu_payload = oval.convert_oval_vu(
            path,
            risk_filter=risk_filter,
            limit=limit,
            dedup=dedup,
            enrich_bdu=enrich_bdu,
        )
        corpus = empty_corpus(meta=vu_payload.get("meta"))
        if base_corpus:
            for key in ("vulnerabilities", "threats", "tactics", "expert_links"):
                value = base_corpus.get(key)
                if isinstance(value, list):
                    corpus[key] = list(value)
            if isinstance(base_corpus.get("meta"), dict):
                merged = dict(base_corpus["meta"])
                merged.update(corpus["meta"])
                corpus["meta"] = merged
        return merge_entity_list(
            corpus,
            "vulnerabilities",
            vu_payload.get("vulnerabilities") or [],
            normalize=False,
        )

    raise ValueError(
        f"Формат не поддерживается конвертером: {describe_source_kind(detected)} "
        f"({path.name}). Ожидаются JSON-корпус, CSV/JSON частичные выгрузки, "
        "HTML ScanOVAL, OVAL XML, thrlist.xlsx, vulxml или vullist.xlsx."
    )


def _partial_into_corpus(
    items: list[dict[str, Any]],
    entity_kind: str,
    *,
    base_corpus: dict[str, Any] | None,
    source: str,
) -> dict[str, Any]:
    corpus = empty_corpus(meta={"source": source})
    if base_corpus:
        for key in ("vulnerabilities", "threats", "tactics", "expert_links"):
            value = base_corpus.get(key)
            if isinstance(value, list):
                corpus[key] = list(value)
        if isinstance(base_corpus.get("meta"), dict):
            meta = dict(base_corpus["meta"])
            meta["source"] = source
            corpus["meta"] = meta
    key = resolve_entity_key(entity_kind)
    return merge_entity_list(corpus, key, items, normalize=False)


def write_corpus(corpus: dict[str, Any], out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    corpus = sanitize_corpus_payload(corpus)
    out.write_text(
        json.dumps(corpus, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out.resolve()


def list_sources() -> list[dict[str, str]]:
    """Таблица «источник → конвертер → корпус» (C7)."""
    return [
        {
            "source": "Демо / размеченный корпус",
            "format": "JSON",
            "converter": "converters.partial / pipeline.load_corpus",
            "corpus": "полный {VU,TH,TT} (+ expert_links)",
            "status": "есть",
        },
        {
            "source": "Частичные VU/TH/TT",
            "format": "JSON / CSV",
            "converter": "converters.partial (+ --entity)",
            "corpus": "частичный (одна сторона)",
            "status": "есть",
        },
        {
            "source": "Частичные → полный корпус",
            "format": "JSON/CSV + thrlist + tactics",
            "converter": "src.build_corpus / convert_to_corpus(--corpus)",
            "corpus": "полный {VU,TH,TT} (C4)",
            "status": "есть (C4)",
        },
        {
            "source": "Угрозы УБИ",
            "format": "thrlist.xlsx",
            "converter": "converters.bdu.convert_thrlist / import_bdu",
            "corpus": "частичный TH",
            "status": "есть",
        },
        {
            "source": "Уязвимости БДУ",
            "format": "vulxml.xml / .xml.gz",
            "converter": "converters.bdu.convert_vulxml_sample / import_bdu",
            "corpus": "частичный VU; --corpus → полный",
            "status": "есть (C3)",
        },
        {
            "source": "Уязвимости БДУ",
            "format": "vullist.xlsx",
            "converter": "converters.bdu.convert_vullist / import_bdu",
            "corpus": "частичный VU; --corpus → полный",
            "status": "есть (C2)",
        },
        {
            "source": "Тактики/техники",
            "format": "tactics.json (прил. 11)",
            "converter": "import_bdu.load_techniques_for_corpus",
            "corpus": "сторона TT (техники прил. 11)",
            "status": "есть",
        },
        {
            "source": "ScanOVAL (хост)",
            "format": "HTML-отчёт",
            "converter": "converters.scanoval / import_scanoval",
            "corpus": "частичный VU; --corpus → полный",
            "status": "есть (C5)",
        },
        {
            "source": "XML в GUI напрямую",
            "format": "*.xml / *.xml.gz",
            "converter": "convert_to_corpus(VULXML) + GUI",
            "corpus": "VU или полный (тип «Корпус»)",
            "status": "есть (C3)",
        },
        {
            "source": "OVAL / сканеры РФ",
            "format": "oval_definitions / oval_results XML",
            "converter": "converters.oval / import_oval",
            "corpus": "частичный VU; --corpus → полный",
            "status": "есть (C6)",
        },
    ]
