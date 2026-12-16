"""Конвертер HTML ScanOVAL → VU / полный корпус (C5, обёртка S1–S3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from .. import import_scanoval
from .contract import assemble_corpus

DEFAULT_HTML = import_scanoval.DEFAULT_HTML
DEFAULT_THRLIST = import_scanoval.DEFAULT_THRLIST
DEFAULT_TACTICS = import_scanoval.DEFAULT_TACTICS
DEFAULT_VULXML = import_scanoval.DEFAULT_VULXML
DEFAULT_VULLIST = import_scanoval.DEFAULT_VULLIST


def convert_scanoval_vu(
    path: Path,
    *,
    risk_filter: str | Sequence[str] | None = None,
    limit: int | None = None,
    dedup: bool = True,
    use_cards: bool = True,
    enrich_bdu: bool = False,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    enrich_min_len: int = import_scanoval.DEFAULT_ENRICH_MIN_LEN,
    progress: import_scanoval.ProgressCb | None = None,
) -> dict[str, Any]:
    """HTML → ``{meta, vulnerabilities}`` (S1/S2)."""
    return import_scanoval.parse_scanoval(
        Path(path),
        risk_filter=risk_filter,
        limit=limit,
        dedup=dedup,
        use_cards=use_cards,
        enrich_bdu=enrich_bdu,
        vulxml=vulxml,
        vullist=vullist,
        enrich_min_len=enrich_min_len,
        progress=progress,
    )


def convert_scanoval_corpus(
    path: Path,
    *,
    risk_filter: str | Sequence[str] | None = None,
    limit: int | None = None,
    dedup: bool = True,
    use_cards: bool = True,
    enrich_bdu: bool = False,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    enrich_min_len: int = import_scanoval.DEFAULT_ENRICH_MIN_LEN,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    threat_limit: int | None = None,
    published_only: bool = True,
    progress: import_scanoval.ProgressCb | None = None,
) -> dict[str, Any]:
    """HTML ScanOVAL + thrlist + tactics → полный корпус VU–TT–TH (S3)."""
    vu_payload = convert_scanoval_vu(
        path,
        risk_filter=risk_filter,
        limit=limit,
        dedup=dedup,
        use_cards=use_cards,
        enrich_bdu=enrich_bdu,
        vulxml=vulxml,
        vullist=vullist,
        enrich_min_len=enrich_min_len,
        progress=progress,
    )
    corpus = import_scanoval.build_scanoval_corpus(
        vu_payload,
        thrlist=Path(thrlist) if thrlist else DEFAULT_THRLIST,
        tactics_path=Path(tactics_path) if tactics_path else DEFAULT_TACTICS,
        threat_limit=threat_limit,
        published_only=published_only,
        progress=progress,
    )
    return assemble_corpus(
        vulnerabilities=corpus.get("vulnerabilities"),
        threats=corpus.get("threats"),
        tactics=corpus.get("tactics"),
        expert_links=corpus.get("expert_links"),
        meta=corpus.get("meta"),
        normalize=False,
    )


def looks_like_scanoval(path: Path) -> bool:
    return import_scanoval.looks_like_scanoval_html(Path(path))
