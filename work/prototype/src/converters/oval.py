"""Конвертер OVAL XML (definitions / results) → VU / полный корпус (C6)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from .. import import_oval
from .contract import assemble_corpus

DEFAULT_THRLIST = import_oval.DEFAULT_THRLIST
DEFAULT_TACTICS = import_oval.DEFAULT_TACTICS
DEFAULT_VULXML = import_oval.DEFAULT_VULXML
DEFAULT_VULLIST = import_oval.DEFAULT_VULLIST


def convert_oval_vu(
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
    enrich_min_len: int = import_oval.DEFAULT_ENRICH_MIN_LEN,
    progress: import_oval.ProgressCb | None = None,
) -> dict[str, Any]:
    """OVAL XML → ``{meta, vulnerabilities}``."""
    return import_oval.parse_oval(
        Path(path),
        flavor=flavor,
        only_true=only_true,
        limit=limit,
        dedup=dedup,
        risk_filter=risk_filter,
        enrich_bdu=enrich_bdu,
        vulxml=vulxml,
        vullist=vullist,
        enrich_min_len=enrich_min_len,
        progress=progress,
    )


def convert_oval_corpus(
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
    enrich_min_len: int = import_oval.DEFAULT_ENRICH_MIN_LEN,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    threat_limit: int | None = None,
    published_only: bool = True,
    progress: import_oval.ProgressCb | None = None,
) -> dict[str, Any]:
    """OVAL + thrlist + tactics → полный корпус VU–TT–TH."""
    vu_payload = convert_oval_vu(
        path,
        flavor=flavor,
        only_true=only_true,
        limit=limit,
        dedup=dedup,
        risk_filter=risk_filter,
        enrich_bdu=enrich_bdu,
        vulxml=vulxml,
        vullist=vullist,
        enrich_min_len=enrich_min_len,
        progress=progress,
    )
    corpus = import_oval.build_oval_corpus(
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


def looks_like_oval(path: Path) -> bool:
    return import_oval.looks_like_oval_xml(Path(path))
