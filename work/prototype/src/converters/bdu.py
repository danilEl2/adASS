"""Конвертеры выгрузок БДУ ФСТЭК → корпус VU–TT–TH.

Оборачивают ``import_bdu`` без дублирования парсеров thrlist/vulxml/vullist.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from .. import import_bdu
from .contract import assemble_corpus

DEFAULT_THRLIST = import_bdu.DEFAULT_THRLIST
DEFAULT_VULXML = import_bdu.DEFAULT_VULXML
DEFAULT_VULLIST = import_bdu.DEFAULT_VULLIST
DEFAULT_TACTICS = import_bdu.DEFAULT_TACTICS


def convert_bdu_corpus(
    *,
    thrlist: Path | None = None,
    vulxml: Path | None = None,
    vullist: Path | None = None,
    tactics_path: Path | None = None,
    vul_limit: int = 50,
    threat_limit: int | None = None,
    vul_ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = import_bdu.DEFAULT_KEYWORDS,
    include_demo: bool = True,
    published_only: bool = True,
) -> dict[str, Any]:
    """thrlist + выборка vulxml/vullist + tactics.json → корпус."""
    corpus = import_bdu.build_corpus(
        thrlist=Path(thrlist) if thrlist else DEFAULT_THRLIST,
        vulxml=Path(vulxml) if vulxml else (None if vullist else DEFAULT_VULXML),
        vullist=Path(vullist) if vullist else None,
        tactics_path=Path(tactics_path) if tactics_path else DEFAULT_TACTICS,
        vul_limit=vul_limit,
        threat_limit=threat_limit,
        vul_ids=vul_ids,
        keywords=keywords,
        include_demo=include_demo,
        published_only=published_only,
    )
    # Пересборка через assemble_corpus — единый контракт / счётчики meta.
    return assemble_corpus(
        vulnerabilities=corpus.get("vulnerabilities"),
        threats=corpus.get("threats"),
        tactics=corpus.get("tactics"),
        expert_links=corpus.get("expert_links"),
        meta=corpus.get("meta"),
        normalize=False,
    )


def convert_thrlist(
    path: Path,
    *,
    limit: int | None = None,
    published_only: bool = True,
) -> list[dict[str, Any]]:
    """Только угрозы из thrlist.xlsx."""
    return import_bdu.load_threats(
        Path(path), limit=limit, published_only=published_only
    )


def convert_vulxml_sample(
    path: Path,
    *,
    limit: int = 50,
    ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = import_bdu.DEFAULT_KEYWORDS,
    include_demo: bool = True,
) -> list[dict[str, Any]]:
    """Выборка VU из vulxml.xml / .xml.gz."""
    return import_bdu.select_vulnerabilities(
        Path(path),
        limit=limit,
        ids=ids,
        keywords=keywords,
        include_demo=include_demo,
    )


def convert_vullist(
    path: Path,
    *,
    limit: int | None = None,
    ids: Sequence[str] | None = None,
    keywords: Sequence[str] | None = import_bdu.DEFAULT_KEYWORDS,
    include_demo: bool = True,
    published_only: bool = True,
) -> list[dict[str, Any]]:
    """C2: vullist.xlsx → список VU ``{id, name, text, …}``."""
    return import_bdu.select_vulnerabilities_vullist(
        Path(path),
        limit=50 if limit is None else limit,
        ids=ids,
        keywords=keywords,
        include_demo=include_demo,
        published_only=published_only,
    )
