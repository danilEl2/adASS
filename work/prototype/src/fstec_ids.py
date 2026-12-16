"""Обозначения тактик и техник по Приложению 11 Методики ФСТЭК.

Внутренний алиас корпуса ``TT.01`` … ``TT.10`` — это тактики ``T1`` … ``T10``.
Техники уже записаны как ``T1.1``, ``T2.3`` и т.д. Тексты описаний эта функция
не меняет: от них зависят векторы TF-IDF и метрики.
"""

from __future__ import annotations

import re
from typing import Any

_FSTEC = re.compile(r"^T(?:10|[1-9])(?:\.\d+)?$")
_TT_ALT = re.compile(r"^TT\.0*(\d+)$")


def to_fstec_id(raw: str) -> str:
    """``T2`` / ``T2.3`` оставить; ``TT.02`` заменить на ``T2``."""
    text = str(raw).strip()
    if _FSTEC.match(text):
        return text
    match = _TT_ALT.match(text)
    if match:
        return f"T{int(match.group(1))}"
    return text


def apply_fstec_tactic_ids(corpus: dict[str, Any]) -> None:
    """Подставить обозначения ФСТЭК в id тактик и в поле tactic экспертных связей."""
    for item in corpus.get("tactics") or []:
        if item.get("id"):
            item["id"] = to_fstec_id(str(item["id"]))
    for link in corpus.get("expert_links") or []:
        if link.get("tactic"):
            link["tactic"] = to_fstec_id(str(link["tactic"]))
