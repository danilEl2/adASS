"""Единый слой конвертеров входных форматов → JSON-корпус VU–TT–TH (C1).

Не дублирует preprocess / vectorize / similarity / graph_builder —
только нормализация входа в контракт ``{vulnerabilities, threats, tactics}``.
"""

from .contract import (
    ENTITY_KEYS,
    assemble_corpus,
    empty_corpus,
    is_full_corpus,
    merge_entity_list,
    normalize_entities,
    normalize_entity,
    resolve_entity_key,
    validate_corpus_shape,
)
from .detect import SourceKind, describe_source_kind, detect_source_kind
from .registry import convert_to_corpus, list_sources, write_corpus

__all__ = [
    "ENTITY_KEYS",
    "SourceKind",
    "assemble_corpus",
    "convert_to_corpus",
    "describe_source_kind",
    "detect_source_kind",
    "empty_corpus",
    "is_full_corpus",
    "list_sources",
    "merge_entity_list",
    "normalize_entities",
    "normalize_entity",
    "resolve_entity_key",
    "validate_corpus_shape",
    "write_corpus",
]
