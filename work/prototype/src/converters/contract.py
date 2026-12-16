"""Контракт JSON-корпуса VU–TT–TH для всех конвертеров.

Единый выход: ``{meta, vulnerabilities, threats, tactics, expert_links?}``.
Алгоритмы preprocess / vectorize / similarity / graph_builder не дублируются —
конвертеры только нормализуют вход в этот контракт.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, MutableMapping, Sequence

ENTITY_KEYS = ("vulnerabilities", "threats", "tactics")

ENTITY_ALIASES = {
    "vu": "vulnerabilities",
    "vul": "vulnerabilities",
    "vuln": "vulnerabilities",
    "vulnerability": "vulnerabilities",
    "vulnerabilities": "vulnerabilities",
    "th": "threats",
    "threat": "threats",
    "threats": "threats",
    "ubi": "threats",
    "tt": "tactics",
    "tactic": "tactics",
    "tactics": "tactics",
    "technique": "tactics",
    "techniques": "tactics",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_entity_key(kind: str) -> str:
    """«VU» / «th» / «tactics» → ключ корпуса."""
    key = ENTITY_ALIASES.get((kind or "").strip().lower())
    if key is None:
        raise ValueError(
            f"Неизвестный тип сущности: {kind!r}. "
            "Ожидается VU / TH / TT (vulnerabilities / threats / tactics)."
        )
    return key


def normalize_entity(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Привести запись к ``{id, name, text}`` (+ доп. поля без потери)."""
    if not isinstance(raw, Mapping):
        raise ValueError("Запись сущности должна быть объектом JSON")
    eid = str(raw.get("id") or "").strip()
    if not eid:
        raise ValueError("У записи сущности пустой id")
    name = str(raw.get("name") or "").strip()
    text = str(
        raw.get("text")
        or raw.get("description")
        or raw.get("raw_text")
        or ""
    ).strip()
    out: dict[str, Any] = {
        "id": eid,
        "name": name or eid,
        "text": text or name or eid,
    }
    for key, value in raw.items():
        if key in {"id", "name", "text", "description", "raw_text"}:
            continue
        if value is None:
            continue
        out[key] = value
    return out


def normalize_entities(
    items: Iterable[Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    return [normalize_entity(item) for item in (items or [])]


def empty_corpus(
    *,
    meta: Mapping[str, Any] | None = None,
    expert_links: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    corpus: dict[str, Any] = {
        "meta": dict(meta or {}),
        "vulnerabilities": [],
        "threats": [],
        "tactics": [],
        "expert_links": list(expert_links or []),
    }
    return corpus


def refresh_counts(meta: MutableMapping[str, Any], corpus: Mapping[str, Any]) -> None:
    meta["vulnerabilities_count"] = len(corpus.get("vulnerabilities") or [])
    meta["threats_count"] = len(corpus.get("threats") or [])
    meta["tactics_count"] = len(corpus.get("tactics") or [])


def assemble_corpus(
    *,
    vulnerabilities: Sequence[Mapping[str, Any]] | None = None,
    threats: Sequence[Mapping[str, Any]] | None = None,
    tactics: Sequence[Mapping[str, Any]] | None = None,
    expert_links: Sequence[Mapping[str, Any]] | None = None,
    meta: Mapping[str, Any] | None = None,
    description: str | None = None,
    source: str | None = None,
    normalize: bool = True,
) -> dict[str, Any]:
    """Собрать корпус в контракте pipeline из готовых списков VU/TH/TT."""
    vulns = (
        normalize_entities(vulnerabilities)
        if normalize
        else [dict(x) for x in (vulnerabilities or [])]
    )
    ths = (
        normalize_entities(threats)
        if normalize
        else [dict(x) for x in (threats or [])]
    )
    tts = (
        normalize_entities(tactics)
        if normalize
        else [dict(x) for x in (tactics or [])]
    )
    links = [dict(x) for x in (expert_links or [])]

    out_meta: dict[str, Any] = dict(meta or {})
    if description:
        out_meta["description"] = description
    if source:
        out_meta["source"] = source
    out_meta.setdefault("extracted_at", utc_now_iso())

    corpus = {
        "meta": out_meta,
        "vulnerabilities": vulns,
        "threats": ths,
        "tactics": tts,
        "expert_links": links,
    }
    refresh_counts(out_meta, corpus)
    return corpus


def merge_entity_list(
    corpus: MutableMapping[str, Any],
    entity_key: str,
    items: Sequence[Mapping[str, Any]],
    *,
    normalize: bool = True,
    replace: bool = True,
) -> dict[str, Any]:
    """Подставить (или дописать) один список сущностей в корпус."""
    key = resolve_entity_key(entity_key)
    new_items = normalize_entities(items) if normalize else [dict(x) for x in items]
    if replace or key not in corpus:
        corpus[key] = new_items
    else:
        existing = list(corpus.get(key) or [])
        seen = {str(x.get("id")) for x in existing}
        for item in new_items:
            if item["id"] in seen:
                continue
            existing.append(item)
            seen.add(item["id"])
        corpus[key] = existing

    meta = corpus.setdefault("meta", {})
    if not isinstance(meta, dict):
        meta = {}
        corpus["meta"] = meta
    refresh_counts(meta, corpus)
    return dict(corpus)


def validate_corpus_shape(
    data: Mapping[str, Any],
    *,
    require_non_empty: bool = False,
) -> dict[str, Any]:
    """Проверить форму корпуса (как ``pipeline.load_corpus``, без чтения файла)."""
    if not isinstance(data, Mapping):
        raise ValueError("Корпус должен быть JSON-объектом")
    for key in ENTITY_KEYS:
        if key not in data or not isinstance(data[key], list):
            raise ValueError(
                f"Некорректная структура корпуса: ожидается список в поле {key!r}"
            )
        if require_non_empty and not data[key]:
            raise ValueError(f"Корпус пуст: нужен непустой список в поле {key!r}")
    return dict(data)


def is_full_corpus(data: Mapping[str, Any]) -> bool:
    try:
        validate_corpus_shape(data, require_non_empty=True)
    except ValueError:
        return False
    return True
