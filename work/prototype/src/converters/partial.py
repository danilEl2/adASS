"""Частичные выгрузки VU / TH / TT из JSON и CSV → списки записей контракта."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .contract import normalize_entities, resolve_entity_key


def load_entity_csv(path: Path) -> list[dict[str, Any]]:
    """CSV: колонки id + name/text/description."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if path.stat().st_size == 0:
        raise ValueError(f"Пустой файл: {path}")

    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("Некорректная структура CSV: нет заголовков")
        fields = {name.strip().lower(): name for name in reader.fieldnames if name}
        id_key = fields.get("id")
        if id_key is None:
            raise ValueError(
                "Некорректная структура CSV: нужна колонка id "
                "(и name / text / description)"
            )
        name_key = fields.get("name")
        text_key = (
            fields.get("text")
            or fields.get("description")
            or fields.get("raw_text")
        )
        rows: list[dict[str, Any]] = []
        for i, row in enumerate(reader, start=2):
            eid = (row.get(id_key) or "").strip()
            if not eid:
                raise ValueError(f"Некорректная структура CSV: пустой id в строке {i}")
            name = (row.get(name_key) or "").strip() if name_key else ""
            text = (row.get(text_key) or "").strip() if text_key else ""
            rows.append({"id": eid, "name": name, "text": text})
    if not rows:
        raise ValueError("Пустой файл: нет записей в CSV")
    return normalize_entities(rows)


def load_partial_json(path: Path, entity_key: str) -> list[dict[str, Any]]:
    """Список сущностей из JSON (полный корпус, поле сущности или корневой массив)."""
    path = Path(path)
    key = resolve_entity_key(entity_key)
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if path.stat().st_size == 0:
        raise ValueError(f"Пустой файл: {path}")
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if key in data and isinstance(data[key], list):
            items = data[key]
        else:
            raise ValueError(
                f"Некорректная структура: ожидается список в поле {key!r} "
                "или корневой JSON-массив"
            )
    else:
        raise ValueError("Некорректная структура JSON: ожидается объект или массив")
    if not items:
        raise ValueError(f"Пустой список записей в поле {key!r}")
    return normalize_entities(items)


def load_json_corpus(path: Path) -> dict[str, Any]:
    """Полный JSON-корпус (делегирует проверку формы ``pipeline.load_corpus``)."""
    from ..pipeline import load_corpus

    return load_corpus(Path(path))
