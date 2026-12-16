"""Определение формата входного файла для диспетчера конвертеров."""

from __future__ import annotations

from enum import Enum
from pathlib import Path


class SourceKind(str, Enum):
    """Известные источники → конвертер (C1–C6)."""

    JSON_CORPUS = "json_corpus"
    JSON_PARTIAL = "json_partial"
    CSV_PARTIAL = "csv_partial"
    THRLIST_XLSX = "thrlist_xlsx"
    VULXML = "vulxml"
    VULLIST_XLSX = "vullist_xlsx"  # C2
    SCANOVAL_HTML = "scanoval_html"  # C5 / S1–S3
    OVAL_XML = "oval_xml"  # C6: oval_definitions / oval_results
    UNKNOWN = "unknown"


def _name_hints(path: Path) -> str:
    return path.name.lower()


def detect_source_kind(
    path: Path,
    *,
    entity_hint: str | None = None,
) -> SourceKind:
    """Эвристика по расширению и имени файла (офлайн, без сети)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")

    suffix = path.suffix.lower()
    name = _name_hints(path)
    suffixes = {s.lower() for s in path.suffixes}

    if suffix in {".html", ".htm"}:
        return SourceKind.SCANOVAL_HTML

    if suffix == ".csv":
        return SourceKind.CSV_PARTIAL

    if ".xml.gz" in name or (suffix == ".gz" and ".xml" in name) or suffix == ".xml":
        # C6: peek содержимого — OVAL vs vulxml БДУ (имя файла ненадёжно).
        from ..import_oval import detect_oval_flavor, looks_like_vulxml

        flavor = detect_oval_flavor(path)
        if flavor is not None:
            return SourceKind.OVAL_XML
        if looks_like_vulxml(path):
            return SourceKind.VULXML
        if "vul" in name or "bdu" in name:
            return SourceKind.VULXML
        # По умолчанию XML без маркеров — как vulxml (обратная совместимость C3).
        return SourceKind.VULXML

    if suffix in {".xlsx", ".xlsm"}:
        if "thr" in name or "ubi" in name or "threat" in name:
            return SourceKind.THRLIST_XLSX
        if "vul" in name:
            return SourceKind.VULLIST_XLSX
        return SourceKind.UNKNOWN

    if suffix == ".json":
        # Полный корпус vs частичный список — по содержимому (лёгкий peek).
        import json

        try:
            if path.stat().st_size == 0:
                return SourceKind.JSON_PARTIAL
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, UnicodeError, json.JSONDecodeError):
            return SourceKind.JSON_PARTIAL

        if isinstance(data, list):
            return SourceKind.JSON_PARTIAL
        if isinstance(data, dict):
            keys = ("vulnerabilities", "threats", "tactics")
            if all(isinstance(data.get(k), list) for k in keys):
                return SourceKind.JSON_CORPUS
            if entity_hint:
                return SourceKind.JSON_PARTIAL
            for key in keys:
                if isinstance(data.get(key), list):
                    return SourceKind.JSON_PARTIAL
        return SourceKind.JSON_PARTIAL

    # gzip без явного .xml в имени — не угадываем
    if ".gz" in suffixes:
        return SourceKind.UNKNOWN

    return SourceKind.UNKNOWN


def describe_source_kind(kind: SourceKind) -> str:
    labels = {
        SourceKind.JSON_CORPUS: "JSON-корпус VU–TT–TH",
        SourceKind.JSON_PARTIAL: "частичный JSON (VU/TH/TT)",
        SourceKind.CSV_PARTIAL: "CSV выгрузка сущностей",
        SourceKind.THRLIST_XLSX: "thrlist.xlsx (угрозы УБИ)",
        SourceKind.VULXML: "vulxml XML/XML.GZ (уязвимости БДУ)",
        SourceKind.VULLIST_XLSX: "vullist.xlsx (уязвимости БДУ)",
        SourceKind.SCANOVAL_HTML: "HTML-отчёт ScanOVAL",
        SourceKind.OVAL_XML: "OVAL XML (definitions / results)",
        SourceKind.UNKNOWN: "неизвестный формат",
    }
    return labels.get(kind, kind.value)
