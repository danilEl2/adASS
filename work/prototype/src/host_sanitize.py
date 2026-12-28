"""Очистка путей хоста в JSON корпуса: профиль, абсолютные каталоги, evidence ScanOVAL."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

PROTO = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]

_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_USER_WIN_RE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/]+", re.I)
_USER_UNIX_RE = re.compile(r"/(?:home|Users)/[^/]+")
_EVIDENCE_FILE_RE = re.compile(
    r"(?P<file>[^\\/:*?\"<>|\s]+\.[A-Za-z0-9]+)(?:\s*\((?P<ver>[^)]+)\))?"
)
_META_PATH_KEYS = {
    "source_html",
    "source_thrlist",
    "source_vulxml",
    "source_vullist",
    "source_tactics",
    "source_bdu_corpus",
    "source_vu_partial",
    "source_th_partial",
    "source_tt_partial",
    "thrlist_missing",
}


def portable_path(value: str | Path | None) -> str | None:
    """Путь для meta: относительно корня проекта или прототипа, иначе имя файла."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return text
    path = Path(text)
    if not path.is_absolute() and not _WIN_ABS_RE.match(text.replace("/", "\\")):
        return text.replace("\\", "/")
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    for base in (ROOT, PROTO):
        try:
            return resolved.relative_to(base.resolve()).as_posix()
        except ValueError:
            continue
    return path.name


def redact_user_paths(text: str) -> str:
    """Убрать имя пользователя из путей профиля Windows и Unix."""
    if not text:
        return text
    out = _USER_WIN_RE.sub("%USERPROFILE%", text)
    return _USER_UNIX_RE.sub("%USERPROFILE%", out)


def redact_evidence_item(item: str) -> str:
    """Оставить имя файла и версию: без каталога, профиля и установленного ПО."""
    text = redact_user_paths(str(item or "").strip())
    if not text:
        return text
    if "\\" not in text and "/" not in text:
        return text
    found = list(_EVIDENCE_FILE_RE.finditer(text.replace("/", "\\")))
    if not found:
        return text
    parts: list[str] = []
    seen: set[str] = set()
    for match in found:
        name = match.group("file")
        ver = match.group("ver")
        piece = f"{name} ({ver})" if ver else name
        if piece not in seen:
            seen.add(piece)
            parts.append(piece)
    return " ".join(parts) if parts else text


def sanitize_evidence_list(values: Any) -> Any:
    if not isinstance(values, list):
        return values
    return [redact_evidence_item(str(item)) for item in values]


def _sanitize_meta(meta: dict[str, Any]) -> dict[str, Any]:
    out = dict(meta)
    for key, value in list(out.items()):
        if key in _META_PATH_KEYS and isinstance(value, str):
            out[key] = portable_path(value)
        elif key == "parent_meta" and isinstance(value, dict):
            out[key] = _sanitize_meta(value)
        elif key == "enrichment" and isinstance(value, dict):
            nested = dict(value)
            for nested_key in ("source_vulxml", "source_vullist"):
                if isinstance(nested.get(nested_key), str):
                    nested[nested_key] = portable_path(nested[nested_key])
            out[key] = nested
        elif isinstance(value, str):
            out[key] = redact_user_paths(value)
    return out


def sanitize_corpus_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Очистить meta и evidence перед записью или после чтения чужого JSON."""
    data = dict(payload)
    meta = data.get("meta")
    if isinstance(meta, dict):
        data["meta"] = _sanitize_meta(meta)
    vulns = data.get("vulnerabilities")
    if isinstance(vulns, list):
        cleaned: list[Any] = []
        for item in vulns:
            if not isinstance(item, dict):
                cleaned.append(item)
                continue
            rec = dict(item)
            if "evidence" in rec:
                rec["evidence"] = sanitize_evidence_list(rec.get("evidence"))
            cleaned.append(rec)
        data["vulnerabilities"] = cleaned
    return data
