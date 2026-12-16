"""Журнал аудита прототипа: append-only JSONL в out/audit_log.jsonl."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def default_audit_path(out_dir: Path | None = None) -> Path:
    base = out_dir or (Path(__file__).resolve().parents[1] / "out")
    return base / "audit_log.jsonl"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class AuditLog:
    """Простой офлайн-журнал действий пользователя."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_audit_path()

    def append(
        self,
        action: str,
        *,
        user_id: str | None = None,
        login: str | None = None,
        entity_type: str | None = None,
        entity_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "action": str(action).strip() or "unknown",
            "user_id": user_id,
            "login": login,
            "entity_type": entity_type,
            "entity_id": entity_id,
        }
        if details:
            entry["details"] = details
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def read_recent(self, limit: int = 200) -> list[dict[str, Any]]:
        if limit <= 0 or not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        rows: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
        return rows
