"""Общее состояние приложения (данные в памяти, модель векторизации и порог τ)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Protocol

from src.audit_log import AuditLog
from src.auth_store import ROLE_ADMIN, UserAccount
from src.similarity import default_tau, default_tau_triples


class _DBAdapterProto(Protocol):
    """Минимальный контракт опционального db_adapter (без жёсткой зависимости)."""

    backend_name: str

    def is_available(self) -> bool: ...

    def sync_validation(
        self,
        statuses: dict[tuple[str, str], str],
        scores: dict[tuple[str, str], float] | None = None,
    ) -> int: ...


def _parse_iso_date(value: Any) -> date | None:
    """YYYY-MM-DD или datetime ISO → date."""
    if value is None or value == "":
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    text = str(value).strip()
    if not text:
        return None
    # «2026-11-17» или «2026-11-17 00:00:00»
    head = text[:10]
    try:
        return date.fromisoformat(head)
    except ValueError:
        pass
    # Запас: русская дата «17.11.2026 …»
    try:
        from src.import_scanoval import parse_ru_datetime

        dt = parse_ru_datetime(text)
        return dt.date() if dt else None
    except Exception:  # noqa: BLE001
        return None


@dataclass
class AppState:
    """Разделяемое состояние GUI: корпус, результаты, модель, порог τ."""

    corpus_path: Path | None = None
    corpus: dict[str, Any] | None = None
    out_dir: Path | None = None

    model: str = "tfidf"
    tau: float = default_tau("tfidf")
    tau_triples: float = default_tau_triples("tfidf")
    tau_triples_auto: bool = True
    top_k: int = 5

    pipeline_result: dict[str, Any] | None = None
    # Статусы экспертной валидации пар VU–TH: (vu_id, th_id) -> confirmed|rejected|pending
    match_statuses: dict[tuple[str, str], str] = field(default_factory=dict)

    # Опционально: Postgres/JSON-адаптер целевого контура (None = только память+JSON out/)
    db_adapter: _DBAdapterProto | None = None

    # Локальная сессия (учётки JSON + журнал аудита out/audit_log.jsonl)
    current_user: UserAccount | None = None
    audit: AuditLog | None = None

    load_errors: list[str] = field(default_factory=list)
    processed_count: int = 0

    def apply_model_defaults(self, model: str | None = None) -> None:
        """Порог по умолчанию зависит от модели: шкалы TF-IDF и SBERT разные."""
        if model is not None:
            self.model = model
        self.tau = default_tau(self.model)
        self.tau_triples = default_tau_triples(self.model)
        self.tau_triples_auto = True

    def requested_tau_triples(self) -> float:
        """Начальный порог для нового расчёта: автоматический или заданный вручную."""
        if self.tau_triples_auto:
            return default_tau_triples(self.model)
        return self.tau_triples

    def is_admin(self) -> bool:
        return bool(self.current_user and self.current_user.has_role(ROLE_ADMIN))

    def audit_event(
        self,
        action: str,
        *,
        entity_type: str | None = None,
        entity_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if self.audit is None:
            return
        user = self.current_user
        self.audit.append(
            action,
            user_id=user.id if user else None,
            login=user.login if user else None,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
        )

    def reset_results(self) -> None:
        self.pipeline_result = None
        self.match_statuses.clear()

    def has_corpus(self) -> bool:
        return bool(self.corpus)

    def has_results(self) -> bool:
        return self.pipeline_result is not None

    def vulnerability_count(self) -> int:
        if not self.corpus:
            return 0
        return len(self.corpus.get("vulnerabilities") or [])

    def threat_count(self) -> int:
        if not self.corpus:
            return 0
        return len(self.corpus.get("threats") or [])

    def tactic_count(self) -> int:
        if not self.corpus:
            return 0
        return len(self.corpus.get("tactics") or [])

    def status_counts(self) -> dict[str, int]:
        """Счётчики экспертной валидации: confirmed / rejected / pending."""
        counts = {"confirmed": 0, "rejected": 0, "pending": 0}
        for status in self.match_statuses.values():
            if status in counts:
                counts[status] += 1
            else:
                counts["pending"] += 1
        return counts

    def threat_by_id(self) -> dict[str, dict[str, Any]]:
        if not self.corpus:
            return {}
        return {
            str(t.get("id")): t
            for t in (self.corpus.get("threats") or [])
            if t.get("id")
        }

    def vulnerability_by_id(self) -> dict[str, dict[str, Any]]:
        if not self.corpus:
            return {}
        return {
            str(v.get("id")): v
            for v in (self.corpus.get("vulnerabilities") or [])
            if v.get("id")
        }

    def corpus_meta(self) -> dict[str, Any]:
        if not self.corpus:
            return {}
        meta = self.corpus.get("meta")
        return dict(meta) if isinstance(meta, dict) else {}

    def scan_meta(self) -> dict[str, Any]:
        """Мета выгрузки ScanOVAL из corpus.meta (report_id / даты / окно скана)."""
        meta = self.corpus_meta()
        if not meta:
            return {}
        source = str(meta.get("source") or "")
        has_scan_keys = any(
            meta.get(k)
            for k in (
                "report_id",
                "scan_id",
                "scan_window",
                "report_formed_at",
                "scan_date",
            )
        )
        if not has_scan_keys and "scanoval" not in source.lower():
            return {}
        try:
            from src.import_scanoval import normalize_scan_meta

            return normalize_scan_meta(meta)
        except Exception:  # noqa: BLE001
            return {
                "report_id": meta.get("report_id"),
                "scan_id": meta.get("scan_id"),
                "scan_window": meta.get("scan_window"),
                "report_formed_at": meta.get("report_formed_at"),
                "scan_date": meta.get("scan_date"),
            }

    def has_scan_meta(self) -> bool:
        sm = self.scan_meta()
        return bool(sm.get("report_id") or sm.get("scan_id") or sm.get("scan_date"))

    def available_report_ids(self) -> list[str]:
        """Уникальные report_id из meta корпуса и полей VU (для фильтра отчётов)."""
        ids: set[str] = set()
        sm = self.scan_meta()
        rid = sm.get("report_id")
        if rid:
            ids.add(str(rid).strip())
        for vul in (self.corpus or {}).get("vulnerabilities") or []:
            raw = vul.get("report_id")
            if raw:
                ids.add(str(raw).strip())
        return sorted(x for x in ids if x)

    def available_scan_dates(self) -> list[date]:
        """Даты сканов из meta / VU (для диапазона фильтра)."""
        dates: set[date] = set()
        sm = self.scan_meta()
        d0 = _parse_iso_date(sm.get("scan_date"))
        if d0:
            dates.add(d0)
        for key in ("scan_finished_at", "scan_started_at", "report_formed_at"):
            d = _parse_iso_date(sm.get(key))
            if d:
                dates.add(d)
        for vul in (self.corpus or {}).get("vulnerabilities") or []:
            for key in (
                "scan_date",
                "scan_finished_at",
                "scan_started_at",
                "report_formed_at",
            ):
                d = _parse_iso_date(vul.get(key))
                if d:
                    dates.add(d)
        return sorted(dates)

    def vu_scan_context(self, vu: dict[str, Any] | None) -> dict[str, Any]:
        """report_id / scan_id / scan_date для VU с откатом на corpus.meta."""
        sm = self.scan_meta()
        vu = vu or {}
        report_id = vu.get("report_id") or sm.get("report_id")
        scan_id = vu.get("scan_id") or sm.get("scan_id")
        scan_date = _parse_iso_date(vu.get("scan_date"))
        if scan_date is None:
            for key in (
                "scan_finished_at",
                "scan_started_at",
                "report_formed_at",
            ):
                scan_date = _parse_iso_date(vu.get(key))
                if scan_date is not None:
                    break
        if scan_date is None:
            scan_date = _parse_iso_date(sm.get("scan_date"))
        if scan_date is None:
            for key in (
                "scan_finished_at",
                "scan_started_at",
                "report_formed_at",
            ):
                scan_date = _parse_iso_date(sm.get(key))
                if scan_date is not None:
                    break
        return {
            "report_id": str(report_id).strip() if report_id else None,
            "scan_id": str(scan_id).strip() if scan_id else None,
            "scan_date": scan_date,
        }
