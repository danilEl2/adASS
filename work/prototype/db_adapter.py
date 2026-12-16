"""Опциональный адаптер PostgreSQL + pgvector (целевой контур, блок 10 / п. 2.5).

Демо-прототип и GUI хранят данные в памяти и JSON (`out/`). Этот модуль —
ORM-прослойка над `sql/schema_pgvector.sql`: приложение работает без БД.
Подключение к PostgreSQL включается только при явном DSN и установленных
`psycopg2` / расширении pgvector; внешних сетевых API нет.
"""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence


SCHEMA_PATH = Path(__file__).resolve().parent / "sql" / "schema_pgvector.sql"

# Статусы Mapping — как в DDL и GUI
STATUS_PENDING = "pending"
STATUS_CONFIRMED = "confirmed"
STATUS_REJECTED = "rejected"
VALID_STATUSES = frozenset(
    {STATUS_PENDING, STATUS_CONFIRMED, STATUS_REJECTED}
)


@dataclass
class ThreatRow:
    id: str
    name: str
    description: str = ""
    raw_text: str = ""
    category: str = ""
    embedding: list[float] | None = None


@dataclass
class VulnerabilityRow:
    id: str
    name: str
    description: str = ""
    raw_text: str = ""
    cvss_score: float | None = None
    affected_software: str = ""
    embedding: list[float] | None = None


@dataclass
class TacticRow:
    id: str
    name: str
    description: str = ""
    embedding: list[float] | None = None


@dataclass
class TechniqueRow:
    id: str
    name: str
    tactic_id: str | None = None
    description: str = ""
    embedding: list[float] | None = None


@dataclass
class MappingRow:
    vuln_id: str
    threat_id: str
    similarity: float | None = None
    status: str = STATUS_PENDING
    technique_id: str | None = None
    id: int | None = None
    created_at: str | None = None


@dataclass
class ViolatorRow:
    id: str
    type: str = ""
    description: str = ""


@dataclass
class ImpactObjectRow:
    id: str
    name: str
    type: str = ""
    criticality: str = ""


@dataclass
class ScenarioRow:
    violator_id: str | None = None
    object_id: str | None = None
    threat_id: str | None = None
    description: str = ""
    id: int | None = None


@dataclass
class AuditLogRow:
    action: str
    entity_type: str = ""
    entity_id: str = ""
    user_id: int | None = None
    timestamp: str | None = None
    id: int | None = None


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entity_text(item: dict[str, Any]) -> str:
    return str(
        item.get("text")
        or item.get("description")
        or item.get("raw_text")
        or ""
    ).strip()


def corpus_to_rows(
    corpus: dict[str, Any],
) -> tuple[
    list[VulnerabilityRow],
    list[ThreatRow],
    list[TacticRow],
    list[TechniqueRow],
]:
    """Преобразовать JSON-корпус прототипа в строки ORM-слоя."""
    vulns = [
        VulnerabilityRow(
            id=str(v["id"]),
            name=str(v.get("name") or v["id"]),
            description=_entity_text(v),
            raw_text=_entity_text(v),
            cvss_score=v.get("cvss_score"),
            affected_software=str(v.get("affected_software") or ""),
        )
        for v in (corpus.get("vulnerabilities") or [])
        if v.get("id")
    ]
    threats = [
        ThreatRow(
            id=str(t["id"]),
            name=str(t.get("name") or t["id"]),
            description=_entity_text(t),
            raw_text=_entity_text(t),
            category=str(t.get("category") or ""),
        )
        for t in (corpus.get("threats") or [])
        if t.get("id")
    ]
    tactics = [
        TacticRow(
            id=str(t["id"]),
            name=str(t.get("name") or t["id"]),
            description=_entity_text(t),
        )
        for t in (corpus.get("tactics") or [])
        if t.get("id")
    ]
    techniques: list[TechniqueRow] = []
    for t in corpus.get("techniques") or []:
        if not t.get("id"):
            continue
        techniques.append(
            TechniqueRow(
                id=str(t["id"]),
                name=str(t.get("name") or t["id"]),
                tactic_id=(str(t["tactic_id"]) if t.get("tactic_id") else None),
                description=_entity_text(t),
            )
        )
    return vulns, threats, tactics, techniques


def match_statuses_to_rows(
    statuses: dict[tuple[str, str], str],
    scores: dict[tuple[str, str], float] | None = None,
) -> list[MappingRow]:
    """Пары GUI `(vu_id, th_id) -> status` → строки Mapping."""
    scores = scores or {}
    rows: list[MappingRow] = []
    for (vu_id, th_id), status in sorted(statuses.items()):
        st = status if status in VALID_STATUSES else STATUS_PENDING
        rows.append(
            MappingRow(
                vuln_id=vu_id,
                threat_id=th_id,
                similarity=scores.get((vu_id, th_id)),
                status=st,
            )
        )
    return rows


def _try_import_psycopg2() -> Any | None:
    try:
        import psycopg2  # type: ignore
        import psycopg2.extras  # type: ignore

        return psycopg2
    except ImportError:
        return None


class DBAdapter(ABC):
    """Интерфейс хранилища целевого контура (ORM-прослойка)."""

    backend_name: str = "abstract"

    @abstractmethod
    def is_available(self) -> bool:
        """True, если хранилище готово к чтению/записи."""

    @abstractmethod
    def close(self) -> None:
        ...

    @abstractmethod
    def upsert_corpus(self, corpus: dict[str, Any]) -> dict[str, int]:
        """Загрузить сущности корпуса. Возврат: счётчики по типам."""

    @abstractmethod
    def save_mappings(self, mappings: Sequence[MappingRow]) -> int:
        """Сохранить/обновить пары Mapping. Возврат: число записей."""

    @abstractmethod
    def load_mappings(
        self,
        *,
        status: str | None = None,
        vuln_id: str | None = None,
    ) -> list[MappingRow]:
        ...

    @abstractmethod
    def append_audit(
        self,
        action: str,
        *,
        entity_type: str = "",
        entity_id: str = "",
        user_id: int | None = None,
    ) -> None:
        ...

    def sync_validation(
        self,
        statuses: dict[tuple[str, str], str],
        scores: dict[tuple[str, str], float] | None = None,
    ) -> int:
        """Удобный вход для GUI: статусы валидации → Mapping."""
        n = self.save_mappings(match_statuses_to_rows(statuses, scores))
        self.append_audit(
            "sync_validation",
            entity_type="mapping",
            entity_id=str(n),
        )
        return n


@dataclass
class _JsonStore:
    """Простое JSON-хранилище под схему целевого контура (без PostgreSQL)."""

    path: Path
    threats: dict[str, dict[str, Any]] = field(default_factory=dict)
    vulnerabilities: dict[str, dict[str, Any]] = field(default_factory=dict)
    tactics: dict[str, dict[str, Any]] = field(default_factory=dict)
    techniques: dict[str, dict[str, Any]] = field(default_factory=dict)
    mappings: list[dict[str, Any]] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    next_mapping_id: int = 1
    next_audit_id: int = 1

    def load(self) -> None:
        if not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.threats = dict(data.get("threats") or {})
        self.vulnerabilities = dict(data.get("vulnerabilities") or {})
        self.tactics = dict(data.get("tactics") or {})
        self.techniques = dict(data.get("techniques") or {})
        self.mappings = list(data.get("mappings") or [])
        self.audit_log = list(data.get("audit_log") or [])
        self.next_mapping_id = int(data.get("next_mapping_id") or 1)
        self.next_audit_id = int(data.get("next_audit_id") or 1)

    def dump(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "backend": "json",
            "schema_ref": str(SCHEMA_PATH.name),
            "updated_at_utc": _now_utc(),
            "threats": self.threats,
            "vulnerabilities": self.vulnerabilities,
            "tactics": self.tactics,
            "techniques": self.techniques,
            "mappings": self.mappings,
            "audit_log": self.audit_log,
            "next_mapping_id": self.next_mapping_id,
            "next_audit_id": self.next_audit_id,
        }
        self.path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


class JsonDBAdapter(DBAdapter):
    """Адаптер без PostgreSQL: JSON-файл (по умолчанию `out/db_store.json`)."""

    backend_name = "json"

    def __init__(self, path: Path | str | None = None) -> None:
        root = Path(__file__).resolve().parent
        self.path = Path(path) if path else root / "out" / "db_store.json"
        self._store = _JsonStore(path=self.path)
        self._store.load()

    def is_available(self) -> bool:
        return True

    def close(self) -> None:
        self._store.dump()

    def upsert_corpus(self, corpus: dict[str, Any]) -> dict[str, int]:
        vulns, threats, tactics, techniques = corpus_to_rows(corpus)
        for row in vulns:
            self._store.vulnerabilities[row.id] = asdict(row)
        for row in threats:
            self._store.threats[row.id] = asdict(row)
        for row in tactics:
            self._store.tactics[row.id] = asdict(row)
        for row in techniques:
            self._store.techniques[row.id] = asdict(row)
        self._store.dump()
        self.append_audit("upsert_corpus", entity_type="corpus")
        return {
            "vulnerabilities": len(vulns),
            "threats": len(threats),
            "tactics": len(tactics),
            "techniques": len(techniques),
        }

    def save_mappings(self, mappings: Sequence[MappingRow]) -> int:
        index = {
            (m["vuln_id"], m["threat_id"], m.get("technique_id")): i
            for i, m in enumerate(self._store.mappings)
        }
        for row in mappings:
            status = (
                row.status if row.status in VALID_STATUSES else STATUS_PENDING
            )
            key = (row.vuln_id, row.threat_id, row.technique_id)
            payload = {
                "id": None,
                "vuln_id": row.vuln_id,
                "threat_id": row.threat_id,
                "technique_id": row.technique_id,
                "similarity": row.similarity,
                "status": status,
                "created_at": row.created_at or _now_utc(),
            }
            if key in index:
                payload["id"] = self._store.mappings[index[key]].get("id")
                self._store.mappings[index[key]] = payload
            else:
                payload["id"] = self._store.next_mapping_id
                self._store.next_mapping_id += 1
                self._store.mappings.append(payload)
                index[key] = len(self._store.mappings) - 1
        self._store.dump()
        return len(mappings)

    def load_mappings(
        self,
        *,
        status: str | None = None,
        vuln_id: str | None = None,
    ) -> list[MappingRow]:
        rows: list[MappingRow] = []
        for m in self._store.mappings:
            if status and m.get("status") != status:
                continue
            if vuln_id and m.get("vuln_id") != vuln_id:
                continue
            rows.append(
                MappingRow(
                    id=m.get("id"),
                    vuln_id=str(m.get("vuln_id") or ""),
                    threat_id=str(m.get("threat_id") or ""),
                    technique_id=m.get("technique_id"),
                    similarity=m.get("similarity"),
                    status=str(m.get("status") or STATUS_PENDING),
                    created_at=m.get("created_at"),
                )
            )
        return rows

    def append_audit(
        self,
        action: str,
        *,
        entity_type: str = "",
        entity_id: str = "",
        user_id: int | None = None,
    ) -> None:
        entry = {
            "id": self._store.next_audit_id,
            "user_id": user_id,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "timestamp": _now_utc(),
        }
        self._store.next_audit_id += 1
        self._store.audit_log.append(entry)
        self._store.dump()


class PostgresDBAdapter(DBAdapter):
    """Адаптер PostgreSQL + pgvector по DDL `sql/schema_pgvector.sql`."""

    backend_name = "postgres"

    def __init__(
        self,
        dsn: str,
        *,
        apply_schema: bool = False,
        connect_timeout: int = 5,
    ) -> None:
        psycopg2 = _try_import_psycopg2()
        if psycopg2 is None:
            raise ImportError(
                "Пакет psycopg2 не установлен. Для целевого контура: "
                "pip install psycopg2-binary (опционально pgvector)."
            )
        try:
            self._conn = psycopg2.connect(dsn, connect_timeout=connect_timeout)
            self._conn.autocommit = False
        except Exception as exc:  # noqa: BLE001 — единое русское сообщение
            raise ConnectionError(
                f"PostgreSQL/pgvector недоступен: {exc}"
            ) from exc
        self._psycopg2 = psycopg2
        if apply_schema:
            self.apply_schema()

    def is_available(self) -> bool:
        try:
            with self._conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
            return True
        except Exception:
            return False

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def apply_schema(self) -> None:
        """Применить DDL целевого контура (idempotent IF NOT EXISTS)."""
        if not SCHEMA_PATH.is_file():
            raise FileNotFoundError(f"Не найден DDL: {SCHEMA_PATH}")
        sql = SCHEMA_PATH.read_text(encoding="utf-8")
        with self._conn.cursor() as cur:
            cur.execute(sql)
        self._conn.commit()

    def upsert_corpus(self, corpus: dict[str, Any]) -> dict[str, int]:
        vulns, threats, tactics, techniques = corpus_to_rows(corpus)
        with self._conn.cursor() as cur:
            for row in tactics:
                cur.execute(
                    """
                    INSERT INTO tactic (id, name, description)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description
                    """,
                    (row.id, row.name, row.description),
                )
            for row in techniques:
                cur.execute(
                    """
                    INSERT INTO technique (id, tactic_id, name, description)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        tactic_id = EXCLUDED.tactic_id,
                        name = EXCLUDED.name,
                        description = EXCLUDED.description
                    """,
                    (row.id, row.tactic_id, row.name, row.description),
                )
            for row in threats:
                cur.execute(
                    """
                    INSERT INTO threat
                        (id, name, description, raw_text, category)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        raw_text = EXCLUDED.raw_text,
                        category = EXCLUDED.category
                    """,
                    (
                        row.id,
                        row.name,
                        row.description,
                        row.raw_text,
                        row.category,
                    ),
                )
            for row in vulns:
                cur.execute(
                    """
                    INSERT INTO vulnerability
                        (id, name, description, raw_text,
                         cvss_score, affected_software)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        raw_text = EXCLUDED.raw_text,
                        cvss_score = EXCLUDED.cvss_score,
                        affected_software = EXCLUDED.affected_software
                    """,
                    (
                        row.id,
                        row.name,
                        row.description,
                        row.raw_text,
                        row.cvss_score,
                        row.affected_software,
                    ),
                )
        self._conn.commit()
        self.append_audit("upsert_corpus", entity_type="corpus")
        return {
            "vulnerabilities": len(vulns),
            "threats": len(threats),
            "tactics": len(tactics),
            "techniques": len(techniques),
        }

    def save_mappings(self, mappings: Sequence[MappingRow]) -> int:
        with self._conn.cursor() as cur:
            for row in mappings:
                status = (
                    row.status
                    if row.status in VALID_STATUSES
                    else STATUS_PENDING
                )
                # Нет UNIQUE на (vuln_id, threat_id) в DDL — update-or-insert.
                cur.execute(
                    """
                    UPDATE mapping
                    SET similarity = COALESCE(%s, similarity),
                        status = %s,
                        technique_id = COALESCE(%s, technique_id)
                    WHERE vuln_id = %s AND threat_id = %s
                      AND (
                        (technique_id IS NULL AND %s IS NULL)
                        OR technique_id = %s
                      )
                    """,
                    (
                        row.similarity,
                        status,
                        row.technique_id,
                        row.vuln_id,
                        row.threat_id,
                        row.technique_id,
                        row.technique_id,
                    ),
                )
                if cur.rowcount == 0:
                    cur.execute(
                        """
                        INSERT INTO mapping
                            (vuln_id, threat_id, technique_id,
                             similarity, status)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            row.vuln_id,
                            row.threat_id,
                            row.technique_id,
                            row.similarity,
                            status,
                        ),
                    )
        self._conn.commit()
        return len(mappings)

    def load_mappings(
        self,
        *,
        status: str | None = None,
        vuln_id: str | None = None,
    ) -> list[MappingRow]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = %s")
            params.append(status)
        if vuln_id:
            clauses.append("vuln_id = %s")
            params.append(vuln_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, vuln_id, threat_id, technique_id,
                   similarity, status, created_at
            FROM mapping
            {where}
            ORDER BY id
        """
        with self._conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        result: list[MappingRow] = []
        for r in rows:
            created = r[6]
            result.append(
                MappingRow(
                    id=r[0],
                    vuln_id=r[1],
                    threat_id=r[2],
                    technique_id=r[3],
                    similarity=float(r[4]) if r[4] is not None else None,
                    status=r[5] or STATUS_PENDING,
                    created_at=(
                        created.isoformat()
                        if hasattr(created, "isoformat")
                        else str(created)
                        if created
                        else None
                    ),
                )
            )
        return result

    def append_audit(
        self,
        action: str,
        *,
        entity_type: str = "",
        entity_id: str = "",
        user_id: int | None = None,
    ) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_log
                    (user_id, action, entity_type, entity_id)
                VALUES (%s, %s, %s, %s)
                """,
                (user_id, action, entity_type, entity_id),
            )
        self._conn.commit()


class UnavailableDBAdapter(DBAdapter):
    """Заглушка: целевая БД запрошена, но недоступна (негативные тесты / офлайн)."""

    backend_name = "unavailable"

    def __init__(self, reason: str = "PostgreSQL/pgvector недоступен") -> None:
        self.reason = reason

    def is_available(self) -> bool:
        return False

    def close(self) -> None:
        return None

    def _fail(self) -> None:
        raise ConnectionError(self.reason)

    def upsert_corpus(self, corpus: dict[str, Any]) -> dict[str, int]:
        self._fail()
        return {}

    def save_mappings(self, mappings: Sequence[MappingRow]) -> int:
        self._fail()
        return 0

    def load_mappings(
        self,
        *,
        status: str | None = None,
        vuln_id: str | None = None,
    ) -> list[MappingRow]:
        self._fail()
        return []

    def append_audit(
        self,
        action: str,
        *,
        entity_type: str = "",
        entity_id: str = "",
        user_id: int | None = None,
    ) -> None:
        self._fail()


def resolve_dsn(
    dsn: str | None = None,
    *,
    env_var: str = "ADASS_DATABASE_URL",
) -> str | None:
    """DSN из аргумента или переменной окружения (без обязательного .env)."""
    if dsn and dsn.strip():
        return dsn.strip()
    value = os.environ.get(env_var, "").strip()
    return value or None


def create_db_adapter(
    dsn: str | None = None,
    *,
    json_path: Path | str | None = None,
    require_postgres: bool = False,
    apply_schema: bool = False,
) -> DBAdapter:
    """Фабрика адаптера.

    - без DSN → `JsonDBAdapter` (GUI/демо без БД);
    - с DSN → `PostgresDBAdapter`;
    - при ошибке и `require_postgres=False` → JSON + предупреждение через
      `UnavailableDBAdapter` только если `require_postgres=True`.
    """
    resolved = resolve_dsn(dsn)
    if not resolved:
        if require_postgres:
            return UnavailableDBAdapter(
                "Не задан DSN PostgreSQL (ADASS_DATABASE_URL)."
            )
        return JsonDBAdapter(json_path)

    try:
        return PostgresDBAdapter(resolved, apply_schema=apply_schema)
    except (ImportError, ConnectionError) as exc:
        if require_postgres:
            return UnavailableDBAdapter(str(exc))
        # Мягкий откат: прототип продолжает работать на JSON
        return JsonDBAdapter(json_path)


def smoke_json_roundtrip(
    corpus_path: Path | str | None = None,
    store_path: Path | str | None = None,
) -> dict[str, Any]:
    """Быстрая проверка JSON-адаптера на демо-корпусе (без PostgreSQL)."""
    root = Path(__file__).resolve().parent
    corpus_file = Path(corpus_path) if corpus_path else root / "data" / "sample_corpus.json"
    store_file = (
        Path(store_path)
        if store_path
        else root / "out" / "db_adapter_smoke.json"
    )
    if store_file.exists():
        store_file.unlink()

    with corpus_file.open(encoding="utf-8") as f:
        corpus = json.load(f)

    adapter = JsonDBAdapter(store_file)
    counts = adapter.upsert_corpus(corpus)
    demo_statuses = {
        (str(corpus["vulnerabilities"][0]["id"]), str(corpus["threats"][0]["id"])): (
            STATUS_CONFIRMED
        ),
        (str(corpus["vulnerabilities"][1]["id"]), str(corpus["threats"][1]["id"])): (
            STATUS_PENDING
        ),
    }
    n = adapter.sync_validation(demo_statuses, scores={
        next(iter(demo_statuses)): 0.91,
    })
    loaded = adapter.load_mappings()
    adapter.close()
    return {
        "backend": adapter.backend_name,
        "store": str(store_file),
        "upsert": counts,
        "mappings_saved": n,
        "mappings_loaded": len(loaded),
        "available": adapter.is_available(),
    }


def main(argv: Iterable[str] | None = None) -> int:
    """CLI: `python -m db_adapter` — smoke JSON; `--postgres` требует DSN."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Адаптер БД целевого контура (JSON по умолчанию)."
    )
    parser.add_argument(
        "--postgres",
        action="store_true",
        help="Проверить подключение к PostgreSQL (ADASS_DATABASE_URL).",
    )
    parser.add_argument(
        "--dsn",
        default=None,
        help="DSN PostgreSQL (иначе ADASS_DATABASE_URL).",
    )
    parser.add_argument(
        "--corpus",
        default=None,
        help="Путь к JSON-корпусу для smoke.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.postgres:
        adapter = create_db_adapter(
            args.dsn, require_postgres=True, apply_schema=False
        )
        ok = adapter.is_available()
        print(
            json.dumps(
                {
                    "backend": adapter.backend_name,
                    "available": ok,
                    "dsn_set": bool(resolve_dsn(args.dsn)),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        adapter.close()
        return 0 if ok else 1

    result = smoke_json_roundtrip(args.corpus)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
