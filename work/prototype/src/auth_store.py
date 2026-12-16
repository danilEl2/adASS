"""Локальные учётные записи прототипа (JSON, без СУБД).

Хранение: data/users.json. Пароли — PBKDF2-HMAC-SHA256 (stdlib).
Роли: specialist (GUI/валидация), admin (τ, модель, аудит, учётки).
Совмещение ролей одним пользователем допускается.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

ROLE_SPECIALIST = "specialist"
ROLE_ADMIN = "admin"
KNOWN_ROLES = frozenset({ROLE_SPECIALIST, ROLE_ADMIN})

_DEFAULT_ITERATIONS = 120_000
_ALGO = "pbkdf2_sha256"


@dataclass(frozen=True)
class UserAccount:
    id: str
    login: str
    display_name: str
    roles: tuple[str, ...]

    def has_role(self, role: str) -> bool:
        return role in self.roles

    @property
    def is_admin(self) -> bool:
        return self.has_role(ROLE_ADMIN)

    @property
    def is_specialist(self) -> bool:
        return self.has_role(ROLE_SPECIALIST) or self.is_admin

    def roles_label(self) -> str:
        labels = []
        if self.has_role(ROLE_ADMIN):
            labels.append("администратор")
        if self.has_role(ROLE_SPECIALIST):
            labels.append("специалист")
        return ", ".join(labels) if labels else "—"


def default_users_path(root: Path | None = None) -> Path:
    base = root or Path(__file__).resolve().parents[1]
    return base / "data" / "users.json"


def _hash_password(
    password: str, salt: bytes, iterations: int = _DEFAULT_ITERATIONS
) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return digest.hex()


def _normalize_roles(roles: Iterable[str] | None) -> tuple[str, ...]:
    cleaned: list[str] = []
    for raw in roles or ():
        role = str(raw).strip().lower()
        if role in KNOWN_ROLES and role not in cleaned:
            cleaned.append(role)
    if not cleaned:
        cleaned.append(ROLE_SPECIALIST)
    return tuple(cleaned)


def _row_to_user(row: dict[str, Any]) -> UserAccount | None:
    login = str(row.get("login") or "").strip()
    if not login:
        return None
    uid = str(row.get("id") or login).strip() or login
    name = str(row.get("display_name") or login).strip() or login
    roles = _normalize_roles(row.get("roles") or [])
    return UserAccount(id=uid, login=login, display_name=name, roles=roles)


def _seed_users() -> list[dict[str, Any]]:
    """Демо-учётки для офлайн-стенда ВКР (пароли = логины)."""
    specs = [
        (
            "admin",
            "admin",
            "Администратор",
            [ROLE_ADMIN, ROLE_SPECIALIST],
        ),
        (
            "specialist",
            "specialist",
            "Специалист по ИБ",
            [ROLE_SPECIALIST],
        ),
    ]
    rows: list[dict[str, Any]] = []
    for login, password, display_name, roles in specs:
        salt = os.urandom(16)
        rows.append(
            {
                "id": login,
                "login": login,
                "display_name": display_name,
                "roles": list(roles),
                "salt": salt.hex(),
                "password_hash": _hash_password(password, salt),
                "algo": _ALGO,
                "iterations": _DEFAULT_ITERATIONS,
            }
        )
    return rows


class AuthStore:
    """Чтение/запись users.json и проверка пароля."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_users_path()

    def ensure_exists(self) -> None:
        if self.path.is_file():
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "users": _seed_users()}
        self.path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    def _load_raw(self) -> dict[str, Any]:
        self.ensure_exists()
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("users.json: ожидается объект JSON")
        users = data.get("users")
        if not isinstance(users, list):
            raise ValueError("users.json: поле users должно быть массивом")
        return data

    def list_users(self) -> list[UserAccount]:
        data = self._load_raw()
        result: list[UserAccount] = []
        for row in data.get("users") or []:
            if isinstance(row, dict):
                user = _row_to_user(row)
                if user:
                    result.append(user)
        return result

    def find_row(self, login: str) -> dict[str, Any] | None:
        needle = login.strip().lower()
        data = self._load_raw()
        for row in data.get("users") or []:
            if not isinstance(row, dict):
                continue
            if str(row.get("login") or "").strip().lower() == needle:
                return row
        return None

    def authenticate(self, login: str, password: str) -> UserAccount | None:
        row = self.find_row(login)
        if not row:
            return None
        try:
            salt = bytes.fromhex(str(row.get("salt") or ""))
            expected = str(row.get("password_hash") or "").strip().lower()
            iterations = int(row.get("iterations") or _DEFAULT_ITERATIONS)
        except (ValueError, TypeError):
            return None
        if not salt or not expected:
            return None
        got = _hash_password(password, salt, iterations).lower()
        if not secrets.compare_digest(got, expected):
            return None
        return _row_to_user(row)

    def upsert_user(
        self,
        login: str,
        password: str | None,
        *,
        display_name: str | None = None,
        roles: Iterable[str] | None = None,
        user_id: str | None = None,
    ) -> UserAccount:
        """Создать или обновить учётку (пароль обязателен при создании)."""
        data = self._load_raw()
        users: list[Any] = list(data.get("users") or [])
        login_clean = login.strip()
        if not login_clean:
            raise ValueError("Логин не может быть пустым")
        idx = None
        for i, row in enumerate(users):
            if isinstance(row, dict) and str(row.get("login") or "").strip().lower() == login_clean.lower():
                idx = i
                break

        if idx is None:
            if not password:
                raise ValueError("Для новой учётки нужен пароль")
            salt = os.urandom(16)
            row = {
                "id": (user_id or login_clean).strip() or login_clean,
                "login": login_clean,
                "display_name": (display_name or login_clean).strip() or login_clean,
                "roles": list(_normalize_roles(roles)),
                "salt": salt.hex(),
                "password_hash": _hash_password(password, salt),
                "algo": _ALGO,
                "iterations": _DEFAULT_ITERATIONS,
            }
            users.append(row)
        else:
            row = dict(users[idx])
            if display_name is not None:
                row["display_name"] = display_name.strip() or row.get("display_name") or login_clean
            if roles is not None:
                row["roles"] = list(_normalize_roles(roles))
            if password:
                salt = os.urandom(16)
                row["salt"] = salt.hex()
                row["password_hash"] = _hash_password(password, salt)
                row["algo"] = _ALGO
                row["iterations"] = _DEFAULT_ITERATIONS
            users[idx] = row

        data["users"] = users
        data["version"] = int(data.get("version") or 1)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        user = _row_to_user(row if isinstance(row, dict) else {})
        if user is None:
            raise ValueError("Не удалось сохранить учётную запись")
        return user
