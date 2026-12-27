"""Проверка Python и зависимостей при старте; установка недостающих пакетов."""

from __future__ import annotations

import importlib.metadata
import re
import subprocess
import sys
from pathlib import Path

MIN_PYTHON = (3, 10)
ROOT = Path(__file__).resolve().parent
REQUIREMENTS_FILE = ROOT / "requirements.txt"

# Имя дистрибутива на PyPI → возможные имена для importlib.metadata
_DIST_FALLBACKS: dict[str, tuple[str, ...]] = {
    "PySide6-Essentials": ("PySide6-Essentials", "PySide6_Essentials", "PySide6"),
    "scikit-learn": ("scikit-learn", "scikit_learn"),
}

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*((?:[=<>!~]=?|===)\s*[^;#\s]+)?\s*(?:[;#].*)?$"
)


def _print(msg: str, stream=None) -> None:
    print(msg, file=stream or sys.stderr)


def check_python(min_version: tuple[int, int] = MIN_PYTHON) -> None:
    if sys.version_info < min_version:
        need = ".".join(map(str, min_version))
        have = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        raise SystemExit(
            f"Нужен Python >= {need}, сейчас {have} ({sys.executable})."
        )
    _print(
        f"Python {sys.version_info.major}.{sys.version_info.minor}."
        f"{sys.version_info.micro} OK ({sys.executable})"
    )


def parse_requirements(path: Path = REQUIREMENTS_FILE) -> list[tuple[str, str]]:
    """Вернуть список (имя_пакета, спецификатор), без комментариев и пустых строк."""
    if not path.is_file():
        raise SystemExit(f"Не найден файл зависимостей: {path}")

    result: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _REQ_RE.match(line)
        if not match:
            _print(f"Пропуск строки requirements: {raw!r}")
            continue
        name, spec = match.group(1), (match.group(2) or "").strip()
        result.append((name, spec))
    return result


def _installed_version(dist_name: str) -> str | None:
    candidates = _DIST_FALLBACKS.get(dist_name, (dist_name,))
    for candidate in candidates:
        try:
            return importlib.metadata.version(candidate)
        except importlib.metadata.PackageNotFoundError:
            continue
    # Нормализация: подчёркивания ↔ дефисы
    normalized = dist_name.replace("_", "-")
    for info in importlib.metadata.distributions():
        meta_name = (info.metadata.get("Name") or "").replace("_", "-")
        if meta_name.lower() == normalized.lower():
            return info.version
    return None


def _parse_version(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in re.split(r"[^\d]+", text):
        if chunk.isdigit():
            parts.append(int(chunk))
    return tuple(parts) if parts else (0,)


def _satisfies(installed: str, spec: str) -> bool:
    if not spec:
        return True
    match = re.match(r"^(>=|<=|==|!=|~=|>|<)\s*(.+)$", spec.strip())
    if not match:
        return True
    op, required = match.group(1), match.group(2).strip()
    left, right = _parse_version(installed), _parse_version(required)
    # Выравнивание длины для сравнения кортежей
    width = max(len(left), len(right))
    left = left + (0,) * (width - len(left))
    right = right + (0,) * (width - len(right))
    if op == ">=":
        return left >= right
    if op == ">":
        return left > right
    if op == "<=":
        return left <= right
    if op == "<":
        return left < right
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if op == "~=":
        # ~=1.3 → >=1.3, <2.0 (упрощённо по первой цифре major при одной компоненте)
        if len(right) == 1:
            return left >= right and left[0] == right[0]
        upper = right[:-1] + (right[-1] + 1,)
        upper = upper + (0,) * (width - len(upper))
        return left >= right and left < upper
    return True


def missing_requirements(
    path: Path = REQUIREMENTS_FILE,
) -> list[tuple[str, str, str | None]]:
    """Список (имя, spec, установленная_версия|None) для пакетов, не удовлетворяющих требования."""
    bad: list[tuple[str, str, str | None]] = []
    for name, spec in parse_requirements(path):
        installed = _installed_version(name)
        if installed is None or not _satisfies(installed, spec):
            bad.append((name, spec, installed))
    return bad


def _pip_install(packages: list[str]) -> None:
    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", *packages]
    _print("Установка: " + " ".join(packages))
    try:
        subprocess.check_call(cmd)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            f"Не удалось установить зависимости (код {exc.returncode}). "
            f"Выполните вручную: pip install -r {REQUIREMENTS_FILE}"
        ) from exc


def ensure_runtime(
    *,
    install: bool = True,
    requirements: Path = REQUIREMENTS_FILE,
    stream=None,
) -> None:
    """
    Проверить версию Python и пакеты из requirements.txt.
    При install=True недостающие/устаревшие пакеты ставятся через pip.
    """
    check_python()
    bad = missing_requirements(requirements)
    if not bad:
        for name, spec in parse_requirements(requirements):
            ver = _installed_version(name) or "?"
            label = f"{name}{spec}" if spec else name
            _print(f"  {label}: {ver}", stream)
        _print("Зависимости OK", stream)
        _report_transformer_runtime(stream)
        return

    for name, spec, installed in bad:
        need = f"{name}{spec}" if spec else name
        have = installed if installed else "не установлен"
        _print(f"  нужно {need}, сейчас: {have}", stream)

    if not install:
        raise SystemExit(
            f"Установите зависимости: {sys.executable} -m pip install -r {requirements}"
        )

    to_install = [f"{name}{spec}" if spec else name for name, spec, _ in bad]
    _pip_install(to_install)

    still_bad = missing_requirements(requirements)
    if still_bad:
        names = ", ".join(n for n, _, _ in still_bad)
        raise SystemExit(f"После установки всё ещё не хватает: {names}")
    _print("Зависимости установлены и проверены", stream)
    _report_transformer_runtime(stream)


def _report_transformer_runtime(stream=None) -> None:
    """Сообщить готовность SBERT/ruBERT. Отсутствие пакетов не останавливает TF-IDF."""
    try:
        from src.vectorize import transformer_runtime_report_lines
    except Exception as exc:  # noqa: BLE001
        _print(f"Проверка SBERT/ruBERT пропущена: {exc}", stream)
        return
    for line in transformer_runtime_report_lines():
        _print(line, stream)


if __name__ == "__main__":
    ensure_runtime(install="--no-install" not in sys.argv)
