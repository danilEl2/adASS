"""Семантическая версия СВУ: MAJOR.MINOR.PATCH.

python codes/scripts/release_version.py
python codes/scripts/release_version.py patch|minor|major
python codes/scripts/release_version.py --set 0.2.0-rc.1
python codes/scripts/release_version.py --check-tag v0.1.0
"""

from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / "work" / "prototype" / "src" / "__init__.py"
GUI = REPO / "work" / "prototype" / "gui" / "__init__.py"

NUM = r"(?:0|[1-9][0-9]*)"
PRE_ID = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION_RE = re.compile(
    rf"(?P<major>{NUM})\.(?P<minor>{NUM})\.(?P<patch>{NUM})"
    rf"(?:-(?P<pre>{PRE_ID}(?:\.{PRE_ID})*))?"
)


def validate(version: str) -> re.Match[str]:
    match = VERSION_RE.fullmatch(version)
    if not match:
        raise SystemExit(
            f"Недопустимая версия: {version!r}. "
            "Ожидается MAJOR.MINOR.PATCH, например 0.1.0 или 0.2.0-rc.1."
        )
    return match


def read_version(path: Path = SOURCE) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    value = ast.literal_eval(node.value)
                    if not isinstance(value, str):
                        raise SystemExit(f"Версия в {path} должна быть строкой.")
                    validate(value)
                    return value
    raise SystemExit(f"В {path} не найдена __version__.")


def current_version() -> str:
    version = read_version(SOURCE)
    gui_version = read_version(GUI)
    if gui_version != version:
        raise SystemExit(
            f"Версии различаются: src — {version}, gui — {gui_version}. "
            "Установите единую версию: python codes/scripts/release_version.py --set X.Y.Z"
        )
    return version


def set_version(version: str) -> None:
    validate(version)
    updates: list[tuple[Path, bytes]] = []
    for path in (SOURCE, GUI):
        read_version(path)
        data = path.read_bytes()
        updated, count = re.subn(
            rb'(?m)^__version__[ \t]*=[ \t]*(["\'])[^"\'\r\n]*\1',
            f'__version__ = "{version}"'.encode("ascii"),
            data,
        )
        if count != 1:
            raise SystemExit(f"Не удалось обновить версию в {path}.")
        updates.append((path, updated))
    for path, data in updates:
        path.write_bytes(data)


def bump(version: str, part: str) -> str:
    match = validate(version)
    major, minor, patch = (int(match.group(k)) for k in ("major", "minor", "patch"))
    pre = match.group("pre")
    if part == "stable":
        if not pre:
            raise SystemExit(f"{version} уже является стабильной версией.")
        return f"{major}.{minor}.{patch}"
    if part == "major":
        if pre and minor == 0 and patch == 0:
            return f"{major}.0.0"
        return f"{major + 1}.0.0"
    if part == "minor":
        if pre and patch == 0:
            return f"{major}.{minor}.0"
        return f"{major}.{minor + 1}.0"
    if part == "patch":
        if pre:
            return f"{major}.{minor}.{patch}"
        return f"{major}.{minor}.{patch + 1}"
    raise SystemExit(f"Неизвестная часть версии: {part}")


def check_tag(tag: str) -> str:
    version = current_version()
    if tag != f"v{version}":
        raise SystemExit(
            f"Тег {tag!r} не соответствует версии программы {version}. "
            f"Используйте тег v{version} или измените версию через codes/scripts/release_version.py."
        )
    return version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("part", nargs="?", choices=("patch", "minor", "major", "stable"))
    group.add_argument("--set", dest="new_version", metavar="VERSION")
    group.add_argument("--check-tag", metavar="TAG")
    args = parser.parse_args()

    if args.check_tag is not None:
        print(check_tag(args.check_tag))
        return 0
    if args.new_version is not None:
        set_version(args.new_version)
    elif args.part:
        set_version(bump(current_version(), args.part))
    print(current_version())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
