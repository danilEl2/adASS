"""Пересборка PNG рисунков из work/figures/puml через PlantUML jar."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PUML_DIR = ROOT / "work" / "figures" / "puml"
PNG_DIR = ROOT / "work" / "figures" / "png"
DEFAULT_JAR = Path(os.environ.get("TEMP", "/tmp")) / "plantuml.jar"
JAR_URL = (
    "https://github.com/plantuml/plantuml/releases/download/"
    "v1.2024.8/plantuml-1.2024.8.jar"
)


def ensure_jar(path: Path) -> Path:
    if path.is_file() and path.stat().st_size > 1_000_000:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Скачиваю PlantUML → {path}")
    urllib.request.urlretrieve(JAR_URL, path)
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jar", type=Path, default=DEFAULT_JAR)
    ap.add_argument("--download", action="store_true", help="скачать jar при отсутствии")
    args = ap.parse_args()

    if not PUML_DIR.is_dir():
        print(f"Нет каталога {PUML_DIR}", file=sys.stderr)
        return 1

    jar = args.jar
    if not jar.is_file():
        if args.download or not sys.stdin.isatty():
            jar = ensure_jar(jar)
        else:
            print(f"Нет jar: {jar}. Укажите --jar или --download.", file=sys.stderr)
            return 1

    PNG_DIR.mkdir(parents=True, exist_ok=True)
    cmd = [
        "java",
        "-jar",
        str(jar),
        "-tpng",
        "-charset",
        "UTF-8",
        "-o",
        str(PNG_DIR),
        str(PUML_DIR / "*.puml"),
    ]
    print(" ".join(cmd))
    # Windows: java/PlantUML не раскрывают *.puml — передаём файлы явно
    files = sorted(PUML_DIR.glob("*.puml"))
    if not files:
        print("Нет .puml", file=sys.stderr)
        return 1
    cmd = [
        "java",
        "-jar",
        str(jar),
        "-tpng",
        "-charset",
        "UTF-8",
        "-o",
        str(PNG_DIR),
        *[str(f) for f in files],
    ]
    subprocess.check_call(cmd)
    for p in sorted(PNG_DIR.glob("*.png")):
        print(f"  {p.name} ({p.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
