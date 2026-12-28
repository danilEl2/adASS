"""Проверка готового автономного архива СВУ на соответствующей ОС."""

from __future__ import annotations

import argparse
import os
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

MAX_ASSET_SIZE = 2 * 1024**3


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    archive = args.archive.resolve()

    size = archive.stat().st_size
    if size >= MAX_ASSET_SIZE:
        raise SystemExit(f"Архив превышает лимит GitHub Releases (2 ГиБ): {archive.name}")

    windows = os.name == "nt"
    kit_name = "SVU-windows-x64" if windows else "SVU-linux-x64"
    with tempfile.TemporaryDirectory(prefix="svu-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        dest = Path(tmp)
        if windows:
            with zipfile.ZipFile(archive) as zf:
                zf.extractall(dest)
        else:
            subprocess.check_call(["tar", "-xzf", str(archive), "-C", str(dest)])

        kit = dest / kit_name
        app = kit / "app"
        if windows:
            python = kit / "runtime" / "python.exe"
            launcher = kit / "Zapustit.bat"
        else:
            python = kit / "runtime" / "bin" / "python3"
            launcher = kit / "zapustit.sh"
            for path in (launcher, kit / "proverka.sh", python):
                if not os.access(path, os.X_OK):
                    raise SystemExit(f"Нет права на запуск: {path}")
        for path in (python, launcher, kit / "README.txt"):
            if not path.is_file():
                raise SystemExit(f"В архиве нет файла: {path}")

        env = os.environ.copy()
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["QT_QPA_PLATFORM"] = "offscreen"
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)

        def run(*command: str) -> None:
            subprocess.check_call([str(python), *command], cwd=str(app), env=env)

        run("ensure_env.py", "--no-install")
        version = subprocess.check_output(
            [str(python), "-m", "src.cli", "--version"],
            cwd=str(app),
            env=env,
            text=True,
            encoding="utf-8",
        ).strip()
        suffix = ".zip" if windows else ".tar.gz"
        expected = f"{kit_name}-{version.removeprefix('СВУ ')}{suffix}"
        if archive.name != expected:
            raise SystemExit(
                f"Версия программы ({version}) не соответствует имени архива {archive.name}"
            )
        run(
            "-c",
            "import pymorphy3, sklearn, matplotlib, networkx, numpy, openpyxl, torch, transformers; "
            "print('imports OK')",
        )
        out = dest / "check"
        run(
            "-m", "src.cli",
            "--data", "data/sample_corpus.json",
            "--out", str(out),
            "--model", "tfidf",
            "--top_k", "5",
        )
        if not (out / "summary.md").is_file():
            raise SystemExit("Контрольный запуск не создал summary.md")
    print(f"Архив проверен: {archive.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
