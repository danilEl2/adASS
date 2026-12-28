"""Сборка автономного релиза СВУ для Windows x64 и Linux x64.

На целевом ПК не нужны Git и установленный Python: в комплекте portable CPython
и уже поставленные пакеты из requirements.txt.

Выход (не для git):
  work/release/SVU-windows-x64/
  work/release/SVU-linux-x64/
  work/release/SVU-windows-x64-X.Y.Z.zip
  work/release/SVU-linux-x64-X.Y.Z.tar.gz
  Версия архива берётся из work/prototype/src/__init__.py.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_version import current_version  # noqa: E402

PROTO = REPO / "work" / "prototype"
RELEASE = REPO / "work" / "release"
CACHE = RELEASE / "_cache"

PY_TAG = "20261215"
PY_VER = "3.11.18"
WIN_ARCHIVE = f"cpython-{PY_VER}+{PY_TAG}-x86_64-pc-windows-msvc-install_only.tar.gz"
LINUX_ARCHIVE = f"cpython-{PY_VER}+{PY_TAG}-x86_64-unknown-linux-gnu-install_only.tar.gz"
WIN_SHA256 = "5a58e2f6b1dae96d8c6494b9d6452ef428498a6513a6097a157a6569f7aeb489"
LINUX_SHA256 = "ef9f5f57239a37e2b2cb0d8b46224e0d42726a6cf052eb66031674138bc35388"
DOWNLOAD_BASE = (
    "https://github.com/astral-sh/python-build-standalone/releases/download/"
    f"{PY_TAG}/"
)

SKIP_DIR_NAMES = {
    ".venv",
    ".cache",
    "__pycache__",
    "out",
    "lib",
    ".git",
}
SKIP_FILE_NAMES = {
    "ачет.html",
    "Запустить_программу.bat",
}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path, expected_sha256: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and sha256_file(dest) == expected_sha256:
        log(f"кэш OK: {dest.name}")
        return
    log(f"скачивание: {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "adass-release"})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out)
    got = sha256_file(tmp)
    if got != expected_sha256:
        tmp.unlink(missing_ok=True)
        raise SystemExit(f"SHA256 не совпал для {dest.name}: {got}")
    tmp.replace(dest)
    log(f"сохранено: {dest} ({dest.stat().st_size} байт)")


def ignore_app(directory: str, names: list[str]) -> set[str]:
    skipped: set[str] = set()
    for name in names:
        path = Path(directory) / name
        if name in SKIP_DIR_NAMES or name in SKIP_FILE_NAMES:
            skipped.add(name)
            continue
        if path.is_file() and path.suffix.lower() in SKIP_SUFFIXES:
            skipped.add(name)
    return skipped


def copy_app(dest_app: Path) -> None:
    if dest_app.exists():
        shutil.rmtree(dest_app)
    shutil.copytree(PROTO, dest_app, ignore=ignore_app)
    (dest_app / "out").mkdir(exist_ok=True)
    log(f"приложение: {dest_app}")


def extract_windows_runtime(archive: Path, runtime_dir: Path) -> Path:
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    runtime_dir.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(runtime_dir.parent)
    extracted = runtime_dir.parent / "python"
    if not extracted.is_dir():
        raise SystemExit(f"в архиве нет каталога python/: {archive}")
    extracted.rename(runtime_dir)
    python_exe = runtime_dir / "python.exe"
    if not python_exe.is_file():
        raise SystemExit(f"нет {python_exe}")
    return python_exe


def wsl_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    rest = resolved.as_posix().split(":", 1)[1]
    return f"/mnt/{drive}{rest}"


def run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    log(" ".join(cmd))
    subprocess.check_call(cmd, cwd=str(cwd) if cwd else None, env=env)


def linux_path(path: Path) -> str:
    if os.name == "nt":
        return wsl_path(path)
    return str(path.absolute())


def quote_linux(path: Path) -> str:
    return shlex.quote(linux_path(path))


def run_linux(script: str) -> None:
    if os.name == "nt":
        run(["wsl", "-d", "Ubuntu", "--", "bash", "-lc", script])
    else:
        run(["bash", "-c", script])


def extract_linux_runtime(archive: Path, runtime_dir: Path) -> None:
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    runtime_dir.parent.mkdir(parents=True, exist_ok=True)
    parent = linux_path(runtime_dir.parent)
    q = shlex.quote
    script = (
        "set -euo pipefail; "
        f"rm -rf {q(parent + '/python')} {q(parent + '/runtime')}; "
        f"tar -xzf {quote_linux(archive)} -C {q(parent)}; "
        f"mv {q(parent + '/python')} {q(parent + '/runtime')}; "
        f"test -x {q(parent + '/runtime/bin/python3')}"
    )
    run_linux(script)


def isolated_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONNOUSERSITE"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def pip_install(python_cmd: list[str], requirements: Path, *, cwd: Path) -> None:
    env = isolated_env()
    run(python_cmd + ["-m", "pip", "install", "--upgrade", "pip"], cwd=cwd, env=env)
    run(
        python_cmd + ["-m", "pip", "install", "-r", str(requirements)],
        cwd=cwd,
        env=env,
    )
    run(python_cmd + ["ensure_env.py", "--no-install"], cwd=cwd, env=env)


LINUX_PLATFORMS = (
    "manylinux_2_28_x86_64",
    "manylinux_2_17_x86_64",
    "manylinux2014_x86_64",
)
# PyPI Linux torch — CUDA-сборка: тянет cuda-toolkit и на целевом ПК без NVIDIA не нужна.
TORCH_CPU_INDEX = "https://download.pytorch.org/whl/cpu"


def _linux_download_cmd(wheelhouse: Path) -> list[str]:
    cmd = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "-d",
        str(wheelhouse),
        "--python-version",
        "311",
        "--only-binary=:all:",
    ]
    for platform in LINUX_PLATFORMS:
        cmd.extend(["--platform", platform])
    return cmd


def _torch_requirement(requirements: Path) -> str | None:
    for raw in requirements.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("torch"):
            return line
    return None


def download_linux_wheels(requirements: Path, wheelhouse: Path) -> None:
    wheelhouse.mkdir(parents=True, exist_ok=True)
    cmd = _linux_download_cmd(wheelhouse)
    cmd.extend(["-r", str(requirements)])
    run(cmd, env=isolated_env())
    torch_req = _torch_requirement(requirements)
    if not torch_req:
        return
    for wheel in wheelhouse.glob("torch-*.whl"):
        if "+cpu" not in wheel.name:
            wheel.unlink()
            log(f"убрано CUDA-колесо: {wheel.name}")
    cpu_cmd = _linux_download_cmd(wheelhouse)
    cpu_cmd.extend(
        [
            torch_req,
            "--index-url",
            TORCH_CPU_INDEX,
            "--no-deps",
        ]
    )
    run(cpu_cmd, env=isolated_env())


def write_text(path: Path, text: str, *, newline: str, bom: bool = False) -> None:
    payload = text.replace("\r\n", "\n").replace("\n", newline).encode("utf-8")
    if bom:
        payload = b"\xef\xbb\xbf" + payload
    path.write_bytes(payload)


def windows_readme() -> str:
    return f"""СВУ {current_version()} — автономный комплект для Windows x64

На этом компьютере не нужны Git и установленный Python.
В каталоге runtime/ уже лежит Python 3.11 и пакеты прототипа.

Запуск окна программы
  1. Распакуйте архив в каталог, куда можно писать файлы.
  2. Дважды щёлкните Zapustit.bat.
  3. Войдите: specialist / specialist  или  admin / admin.

Проверка без окна
  Дважды щёлкните Proverka.bat.
  Ожидание на демо-корпусе TF-IDF:
    Accuracy=0.900  Precision=0.583  Recall=0.875  F1=0.700  MRR=0.833
    троек: 27

Данные
  app\\data\\sample_corpus.json     учебный корпус
  app\\data\\extended_corpus.json   расширенный корпус
  app\\data\\bdu_corpus.json        выборка БДУ
  app\\data\\scanoval_corpus.json   корпус ScanOVAL
  app\\out\\                        результаты и журнал аудита

Полные выгрузки БДУ в комплект не входят. Их кладут рядом по схеме
из README.md внутри app/, каталог input/bdu/.

Документы в app/:
  ИНСТРУКЦИЯ_ОПЕРАТОРА.md
  ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md
  README.md
"""


def linux_readme() -> str:
    return f"""СВУ {current_version()} — автономный комплект для Linux x64

На этом компьютере не нужны Git и установленный Python.
В каталоге runtime/ уже лежит Python 3.11 и пакеты прототипа.
Нужна 64-битная система с glibc 2.28 или новее
(Astra Linux 1.7+, ALT, РЕД ОС, Debian 10+, Ubuntu 20.04+).

Запуск окна программы
  1. Распакуйте архив: tar -xzf SVU-linux-x64-*.tar.gz
  2. Откройте графический сеанс.
  3. Выполните:
       cd SVU-linux-x64
       chmod +x zapustit.sh proverka.sh runtime/bin/python3
       ./zapustit.sh
  4. Войдите: specialist / specialist  или  admin / admin.

Если Qt пишет про libxcb-cursor.so.0, поставьте системный пакет
libxcb-cursor0 (Debian/Ubuntu/Astra) или аналог дистрибутива.

Проверка без окна
  ./proverka.sh
  Ожидание на демо-корпусе TF-IDF:
    Accuracy=0.900  Precision=0.583  Recall=0.875  F1=0.700  MRR=0.833
    троек: 27

Данные
  app/data/sample_corpus.json     учебный корпус
  app/data/extended_corpus.json   расширенный корпус
  app/data/bdu_corpus.json        выборка БДУ
  app/data/scanoval_corpus.json   корпус ScanOVAL
  app/out/                        результаты и журнал аудита

Полные выгрузки БДУ в комплект не входят. Их кладут рядом по схеме
из README.md внутри app/, каталог input/bdu/.

Документы в app/:
  ИНСТРУКЦИЯ_ОПЕРАТОРА.md
  ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md
  README.md
"""


def write_windows_launchers(kit: Path) -> None:
    write_text(
        kit / "Zapustit.bat",
        "\r\n".join(
            [
                "@echo off",
                "rem ASCII-only launcher. GUI title is SVU.",
                "setlocal",
                'cd /d "%~dp0app"',
                'set "PYTHONNOUSERSITE=1"',
                'set "PY=%~dp0runtime\\python.exe"',
                'if not exist "%PY%" (',
                "  echo [ERROR] runtime\\python.exe not found.",
                "  pause",
                "  exit /b 1",
                ")",
                "echo.",
                "echo ========================================",
                "echo   SVU - VU-TT-TH matching module",
                "echo ========================================",
                "echo.",
                "echo Opening application window...",
                '"%PY%" -m gui.main',
                'set "EXITCODE=%ERRORLEVEL%"',
                'if not "%EXITCODE%"=="0" (',
                "  echo.",
                "  echo [ERROR] Exit code %EXITCODE%.",
                "  pause",
                "  exit /b %EXITCODE%",
                ")",
                "endlocal",
                "exit /b 0",
                "",
            ]
        ),
        newline="\r\n",
    )
    write_text(
        kit / "Proverka.bat",
        "\r\n".join(
            [
                "@echo off",
                "setlocal",
                'cd /d "%~dp0app"',
                'set "PYTHONNOUSERSITE=1"',
                'set "PY=%~dp0runtime\\python.exe"',
                'if not exist "%PY%" (',
                "  echo [ERROR] runtime\\python.exe not found.",
                "  pause",
                "  exit /b 1",
                ")",
                '"%PY%" ensure_env.py --no-install',
                "if errorlevel 1 goto :fail",
                '"%PY%" -c "import pymorphy3, sklearn, PySide6, matplotlib, networkx, numpy, openpyxl; print(\'imports OK\')"',
                "if errorlevel 1 goto :fail",
                '"%PY%" -m src.cli --data data/sample_corpus.json --out out/check --model tfidf --top_k 5',
                "if errorlevel 1 goto :fail",
                "echo.",
                "echo Check finished. See app\\out\\check\\summary.md",
                "echo.",
                "echo TF-IDF is ready. SBERT and ruBERT need torch and transformers",
                "echo in this kit runtime. System Python packages are not used.",
                "echo From the SVU-windows-x64 folder run:",
                "echo   runtime\\python.exe -m pip install torch transformers",
                "echo   runtime\\python.exe app\\ensure_env.py --no-install",
                "echo Then start Zapustit.bat, login as admin, and choose SBERT or ruBERT.",
                "echo If weights are missing, the first model load needs internet.",
                "pause",
                "exit /b 0",
                ":fail",
                "echo [ERROR] Check failed.",
                "pause",
                "exit /b 1",
                "",
            ]
        ),
        newline="\r\n",
    )
    write_text(kit / "README.txt", windows_readme(), newline="\r\n", bom=True)


def write_linux_launchers(kit: Path) -> None:
    write_text(
        kit / "zapustit.sh",
        "\n".join(
            [
                "#!/bin/bash",
                "set -euo pipefail",
                'ROOT="$(cd "$(dirname "$0")" && pwd)"',
                'export PYTHONNOUSERSITE=1',
                'PY="$ROOT/runtime/bin/python3"',
                'if [[ ! -x "$PY" ]]; then',
                '  echo "Не найден runtime/bin/python3" >&2',
                "  exit 1",
                "fi",
                'cd "$ROOT/app"',
                'exec "$PY" -m gui.main',
                "",
            ]
        ),
        newline="\n",
    )
    write_text(
        kit / "proverka.sh",
        "\n".join(
            [
                "#!/bin/bash",
                "set -euo pipefail",
                'ROOT="$(cd "$(dirname "$0")" && pwd)"',
                'export PYTHONNOUSERSITE=1',
                'PY="$ROOT/runtime/bin/python3"',
                'if [[ ! -x "$PY" ]]; then',
                '  echo "Не найден runtime/bin/python3" >&2',
                "  exit 1",
                "fi",
                'cd "$ROOT/app"',
                '"$PY" ensure_env.py --no-install',
                "\"$PY\" -c \"import pymorphy3; print(pymorphy3.MorphAnalyzer().parse('уязвимости')[0].normal_form)\"",
                '"$PY" -m src.cli --data data/sample_corpus.json --out out/check --model tfidf --top_k 5',
                'echo "Проверка закончена: app/out/check/summary.md"',
                "",
            ]
        ),
        newline="\n",
    )
    write_text(kit / "README.txt", linux_readme(), newline="\n")


def zip_windows(kit: Path, archive: Path) -> None:
    if archive.exists():
        archive.unlink()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in kit.rglob("*"):
            if path.is_file():
                zf.write(path, Path(kit.name) / path.relative_to(kit))
    log(f"архив: {archive} ({archive.stat().st_size} байт)")


def tar_linux(kit: Path, archive: Path) -> None:
    if archive.exists():
        archive.unlink()
    kit_linux = linux_path(kit)
    q = shlex.quote
    script = (
        "set -euo pipefail; "
        f"chmod +x {q(kit_linux + '/zapustit.sh')} {q(kit_linux + '/proverka.sh')} "
        f"{q(kit_linux + '/runtime/bin/python3')} || true; "
        f"tar -czf {quote_linux(archive)} -C {quote_linux(kit.parent)} {q(kit.name)}"
    )
    run_linux(script)
    log(f"архив: {archive} ({archive.stat().st_size} байт)")


def build_windows(skip_pip: bool) -> Path:
    kit = RELEASE / "SVU-windows-x64"
    if kit.exists():
        shutil.rmtree(kit)
    kit.mkdir(parents=True)
    archive = CACHE / WIN_ARCHIVE
    download(DOWNLOAD_BASE + urllib.request.quote(WIN_ARCHIVE), archive, WIN_SHA256)
    python_exe = extract_windows_runtime(archive, kit / "runtime")
    copy_app(kit / "app")
    write_windows_launchers(kit)
    if not skip_pip:
        pip_install([str(python_exe)], kit / "app" / "requirements.txt", cwd=kit / "app")
    return kit


def build_linux(skip_pip: bool) -> Path:
    kit = RELEASE / "SVU-linux-x64"
    if kit.exists():
        shutil.rmtree(kit)
    kit.mkdir(parents=True)
    archive = CACHE / LINUX_ARCHIVE
    download(DOWNLOAD_BASE + urllib.request.quote(LINUX_ARCHIVE), archive, LINUX_SHA256)
    extract_linux_runtime(archive, kit / "runtime")
    copy_app(kit / "app")
    write_linux_launchers(kit)
    if not skip_pip:
        wheelhouse = CACHE / "wheels-linux-cp311"
        download_linux_wheels(kit / "app" / "requirements.txt", wheelhouse)
        py = quote_linux(kit / "runtime" / "bin" / "python3")
        app = quote_linux(kit / "app")
        req = quote_linux(kit / "app" / "requirements.txt")
        wheels = quote_linux(wheelhouse)
        script = (
            "set -euo pipefail; "
            "export PYTHONNOUSERSITE=1; "
            f"cd {app}; "
            f"{py} -m pip install --no-index --find-links {wheels} -r {req}; "
            f"{py} ensure_env.py --no-install"
        )
        run_linux(script)
    return kit


def write_root_readme(stamp: str) -> None:
    text = f"""# Релиз СВУ для стороннего ПК

Версия: {stamp}

Дата сборки: {date.today().isoformat()}

| Архив | Система |
| --- | --- |
| `SVU-windows-x64-{stamp}.zip` | Windows 10/11 x64 |
| `SVU-linux-x64-{stamp}.tar.gz` | Linux x64, glibc 2.28+ |

Распакуйте архив своей ОС и откройте `README.txt` внутри.
Python и Git на целевом компьютере не нужны.

Пересборка из репозитория:

```text
python codes/scripts/build_release.py
```
"""
    write_text(RELEASE / "README.md", text, newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Сборка автономного релиза СВУ")
    parser.add_argument("--skip-pip", action="store_true", help="не ставить пакеты в runtime")
    parser.add_argument("--windows-only", action="store_true")
    parser.add_argument("--linux-only", action="store_true")
    parser.add_argument(
        "--stamp",
        default="",
        help="версия архива; если указана, должна совпадать с версией программы",
    )
    args = parser.parse_args(argv)

    if args.windows_only and args.linux_only:
        parser.error("--windows-only и --linux-only нельзя использовать одновременно")
    build_win = not args.linux_only
    build_lin = not args.windows_only
    if os.name != "nt":
        if not sys.platform.startswith("linux"):
            raise SystemExit("Сборка поддерживается в Windows и Linux.")
        if args.windows_only:
            raise SystemExit("Windows-комплект собирайте в Windows.")
        # В Linux по умолчанию собирается только Linux-комплект.
        build_win = False
    if not PROTO.is_dir():
        raise SystemExit(f"нет каталога прототипа: {PROTO}")

    stamp = current_version()
    if args.stamp and args.stamp.strip() != stamp:
        raise SystemExit(
            f"Указанная версия {args.stamp!r} не совпадает с версией программы {stamp}."
        )

    RELEASE.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)

    if build_win:
        win_kit = build_windows(skip_pip=args.skip_pip)
        zip_windows(win_kit, RELEASE / f"SVU-windows-x64-{stamp}.zip")
    if build_lin:
        linux_kit = build_linux(skip_pip=args.skip_pip)
        tar_linux(linux_kit, RELEASE / f"SVU-linux-x64-{stamp}.tar.gz")

    write_root_readme(stamp)
    log("готово")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
