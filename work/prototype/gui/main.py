"""Точка входа десктопного GUI: python -m gui.main из work/prototype/."""

from __future__ import annotations

import sys
from pathlib import Path

# Корень прототипа в sys.path (на случай прямого запуска файла)
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)

    from ensure_env import ensure_runtime

    ensure_runtime(install=True)

    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(
            "Не установлен PySide6. Установите: pip install PySide6-Essentials",
            file=sys.stderr,
        )
        return 1

    from .login_dialog import prompt_login
    from .main_window import MainWindow
    from .state import AppState

    app = QApplication(argv)
    app.setApplicationName("СВУ")
    app.setOrganizationName("СВУ")

    out_dir = _ROOT / "out"
    login_result = prompt_login(out_dir=out_dir)
    if login_result is None:
        return 0
    user, audit = login_result

    state = AppState(out_dir=out_dir, current_user=user, audit=audit)
    window = MainWindow(state)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
