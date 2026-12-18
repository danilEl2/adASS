"""Снять рис. 2.12–2.16 под учёткой specialist (после входа).

Запуск из корня репозитория:
  python codes/scripts/capture_gui_screenshots.py

Пишет:
  work/figures/gui-screenshots/00…04_*.png
  work/figures/png/fig_2_12_ui_load_empty.png и fig_2_11…14_ui_*.png

Прогон как в гл. 3 (18.12): sample_corpus, TF-IDF, τ пар = 0, τ троек = 0,02.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTO = ROOT / "work" / "prototype"
SHOTS = ROOT / "work" / "figures" / "gui-screenshots"
PNG = ROOT / "work" / "figures" / "png"

if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))


def main() -> int:
    from ensure_env import ensure_runtime

    ensure_runtime(install=True)

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QMessageBox

    from gui.main_window import MainWindow
    from gui.state import AppState
    from src.audit_log import AuditLog
    from src.auth_store import AuthStore
    from src.pipeline import run_pipeline

    # Без модальных «Готово»/ошибок во время автозахвата.
    QMessageBox.information = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)  # type: ignore[method-assign, assignment]
    QMessageBox.warning = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)  # type: ignore[method-assign, assignment]
    QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)  # type: ignore[method-assign, assignment]

    app = QApplication(sys.argv)
    app.setApplicationName("СВУ")

    store = AuthStore()
    store.ensure_exists()
    user = store.authenticate("specialist", "specialist")
    if user is None:
        print("FAIL: не удалось войти как specialist/specialist", file=sys.stderr)
        return 1

    out_dir = PROTO / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(out_dir / "audit_log.jsonl")
    audit.append("login_ok", user_id=user.id, login=user.login, entity_type="user", entity_id=user.id)

    import json

    corpus_path = PROTO / "data" / "sample_corpus.json"
    if not corpus_path.is_file():
        print(f"FAIL: нет {corpus_path}", file=sys.stderr)
        return 1

    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    result = run_pipeline(
        corpus,
        top_k=5,
        threshold=0.0,
        theta_vu_th=0.02,
        theta_vu_tt=0.02,
        theta_th_tt=0.02,
        model="tfidf",
    )

    state = AppState(out_dir=out_dir, current_user=user, audit=audit)
    state.model = "tfidf"
    state.tau = 0.0
    # Тот же порог троек, что в контрольном прогоне гл. 3 (не дефолт GUI 0,85).
    state.tau_triples = 0.02

    window = MainWindow(state)
    # Выше дефолта 1100×700: на вкладке «Граф» добавлена панель фильтров.
    window.resize(1280, 860)
    window.show()
    window.raise_()
    window.activateWindow()

    SHOTS.mkdir(parents=True, exist_ok=True)
    PNG.mkdir(parents=True, exist_ok=True)

    loaded = [
        (0, "01_zagruzka.png", "fig_2_11_ui_load.png"),
        (1, "02_sopostavlenie.png", "fig_2_12_ui_threats.png"),
        (2, "03_otchety.png", "fig_2_13_ui_reports.png"),
        (3, "04_graf.png", "fig_2_14_ui_graph.png"),
    ]

    def _save(pix, shot_name: str, fig_name: str) -> None:
        shot_path = SHOTS / shot_name
        fig_path = PNG / fig_name
        pix.save(str(shot_path), "PNG")
        shutil.copy2(shot_path, fig_path)
        print(f"saved {shot_path.name} -> {fig_path.name} ({pix.width()}x{pix.height()})")

    def _show_loaded() -> None:
        state.corpus = corpus
        state.corpus_path = corpus_path
        state.pipeline_result = result
        state.model = "tfidf"
        state.tau = 0.0
        state.tau_triples = 0.02
        state.processed_count = len(corpus.get("vulnerabilities") or [])
        state.match_statuses.clear()
        for match in result.get("matches_vu_th") or []:
            key = (match.source_id, match.target_id)
            state.match_statuses[key] = "pending"
        window.load_tab.path_edit.setText(str(corpus_path))
        window.load_tab.type_combo.setCurrentIndex(0)
        window.load_tab.progress.setValue(100)
        window.load_tab.progress_label.setText(
            f"Готово: VU={state.vulnerability_count()}, "
            f"TH={state.threat_count()}, TT={state.tactic_count()}"
        )
        window.load_tab._sync_counters()
        window.match_tab.refresh()
        window.report_tab.refresh()
        window.graph_tab.refresh()
        # τ у specialist должен быть недоступен.
        window.match_tab._set_actions_enabled(True)

    def _capture() -> None:
        # Рис. 2.12 — вкладка «Загрузка» до прогона.
        window.tabs.setCurrentIndex(0)
        window.load_tab.path_edit.clear()
        window.load_tab.progress.setValue(0)
        window.load_tab.progress_label.setText("")
        window.load_tab._sync_counters()
        window.statusBar().showMessage(window._session_status())
        for _ in range(5):
            app.processEvents()
        _save(window.grab(), "00_zagruzka_before_load.png", "fig_2_12_ui_load_empty.png")

        _show_loaded()
        for _ in range(8):
            app.processEvents()

        status_for = {
            0: window.load_tab.progress_label.text(),
            1: window.match_tab.status_label.text(),
            3: window.graph_tab.summary.text(),
        }
        for idx, shot_name, fig_name in loaded:
            window.tabs.setCurrentIndex(idx)
            app.processEvents()
            if idx == 2:
                window.report_tab.refresh()
            if idx == 1 and window.match_tab.vu_table.rowCount() > 0:
                window.match_tab.vu_table.selectRow(0)
                window.match_tab.candidates.resizeRowsToContents()
                for _ in range(6):
                    app.processEvents()
            if idx == 3:
                window.graph_tab.refresh()
                canvas = window.graph_tab._canvas
                if canvas is not None:
                    canvas.draw()
                status_for[3] = window.graph_tab.summary.text()
                for _ in range(16):
                    app.processEvents()
            if idx in status_for:
                window.statusBar().showMessage(status_for[idx])
            app.processEvents()
            _save(window.grab(), shot_name, fig_name)
            print(
                f"tab {idx}: status={window.statusBar().currentMessage()!r}; "
                f"match={window.match_tab.status_label.text()!r}; "
                f"graph={window.graph_tab.summary.text()!r}"
            )
        index = SHOTS / "INDEX.md"
        index.write_text(
            "# Скриншоты GUI СВУ (18.12.2026)\n\n"
            "Источник: демо-корпус `sample_corpus.json`, модель TF-IDF.\n"
            "Идентификаторы тактик/техник — Приложение 11 ФСТЭК (`T2.3`, `T6.1`, `T9.2`).\n"
            "Снято: Qt `QWidget.grab()` под учёткой **specialist** (после входа; "
            "τ и смена модели недоступны, меню «Администрирование» скрыто).\n"
            "В проекте: `work/figures/gui-screenshots/`.\n"
            "Канон гл. 2: `00`→`png/fig_2_12_ui_load_empty.png` (рис. 2.12), "
            "`01`→`fig_2_11_ui_load.png` (рис. 2.13), "
            "`02`→`fig_2_12_ui_threats.png` (рис. 2.14), "
            "`03`→`fig_2_13_ui_reports.png` (рис. 2.15), "
            "`04`→`fig_2_14_ui_graph.png` (рис. 2.16).\n"
            "Старые ASCII-мокапы: `png/archive_ascii_ui/`.\n\n"
            "| Файл | Экран |\n"
            "| --- | --- |\n"
            "| `00_zagruzka_before_load.png` | Загрузка до прогона (= рис. 2.12) |\n"
            "| `01_zagruzka.png` | Загрузка после прогона (= рис. 2.13) |\n"
            "| `02_sopostavlenie.png` | Сопоставление (карточка VU + кандидаты) (= рис. 2.14) |\n"
            "| `03_otchety.png` | Отчёты (сводка + таблица) (= рис. 2.15) |\n"
            "| `04_graf.png` | Граф G' (= рис. 2.16) |\n"
            "| `05_about_dialog.png` | Диалог «О программе» (прежний extra) |\n"
            "| `05_about_over_main.png` | Окно с диалогом поверх (прежний extra) |\n",
            encoding="utf-8",
        )
        print(f"updated {index}")
        app.quit()

    QTimer.singleShot(800, _capture)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
