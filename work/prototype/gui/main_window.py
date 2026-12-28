"""Главное окно с вкладками четырёх экранов."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QMainWindow,
    QMessageBox,
    QStatusBar,
    QTabWidget,
)

from src import __version__
from src.auth_store import AuthStore

from .audit_dialog import AuditUsersDialog
from .graph_tab import GraphTab
from .load_tab import LoadTab
from .match_tab import MatchTab
from .report_tab import ReportTab
from .state import AppState


class MainWindow(QMainWindow):
    def __init__(self, state: AppState | None = None) -> None:
        super().__init__()
        self.state = state or AppState()
        if self.state.out_dir is None:
            self.state.out_dir = Path(__file__).resolve().parents[1] / "out"

        title = f"СВУ {__version__} — сопоставление VU–TT–TH"
        if self.state.current_user:
            title = f"{title} · {self.state.current_user.login}"
        self.setWindowTitle(title)
        self.resize(1100, 700)

        self.tabs = QTabWidget()
        self.load_tab = LoadTab(self.state)
        self.match_tab = MatchTab(self.state)
        self.report_tab = ReportTab(self.state)
        self.graph_tab = GraphTab(self.state)

        self.tabs.addTab(self.load_tab, "Загрузка")
        self.tabs.addTab(self.match_tab, "Сопоставление")
        self.tabs.addTab(self.report_tab, "Отчёты")
        self.tabs.addTab(self.graph_tab, "Граф")
        self.setCentralWidget(self.tabs)

        self.load_tab.status_message.connect(self._on_status)
        self.load_tab.pipeline_finished.connect(self._on_pipeline_finished)
        self.match_tab.status_message.connect(self._on_status)
        self.match_tab.matches_changed.connect(self._on_matches_changed)
        self.report_tab.status_message.connect(self._on_status)
        self.graph_tab.status_message.connect(self._on_status)
        self.tabs.currentChanged.connect(self._on_tab_changed)

        self._build_menu()
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage(self._session_status())

    def _session_status(self) -> str:
        user = self.state.current_user
        if user:
            return (
                f"Пользователь: {user.display_name} ({user.roles_label()}). "
                "Выберите корпус на вкладке «Загрузка»."
            )
        return "Выберите корпус на вкладке «Загрузка» и нажмите «Загрузить»."

    def _on_status(self, message: str) -> None:
        self.statusBar().showMessage(message)

    def _on_matches_changed(self) -> None:
        self.report_tab.refresh()
        self.graph_tab.refresh()

    def _on_tab_changed(self, index: int) -> None:
        widget = self.tabs.widget(index)
        if widget is self.report_tab:
            self.report_tab.refresh()
        elif widget is self.graph_tab:
            self.graph_tab.refresh()

    def _on_pipeline_finished(self) -> None:
        self.match_tab.refresh()
        self.report_tab.refresh()
        self.graph_tab.refresh()
        if self.state.has_results():
            m = (self.state.pipeline_result or {}).get("metrics") or {}
            self.statusBar().showMessage(
                f"Сопоставление готово · F1={m.get('f1', 0):.3f} · "
                f"модель={self.state.model} · τ={self.state.tau}"
            )
            self.tabs.setCurrentWidget(self.match_tab)
        elif self.state.has_corpus():
            self.statusBar().showMessage(
                f"Корпус в памяти: VU={self.state.vulnerability_count()}, "
                f"TH={self.state.threat_count()}, TT={self.state.tactic_count()}"
            )

    def _build_menu(self) -> None:
        menu = self.menuBar()
        file_menu = menu.addMenu("Файл")

        quit_action = QAction("Выход", self)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        if self.state.is_admin():
            admin_menu = menu.addMenu("Администрирование")
            users_action = QAction("Учётные записи…", self)
            users_action.triggered.connect(lambda _checked=False: self._show_audit_users(1))
            audit_action = QAction("Журнал аудита…", self)
            audit_action.triggered.connect(lambda _checked=False: self._show_audit_users(0))
            admin_menu.addAction(users_action)
            admin_menu.addAction(audit_action)

        help_menu = menu.addMenu("Справка")
        about_action = QAction("О программе", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

    def _show_audit_users(self, tab: int = 0) -> None:
        if not self.state.is_admin() or self.state.current_user is None:
            QMessageBox.warning(
                self,
                "Доступ",
                "Раздел доступен только учётной записи администратора.",
            )
            return
        if self.state.audit is None:
            QMessageBox.warning(self, "Аудит", "Журнал аудита не инициализирован.")
            return
        dialog = AuditUsersDialog(
            store=AuthStore(),
            audit=self.state.audit,
            current_user=self.state.current_user,
            parent=self,
            initial_tab=1 if tab == 1 else 0,
        )
        dialog.exec()

    def _show_about(self) -> None:
        roles = (
            self.state.current_user.roles_label()
            if self.state.current_user
            else "—"
        )
        QMessageBox.about(
            self,
            "О программе",
            "Прототип модуля автоматизированного сопоставления\n"
            "уязвимостей и угроз (VU–TT–TH) для объектов КИИ.\n\n"
            "Стек: PySide6. Конвейер: src.pipeline (без дублирования).\n"
            "Меню «Администрирование» — только учётная запись admin.\n"
            "CLI пароль не запрашивает.\n"
            "Учётные записи: data/users.json; журнал: out/audit_log.jsonl.\n"
            f"Текущая роль: {roles}.\n"
            "CLI сохранён: python -m src.cli",
        )

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.state.current_user is not None:
            self.state.audit_event("logout", entity_type="user", entity_id=self.state.current_user.id)
        super().closeEvent(event)
