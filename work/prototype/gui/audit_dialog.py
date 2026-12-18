"""Просмотр журнала аудита и простое управление учётками (роль admin)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from src.audit_log import AuditLog
from src.auth_store import (
    ROLE_ADMIN,
    ROLE_SPECIALIST,
    AuthStore,
    UserAccount,
)


class AuditUsersDialog(QDialog):
    """Вкладки: журнал аудита + список учёток."""

    def __init__(
        self,
        store: AuthStore,
        audit: AuditLog,
        current_user: UserAccount,
        parent=None,
        initial_tab: int = 0,
    ) -> None:
        super().__init__(parent)
        self.store = store
        self.audit = audit
        self.current_user = current_user
        self.resize(780, 480)

        root = QVBoxLayout(self)
        tabs = QTabWidget()
        tabs.addTab(self._build_audit_tab(), "Журнал аудита")
        tabs.addTab(self._build_users_tab(), "Учётные записи")
        tabs.setCurrentIndex(1 if initial_tab == 1 else 0)
        self.setWindowTitle(
            "Учётные записи" if tabs.currentIndex() == 1 else "Журнал аудита"
        )
        root.addWidget(tabs)

        close_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close_btn = close_box.button(QDialogButtonBox.StandardButton.Close)
        if close_btn is not None:
            close_btn.setText("Закрыть")
            close_btn.clicked.connect(self.accept)
        close_box.rejected.connect(self.reject)
        close_box.accepted.connect(self.accept)
        root.addWidget(close_box)
        self._reload_audit()
        self._reload_users()

    def _build_audit_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        hint = QLabel(
            f"Файл журнала: {self.audit.path}\n"
            "Фиксируются вход, загрузка, пересчёт τ, валидация, сохранение."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.audit_table = QTableWidget(0, 5)
        self.audit_table.setHorizontalHeaderLabels(
            ["Время", "Логин", "Действие", "Сущность", "Детали"]
        )
        self.audit_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.audit_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.audit_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.audit_table)

        btn_row = QHBoxLayout()
        refresh = QPushButton("Обновить")
        refresh.clicked.connect(self._reload_audit)
        btn_row.addWidget(refresh)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)
        return w

    def _build_users_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.addWidget(
            QLabel(
                "Учётные записи хранятся в data/users.json (офлайн, без СУБД). "
                "Пароли не отображаются."
            )
        )

        self.users_table = QTableWidget(0, 3)
        self.users_table.setHorizontalHeaderLabels(["Логин", "Имя", "Роли"])
        self.users_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.users_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.users_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.users_table)

        form = QFormLayout()
        self.new_login = QLineEdit()
        self.new_name = QLineEdit()
        self.new_password = QLineEdit()
        self.new_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_roles = QComboBox()
        self.new_roles.addItem("специалист", [ROLE_SPECIALIST])
        self.new_roles.addItem(
            "администратор + специалист", [ROLE_ADMIN, ROLE_SPECIALIST]
        )
        self.new_roles.addItem("только администратор", [ROLE_ADMIN])
        form.addRow("Логин:", self.new_login)
        form.addRow("Отображаемое имя:", self.new_name)
        form.addRow("Пароль:", self.new_password)
        form.addRow("Роли:", self.new_roles)
        layout.addLayout(form)

        save_btn = QPushButton("Сохранить учётную запись")
        save_btn.clicked.connect(self._save_user)
        layout.addWidget(save_btn, alignment=Qt.AlignmentFlag.AlignLeft)
        return w

    def _reload_audit(self) -> None:
        rows = self.audit.read_recent(300)
        self.audit_table.setRowCount(len(rows))
        for i, row in enumerate(reversed(rows)):
            details = row.get("details") or {}
            details_text = ""
            if isinstance(details, dict) and details:
                details_text = ", ".join(
                    f"{k}={v}" for k, v in list(details.items())[:6]
                )
            entity = ""
            if row.get("entity_type") or row.get("entity_id"):
                entity = f"{row.get('entity_type') or ''} {row.get('entity_id') or ''}".strip()
            values = [
                str(row.get("timestamp") or ""),
                str(row.get("login") or ""),
                str(row.get("action") or ""),
                entity,
                details_text,
            ]
            for col, text in enumerate(values):
                self.audit_table.setItem(i, col, QTableWidgetItem(text))

    def _reload_users(self) -> None:
        users = self.store.list_users()
        self.users_table.setRowCount(len(users))
        for i, user in enumerate(users):
            self.users_table.setItem(i, 0, QTableWidgetItem(user.login))
            self.users_table.setItem(i, 1, QTableWidgetItem(user.display_name))
            self.users_table.setItem(i, 2, QTableWidgetItem(user.roles_label()))

    def _save_user(self) -> None:
        login = self.new_login.text().strip()
        password = self.new_password.text()
        name = self.new_name.text().strip() or login
        roles = self.new_roles.currentData()
        if not login or not password:
            QMessageBox.warning(
                self, "Учётные записи", "Укажите логин и пароль."
            )
            return
        try:
            user = self.store.upsert_user(
                login,
                password,
                display_name=name,
                roles=roles,
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Учётные записи", str(exc))
            return
        self.audit.append(
            "user_upsert",
            user_id=self.current_user.id,
            login=self.current_user.login,
            entity_type="user",
            entity_id=user.id,
            details={"roles": list(user.roles)},
        )
        self.new_password.clear()
        self._reload_users()
        QMessageBox.information(
            self, "Учётные записи", f"Учётная запись «{user.login}» сохранена."
        )
