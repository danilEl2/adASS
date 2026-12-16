"""Диалог входа в GUI (локальные учётки JSON)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
)

from src.audit_log import AuditLog
from src.auth_store import AuthStore, UserAccount


class LoginDialog(QDialog):
    """Вход специалиста / администратора перед главным окном."""

    def __init__(
        self,
        store: AuthStore | None = None,
        audit: AuditLog | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.store = store or AuthStore()
        self.audit = audit
        self.user: UserAccount | None = None

        self.setWindowTitle("Вход — СВУ")
        self.setModal(True)
        self.resize(420, 200)

        root = QVBoxLayout(self)
        hint = QLabel(
            "Введите логин и пароль. Демо-учётки стенда ВКР:\n"
            "admin / admin (администратор + специалист),\n"
            "specialist / specialist (только специалист)."
        )
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #444;")
        root.addWidget(hint)

        form = QFormLayout()
        self.login_edit = QLineEdit()
        self.login_edit.setPlaceholderText("логин")
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("пароль")
        form.addRow("Логин:", self.login_edit)
        form.addRow("Пароль:", self.password_edit)
        root.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Войти")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        buttons.accepted.connect(self._try_login)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

        self.password_edit.returnPressed.connect(self._try_login)
        self.login_edit.setFocus(Qt.FocusReason.OtherFocusReason)

    def _try_login(self) -> None:
        login = self.login_edit.text().strip()
        password = self.password_edit.text()
        if not login or not password:
            QMessageBox.warning(
                self, "Вход", "Укажите логин и пароль."
            )
            return
        try:
            self.store.ensure_exists()
            user = self.store.authenticate(login, password)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(
                self,
                "Вход",
                f"Не удалось прочитать файл учёток:\n{exc}",
            )
            return
        if user is None:
            if self.audit is not None:
                self.audit.append(
                    "login_failed",
                    login=login,
                    entity_type="user",
                    entity_id=login,
                )
            QMessageBox.critical(
                self, "Вход", "Неверный логин или пароль."
            )
            self.password_edit.clear()
            self.password_edit.setFocus(Qt.FocusReason.OtherFocusReason)
            return

        self.user = user
        if self.audit is not None:
            self.audit.append(
                "login",
                user_id=user.id,
                login=user.login,
                entity_type="user",
                entity_id=user.id,
                details={"roles": list(user.roles)},
            )
        self.accept()


def prompt_login(
    out_dir: Path | None = None,
    users_path: Path | None = None,
    parent=None,
) -> tuple[UserAccount, AuditLog] | None:
    """Показать диалог входа. None — пользователь отменил."""
    from src.audit_log import default_audit_path

    audit = AuditLog(default_audit_path(out_dir))
    store = AuthStore(users_path) if users_path else AuthStore()
    dialog = LoginDialog(store=store, audit=audit, parent=parent)
    if dialog.exec() != QDialog.DialogCode.Accepted or dialog.user is None:
        return None
    return dialog.user, audit
