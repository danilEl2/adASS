"""Экран сопоставления: VU → кандидаты TH, τ, экспертная валидация, JSON."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDoubleSpinBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .score_colors import apply_score_item_colors, scale_from_result
from .state import AppState
from .workers import CorpusPipelineWorker


STATUS_LABELS = {
    "confirmed": "Подтверждено",
    "rejected": "Отклонено",
    "pending": "Ожидает",
}


_BDU_VULN_NAMES: dict[str, str] | None = None


def bdu_vulnerability_names() -> dict[str, str]:
    """Официальные названия уязвимостей из локальной выборки БДУ (data/bdu_corpus.json)."""
    global _BDU_VULN_NAMES
    if _BDU_VULN_NAMES is not None:
        return _BDU_VULN_NAMES
    path = Path(__file__).resolve().parents[1] / "data" / "bdu_corpus.json"
    names: dict[str, str] = {}
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        for item in data.get("vulnerabilities") or []:
            vid = str(item.get("id") or "").strip()
            name = str(item.get("name") or "").strip()
            if vid and name:
                names[vid] = name
    _BDU_VULN_NAMES = names
    return names


def _entity_text(entity: dict[str, Any] | None, *, title: str | None = None) -> str:
    if not entity and not title:
        return ""
    name = (title or (entity or {}).get("name") or "").strip()
    text = (
        (entity or {}).get("text")
        or (entity or {}).get("description")
        or (entity or {}).get("raw_text")
        or ""
    )
    text = str(text).strip()
    if name and text:
        if text == name or text.startswith(name):
            return text
        return f"{name}\n\n{text}"
    return name or text or "—"


def _wrapped_row_height(table: QTableWidget, text: str, column: int) -> int:
    """Высота строки, чтобы название целиком ушло вниз, а не обрезалось."""
    width = table.columnWidth(column)
    if width < 40:
        width = 280
    rect = table.fontMetrics().boundingRect(
        0,
        0,
        max(width - 12, 40),
        4000,
        int(Qt.TextFlag.TextWordWrap),
        text or " ",
    )
    return max(rect.height() + 10, table.fontMetrics().height() + 8)


class MatchTab(QWidget):
    """Вкладка экспертной валидации пар VU–TH."""

    status_message = Signal(str)
    matches_changed = Signal()

    def __init__(self, state: AppState, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.state = state
        self._worker: CorpusPipelineWorker | None = None
        self._current_vu: str | None = None
        self._matches_by_vu: dict[str, list[Any]] = {}
        self._corpus_key: tuple[str, tuple[str, ...]] | None = None
        self._dirty = False
        self._color_scale = scale_from_result(None, self.state.tau)
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)

        splitter = QSplitter()

        left_box = QGroupBox("Уязвимости")
        left_layout = QVBoxLayout(left_box)

        # Порог — компактная строка над списком, без пустой полосы на всю ширину вкладки.
        tau_row = QHBoxLayout()
        tau_row.setContentsMargins(0, 0, 0, 0)
        tau_row.addWidget(QLabel("Порог τ:"))
        self.tau_spin = QDoubleSpinBox()
        self.tau_spin.setRange(0.0, 1.0)
        self.tau_spin.setSingleStep(0.01)
        self.tau_spin.setDecimals(2)
        self.tau_spin.setValue(self.state.tau)
        self.tau_spin.setSizePolicy(
            QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed
        )
        self.tau_spin.setToolTip(
            "Порог балла s. Для TF-IDF по умолчанию 0,60, для SBERT и ruBERT — 0,80. "
            "Для SBERT и ruBERT дополнительно действует относительный порог: "
            "по каждой уязвимости остаются пары с s не ниже максимума минус 0,002. "
            "Значение можно изменить и нажать «Пересчитать»: выдача пар меняется. "
            "После пересчёта цвета сходства считаются заново. "
            "Изменение доступно учётке администратора."
        )
        tau_row.addWidget(self.tau_spin)
        self.recalc_btn = QPushButton("Пересчитать")
        self.recalc_btn.clicked.connect(self._recalculate)
        tau_row.addWidget(self.recalc_btn)
        self.busy_label = QLabel("")
        self.busy_label.setStyleSheet("color: #555;")
        tau_row.addWidget(self.busy_label)
        tau_row.addStretch(1)
        left_layout.addLayout(tau_row)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Поиск по ID или названию…")
        self.search_edit.textChanged.connect(self._filter_vu_list)
        left_layout.addWidget(self.search_edit)
        self.vu_table = QTableWidget(0, 2)
        self.vu_table.setHorizontalHeaderLabels(["ID", "Кандидатов"])
        self.vu_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.vu_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.vu_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.vu_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.vu_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.vu_table.verticalHeader().setVisible(False)
        self.vu_table.itemSelectionChanged.connect(self._on_vu_selected)
        left_layout.addWidget(self.vu_table)
        splitter.addWidget(left_box)

        right_box = QGroupBox("Карточка и кандидаты")
        right_layout = QVBoxLayout(right_box)
        self.card_label = QLabel("Выберите уязвимость…")
        self.card_label.setWordWrap(True)
        self.card_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.card_label.setSizePolicy(
            QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum
        )
        right_layout.addWidget(self.card_label)

        self.candidates = QTableWidget(0, 6)
        self.candidates.setHorizontalHeaderLabels(
            ["ID угрозы", "Название", "Сходство", "Статус", "", ""]
        )
        self.candidates.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.candidates.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )
        self.candidates.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.candidates.setWordWrap(True)
        self.candidates.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.candidates.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.candidates.horizontalHeader().sectionResized.connect(
            self._resize_candidate_rows
        )
        self.candidates.verticalHeader().setVisible(False)
        right_layout.addWidget(self.candidates)

        batch = QHBoxLayout()
        self.confirm_sel_btn = QPushButton("Подтвердить выбранные")
        self.confirm_sel_btn.clicked.connect(
            lambda: self._batch_set_status("confirmed")
        )
        self.reject_sel_btn = QPushButton("Отклонить выбранные")
        self.reject_sel_btn.clicked.connect(
            lambda: self._batch_set_status("rejected")
        )
        self.confirm_all_btn = QPushButton("Подтвердить все (≥τ)")
        self.confirm_all_btn.setToolTip(
            "Подтвердить все кандидаты текущей уязвимости"
        )
        self.confirm_all_btn.clicked.connect(self._confirm_all_current)
        batch.addWidget(self.confirm_sel_btn)
        batch.addWidget(self.reject_sel_btn)
        batch.addWidget(self.confirm_all_btn)
        batch.addStretch(1)
        right_layout.addLayout(batch)

        splitter.addWidget(right_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter)

        bottom = QHBoxLayout()
        self.status_label = QLabel("Подтверждено: 0 · Отклонено: 0 · Ожидает: 0")
        bottom.addWidget(self.status_label)
        bottom.addStretch(1)
        self.save_btn = QPushButton("Сохранить изменения")
        self.save_btn.clicked.connect(self._save_changes)
        bottom.addWidget(self.save_btn)
        root.addLayout(bottom)

        self._set_actions_enabled(False)

    def _current_corpus_key(self) -> tuple[str, tuple[str, ...]]:
        path = str(self.state.corpus_path) if self.state.corpus_path else ""
        ids = tuple(
            str(item.get("id") or "")
            for item in (self.state.corpus or {}).get("vulnerabilities") or []
        )
        return path, ids

    def _vu_ids_in_table(self) -> list[str]:
        ids: list[str] = []
        for row in range(self.vu_table.rowCount()):
            item = self.vu_table.item(row, 0)
            if item is None:
                continue
            vu_id = str(item.data(Qt.ItemDataRole.UserRole) or item.text())
            if vu_id:
                ids.append(vu_id)
        return ids

    def _bind_selected_vu(self) -> None:
        """Показать карточку выбранной VU нового корпуса, не оставляя прошлую."""
        table_ids = self._vu_ids_in_table()
        if self._current_vu and self._current_vu in table_ids:
            self._select_vu_in_table(self._current_vu)
            self._show_vu(self._current_vu)
            return
        if table_ids:
            self._select_vu_in_table(table_ids[0])
            self._show_vu(table_ids[0])
            return
        self._current_vu = None
        if self.state.has_results():
            self.card_label.setText("В выдаче нет кандидатов при текущем τ.")
        else:
            self.card_label.setText(
                "Нет результатов сопоставления. Загрузите полный корпус на вкладке «Загрузка»."
            )
        self.candidates.setRowCount(0)

    def refresh(self) -> None:
        """Обновить UI из AppState (после загрузки/пересчёта)."""
        self.tau_spin.blockSignals(True)
        self.tau_spin.setValue(self.state.tau)
        self.tau_spin.blockSignals(False)

        corpus_key = self._current_corpus_key()
        if corpus_key != self._corpus_key:
            self._corpus_key = corpus_key
            self._current_vu = None
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
            self.candidates.setRowCount(0)
            self.card_label.setText("Выберите уязвимость…")

        self._rebuild_index()
        self._color_scale = scale_from_result(self.state.pipeline_result, self.state.tau)
        score_header = self.candidates.horizontalHeaderItem(2)
        if score_header is not None:
            score_header.setToolTip(self._color_scale.tooltip())
        self._populate_vu_table()
        self._update_counters()
        has = self.state.has_results()
        self._set_actions_enabled(has)
        if not has:
            self._current_vu = None
            self.card_label.setText(
                "Нет результатов сопоставления. Загрузите полный корпус на вкладке «Загрузка»."
            )
            self.candidates.setRowCount(0)
            return

        self._bind_selected_vu()

    def _rebuild_index(self) -> None:
        self._matches_by_vu = defaultdict(list)
        result = self.state.pipeline_result
        if not result:
            return
        for match in result.get("matches_vu_th") or []:
            self._matches_by_vu[match.source_id].append(match)
        for vu_id, rows in self._matches_by_vu.items():
            rows.sort(key=lambda m: m.score, reverse=True)
            for m in rows:
                key = (m.source_id, m.target_id)
                self.state.match_statuses.setdefault(key, "pending")

    def _set_actions_enabled(self, enabled: bool) -> None:
        busy_ok = enabled and self._worker is None
        # Пересчёт с новым τ — функция администратора (п. Ada 11.12).
        can_tau = busy_ok and self.state.is_admin()
        self.recalc_btn.setEnabled(can_tau)
        self.save_btn.setEnabled(enabled)
        self.confirm_sel_btn.setEnabled(enabled)
        self.reject_sel_btn.setEnabled(enabled)
        self.confirm_all_btn.setEnabled(enabled)
        self.tau_spin.setEnabled(can_tau)
        if not self.state.is_admin():
            self.tau_spin.setToolTip(
                "Настройка τ доступна учётке администратора "
                "(или совмещённой роли admin+specialist)."
            )

    def _populate_vu_table(self) -> None:
        search = self.search_edit.text().strip().lower()
        vulns = list((self.state.corpus or {}).get("vulnerabilities") or [])
        # Показать VU из корпуса; если результатов нет — пусто.
        if not self.state.has_results():
            vulns = []

        rows: list[tuple[str, str, int]] = []
        for v in vulns:
            vu_id = str(v.get("id") or "")
            if not vu_id:
                continue
            name = str(v.get("name") or "")
            catalog = bdu_vulnerability_names().get(vu_id, "")
            hay = f"{vu_id} {name} {catalog}".lower()
            if search and search not in hay:
                continue
            n_cand = len(self._matches_by_vu.get(vu_id, []))
            rows.append((vu_id, name, n_cand))

        self.vu_table.blockSignals(True)
        self.vu_table.setRowCount(len(rows))
        for i, (vu_id, _name, n_cand) in enumerate(rows):
            id_item = QTableWidgetItem(vu_id)
            id_item.setData(Qt.ItemDataRole.UserRole, vu_id)
            cnt_item = QTableWidgetItem(str(n_cand))
            cnt_item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter | Qt.AlignmentFlag.AlignVCenter
            )
            self.vu_table.setItem(i, 0, id_item)
            self.vu_table.setItem(i, 1, cnt_item)
        self.vu_table.blockSignals(False)

    def _filter_vu_list(self, _text: str = "") -> None:
        prev = self._current_vu
        self._populate_vu_table()
        table_ids = self._vu_ids_in_table()
        if prev and prev in table_ids:
            self._select_vu_in_table(prev)
            self._show_vu(prev)
            return
        self._bind_selected_vu()

    def _select_vu_in_table(self, vu_id: str) -> None:
        for row in range(self.vu_table.rowCount()):
            item = self.vu_table.item(row, 0)
            if item and item.data(Qt.ItemDataRole.UserRole) == vu_id:
                self.vu_table.selectRow(row)
                return

    def _on_vu_selected(self) -> None:
        items = self.vu_table.selectedItems()
        if not items:
            return
        row = items[0].row()
        id_item = self.vu_table.item(row, 0)
        if not id_item:
            return
        vu_id = id_item.data(Qt.ItemDataRole.UserRole) or id_item.text()
        self._show_vu(str(vu_id))

    def _show_vu(self, vu_id: str) -> None:
        self._current_vu = vu_id
        entity = self.state.vulnerability_by_id().get(vu_id)
        catalog = bdu_vulnerability_names().get(vu_id)
        self.card_label.setText(
            f"{vu_id}\n\n{_entity_text(entity, title=catalog)}"
        )
        self._populate_candidates(vu_id)

    def _populate_candidates(self, vu_id: str) -> None:
        threats = self.state.threat_by_id()
        matches = self._matches_by_vu.get(vu_id, [])
        self.candidates.setRowCount(len(matches))

        for row, match in enumerate(matches):
            th_id = match.target_id
            th = threats.get(th_id) or {}
            th_name = str(th.get("name") or "")
            score = float(match.score)
            key = (vu_id, th_id)
            status = self.state.match_statuses.get(key, "pending")

            id_item = QTableWidgetItem(th_id)
            id_item.setData(Qt.ItemDataRole.UserRole, th_id)
            name_item = QTableWidgetItem(th_name)
            name_item.setToolTip(th_name)
            name_item.setTextAlignment(
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
            )
            score_item = QTableWidgetItem(f"{score:.4f}")
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            apply_score_item_colors(score_item, self._color_scale, score)
            score_item.setToolTip(self._color_scale.tooltip())
            status_item = QTableWidgetItem(STATUS_LABELS.get(status, status))
            status_item.setData(Qt.ItemDataRole.UserRole, status)

            self.candidates.setItem(row, 0, id_item)
            self.candidates.setItem(row, 1, name_item)
            self.candidates.setItem(row, 2, score_item)
            self.candidates.setItem(row, 3, status_item)

            confirm_btn = QPushButton("Подтвердить")
            confirm_btn.clicked.connect(
                lambda _checked=False, t=th_id: self._set_pair_status(
                    vu_id, t, "confirmed"
                )
            )
            reject_btn = QPushButton("Отклонить")
            reject_btn.clicked.connect(
                lambda _checked=False, t=th_id: self._set_pair_status(
                    vu_id, t, "rejected"
                )
            )
            self.candidates.setCellWidget(row, 4, confirm_btn)
            self.candidates.setCellWidget(row, 5, reject_btn)

        self.candidates.resizeColumnsToContents()
        self.candidates.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self._resize_candidate_rows()

    def _resize_candidate_rows(self, *_args: object) -> None:
        if self.candidates.columnCount() < 2:
            return
        for row in range(self.candidates.rowCount()):
            item = self.candidates.item(row, 1)
            text = item.text() if item is not None else ""
            height = _wrapped_row_height(self.candidates, text, 1)
            widget = self.candidates.cellWidget(row, 4)
            if widget is not None:
                height = max(height, widget.sizeHint().height() + 4)
            self.candidates.setRowHeight(row, height)

    def _pair_in_current_matches(self, vu_id: str, th_id: str) -> bool:
        return any(match.target_id == th_id for match in self._matches_by_vu.get(vu_id, []))

    def _set_pair_status(self, vu_id: str, th_id: str, status: str) -> None:
        if vu_id not in self.state.vulnerability_by_id():
            QMessageBox.information(
                self,
                "Сопоставление",
                "Эта уязвимость не входит в текущий корпус. Выберите строку слева.",
            )
            self.refresh()
            return
        if not self._pair_in_current_matches(vu_id, th_id):
            QMessageBox.information(
                self,
                "Сопоставление",
                "Эта пара не входит в текущую выдачу. Выберите кандидата заново.",
            )
            self.refresh()
            return
        self.state.match_statuses[(vu_id, th_id)] = status
        self._dirty = True
        self.state.audit_event(
            f"match_{status}",
            entity_type="mapping",
            entity_id=f"{vu_id}|{th_id}",
            details={"vu": vu_id, "th": th_id, "status": status},
        )
        if self._current_vu == vu_id:
            self._populate_candidates(vu_id)
        self._update_counters()
        self.matches_changed.emit()
        self.status_message.emit(
            f"{vu_id} ↔ {th_id}: {STATUS_LABELS.get(status, status)}"
        )

    def _selected_threat_ids(self) -> list[str]:
        rows = {idx.row() for idx in self.candidates.selectedIndexes()}
        ids: list[str] = []
        for row in sorted(rows):
            item = self.candidates.item(row, 0)
            if item:
                ids.append(str(item.data(Qt.ItemDataRole.UserRole) or item.text()))
        return ids

    def _current_vu_in_corpus(self) -> bool:
        if not self._current_vu:
            return False
        return self._current_vu in self.state.vulnerability_by_id()

    def _batch_set_status(self, status: str) -> None:
        if not self._current_vu_in_corpus():
            QMessageBox.information(
                self, "Сопоставление", "Сначала выберите уязвимость слева."
            )
            return
        th_ids = self._selected_threat_ids()
        if not th_ids:
            QMessageBox.information(
                self,
                "Сопоставление",
                "Выделите одну или несколько строк кандидатов "
                "(Ctrl/Shift + клик).",
            )
            return
        for th_id in th_ids:
            if not self._pair_in_current_matches(self._current_vu, th_id):
                continue
            self.state.match_statuses[(self._current_vu, th_id)] = status
        self._dirty = True
        self.state.audit_event(
            f"match_batch_{status}",
            entity_type="mapping",
            entity_id=self._current_vu,
            details={"count": len(th_ids), "status": status},
        )
        self._populate_candidates(self._current_vu)
        self._update_counters()
        self.matches_changed.emit()
        self.status_message.emit(
            f"Пакетно: {len(th_ids)} → {STATUS_LABELS.get(status, status)}"
        )

    def _confirm_all_current(self) -> None:
        if not self._current_vu_in_corpus():
            QMessageBox.information(
                self, "Сопоставление", "Сначала выберите уязвимость слева."
            )
            return
        matches = self._matches_by_vu.get(self._current_vu, [])
        if not matches:
            QMessageBox.information(
                self, "Сопоставление", "У выбранной уязвимости нет кандидатов."
            )
            return
        for m in matches:
            self.state.match_statuses[(self._current_vu, m.target_id)] = "confirmed"
        self._dirty = True
        self.state.audit_event(
            "match_confirm_all",
            entity_type="mapping",
            entity_id=self._current_vu,
            details={"count": len(matches)},
        )
        self._populate_candidates(self._current_vu)
        self._update_counters()
        self.matches_changed.emit()
        self.status_message.emit(
            f"Подтверждены все кандидаты {self._current_vu} ({len(matches)})"
        )

    def _update_counters(self) -> None:
        counts = self.state.status_counts()
        dirty = " · *" if self._dirty else ""
        self.status_label.setText(
            f"Подтверждено: {counts['confirmed']} · "
            f"Отклонено: {counts['rejected']} · "
            f"Ожидает: {counts['pending']}{dirty}"
        )

    def _recalculate(self) -> None:
        if not self.state.has_corpus():
            QMessageBox.warning(
                self,
                "Пересчёт",
                "Нет загруженных данных. Сначала загрузите корпус.",
            )
            return
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(
                self, "Пересчёт", "Дождитесь окончания текущей операции."
            )
            return

        tau = float(self.tau_spin.value())
        if not (0.0 <= tau <= 1.0):
            QMessageBox.critical(
                self,
                "Пересчёт",
                f"Порог τ должен быть в диапазоне [0; 1], получено: {tau}",
            )
            return

        corpus = self.state.corpus
        if not corpus:
            return
        vulns = corpus.get("vulnerabilities") or []
        threats = corpus.get("threats") or []
        tactics = corpus.get("tactics") or []
        if not vulns or not threats or not tactics:
            QMessageBox.warning(
                self,
                "Пересчёт",
                "Для сопоставления нужен полный корпус VU+TH+TT.",
            )
            return

        if not self.state.is_admin():
            QMessageBox.warning(
                self,
                "Пересчёт",
                "Изменение порога τ доступно только администратору.\n"
                "Войдите под учёткой с ролью admin "
                "(демо: admin / admin) или попросите администратора.",
            )
            return

        self.state.tau = tau
        out_dir = self.state.out_dir or (
            Path(__file__).resolve().parents[1] / "out"
        )
        self.state.out_dir = out_dir
        self.state.audit_event(
            "tau_recalculate",
            entity_type="pipeline",
            details={"tau": tau, "tau_triples": self.state.requested_tau_triples()},
        )

        self.busy_label.setText("Пересчёт…")
        self._set_actions_enabled(False)
        self.status_message.emit(f"Пересчёт с τ={tau:.2f}…")

        worker = CorpusPipelineWorker(
            corpus=corpus,
            model=self.state.model,
            tau=tau,
            tau_triples=self.state.requested_tau_triples(),
            top_k=self.state.top_k,
            out_dir=out_dir,
            export=True,
            parent=self,
        )
        worker.signals.progress.connect(self._on_recalc_progress)
        worker.signals.error.connect(self._on_recalc_error)
        worker.signals.finished.connect(self._on_recalc_finished)
        worker.finished.connect(self._on_recalc_thread_finished)
        self._worker = worker
        worker.start()

    def _on_recalc_progress(self, percent: int, message: str) -> None:
        text = message or f"{percent}%"
        self.busy_label.setText(text)
        self.status_message.emit(text)

    def _on_recalc_error(self, message: str) -> None:
        self.busy_label.setText("Ошибка")
        self.status_message.emit("Ошибка пересчёта")
        QMessageBox.critical(self, "Ошибка пересчёта", message)

    def _on_recalc_finished(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        result = data.get("result")
        if result is None:
            self._on_recalc_error("Конвейер вернул пустой результат.")
            return

        old_statuses = dict(self.state.match_statuses)
        self.state.pipeline_result = result
        self.state.tau = float(data.get("tau", self.state.tau))
        if data.get("tau_triples") is not None:
            self.state.tau_triples = float(data["tau_triples"])
        self.state.model = str(data.get("model") or self.state.model)

        # Сохранить прежние статусы для пар, которые остались в выдаче.
        self.state.match_statuses.clear()
        for match in result.get("matches_vu_th") or []:
            key = (match.source_id, match.target_id)
            self.state.match_statuses[key] = old_statuses.get(key, "pending")

        self._dirty = True
        self.busy_label.setText("Готово")
        self.refresh()
        self.matches_changed.emit()
        n = len(result.get("matches_vu_th") or [])
        msg = f"Пересчёт готов: пар VU–TH={n}, τ={self.state.tau:.2f}"
        self.status_message.emit(msg)
        QMessageBox.information(self, "Пересчёт", msg)

    def _on_recalc_thread_finished(self) -> None:
        self._worker = None
        self._set_actions_enabled(self.state.has_results())
        if not self.busy_label.text().startswith("Ошибка"):
            self.busy_label.setText("")

    def _save_changes(self) -> None:
        if not self.state.has_results():
            QMessageBox.warning(
                self,
                "Сохранение",
                "Нет результатов сопоставления для сохранения.",
            )
            return

        out_dir = self.state.out_dir or (
            Path(__file__).resolve().parents[1] / "out"
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / "match_validation.json"

        threats = self.state.threat_by_id()
        result = self.state.pipeline_result or {}
        score_by_pair: dict[tuple[str, str], float] = {}
        for match in result.get("matches_vu_th") or []:
            score_by_pair[(match.source_id, match.target_id)] = float(match.score)

        pairs: list[dict[str, Any]] = []
        for (vu_id, th_id), status in sorted(self.state.match_statuses.items()):
            th = threats.get(th_id) or {}
            pairs.append(
                {
                    "vulnerability": vu_id,
                    "threat": th_id,
                    "threat_name": th.get("name") or "",
                    "score": score_by_pair.get((vu_id, th_id)),
                    "status": status,
                }
            )

        payload = {
            "saved_at_utc": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "model": self.state.model,
            "tau": self.state.tau,
            "tau_triples": self.state.tau_triples,
            "corpus_path": str(self.state.corpus_path) if self.state.corpus_path else None,
            "counts": self.state.status_counts(),
            "pairs": pairs,
        }
        try:
            path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError as exc:
            QMessageBox.critical(
                self, "Сохранение", f"Не удалось записать файл:\n{exc}"
            )
            return

        # Опциональная синхронизация в целевой контур (если адаптер задан).
        db_note = ""
        adapter = getattr(self.state, "db_adapter", None)
        if adapter is not None and adapter.is_available():
            try:
                n = adapter.sync_validation(
                    self.state.match_statuses, scores=score_by_pair
                )
                db_note = (
                    f"\nДополнительно в адаптер БД "
                    f"({adapter.backend_name}): {n} записей."
                )
            except ConnectionError as exc:
                db_note = f"\nАдаптер БД недоступен (пропущено): {exc}"

        self._dirty = False
        self._update_counters()
        self.state.audit_event(
            "validation_save",
            entity_type="file",
            entity_id=str(path),
            details=dict(self.state.status_counts()),
        )
        self.status_message.emit(f"Сохранено: {path}")
        QMessageBox.information(
            self,
            "Сохранение",
            f"Статусы валидации записаны в:\n{path}{db_note}",
        )
