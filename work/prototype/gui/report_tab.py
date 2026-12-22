"""Экран отчётов: фильтры, сводка, таблица, CSV и печать/PDF."""

from __future__ import annotations

import csv
import re
from datetime import date
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QDate, Signal
from PySide6.QtGui import QColor, QPageSize, QTextDocument
from PySide6.QtPrintSupport import QPrintDialog, QPrinter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.graph_builder import tactic_label

from .state import AppState

_TT_ID = re.compile(r"T\d+(?:\.\d+)?")


STATUS_LABELS = {
    "confirmed": "Подтверждено",
    "rejected": "Отклонено",
    "pending": "Ожидает",
}
STATUS_FILTER_MAP = {
    "Все": None,
    "Подтверждено": "confirmed",
    "Отклонено": "rejected",
    "Ожидает": "pending",
}

COLOR_HIGH = QColor(198, 239, 206)
COLOR_MID = QColor(255, 243, 176)
COLOR_LOW = QColor(220, 220, 220)

_BDU_YEAR_RE = re.compile(r"BDU:(\d{4})-", re.IGNORECASE)
REPORT_FILTER_ALL = "Все отчёты"


def _score_color(score: float, model: str = "tfidf") -> QColor:
    key = (model or "tfidf").lower().strip()
    if key in {"sbert", "sentencerubert", "rubert", "transformer"}:
        high, mid = 0.9676, 0.9660
    else:
        high, mid = 0.80, 0.60
    if score >= high:
        return COLOR_HIGH
    if score >= mid:
        return COLOR_MID
    return COLOR_LOW


def _score_class(score: float, model: str = "tfidf") -> str:
    key = (model or "tfidf").lower().strip()
    if key in {"sbert", "sentencerubert", "rubert", "transformer"}:
        high, mid = 0.9676, 0.9660
    else:
        high, mid = 0.80, 0.60
    if score >= high:
        return "hi"
    if score >= mid:
        return "mid"
    return "lo"


def _entity_year(entity: dict[str, Any] | None, entity_id: str) -> int | None:
    """Год из полей сущности или из идентификатора BDU:YYYY-…"""
    if entity:
        for key in ("year", "date", "published", "discovered", "created"):
            raw = entity.get(key)
            if raw is None or raw == "":
                continue
            text = str(raw)
            m = re.search(r"(19|20)\d{2}", text)
            if m:
                return int(m.group(0))
    m = _BDU_YEAR_RE.match(entity_id)
    if m:
        return int(m.group(1))
    return None


def _entity_object(entity: dict[str, Any] | None, default: str) -> str:
    if not entity:
        return default
    for key in ("object", "asset", "scope", "facility"):
        val = entity.get(key)
        if val:
            return str(val).strip()
    return default


def _qdate(d: date) -> QDate:
    return QDate(d.year, d.month, d.day)


class ReportTab(QWidget):
    """Вкладка отчётов по результатам сопоставления и экспертной валидации."""

    status_message = Signal(str)

    def __init__(self, state: AppState, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.state = state
        self._rows: list[dict[str, Any]] = []
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)

        filters = QGroupBox("Фильтры")
        form = QFormLayout(filters)

        period_row = QHBoxLayout()
        self.period_enabled = QCheckBox("Учитывать период")
        self.period_enabled.setToolTip(
            "Фильтр по году уязвимости (поле date/year или год из ID BDU:YYYY-…)"
        )
        self.period_enabled.toggled.connect(self._on_period_toggled)
        period_row.addWidget(self.period_enabled)
        period_row.addWidget(QLabel("с"))
        self.date_from = QDateEdit()
        self.date_from.setCalendarPopup(True)
        self.date_from.setDisplayFormat("dd.MM.yyyy")
        self.date_from.setDate(QDate(2015, 1, 1))
        self.date_from.setEnabled(False)
        period_row.addWidget(self.date_from)
        period_row.addWidget(QLabel("по"))
        self.date_to = QDateEdit()
        self.date_to.setCalendarPopup(True)
        self.date_to.setDisplayFormat("dd.MM.yyyy")
        self.date_to.setDate(QDate.currentDate())
        self.date_to.setEnabled(False)
        period_row.addWidget(self.date_to)
        period_row.addStretch(1)
        form.addRow("Период VU:", period_row)

        self.status_filter = QComboBox()
        self.status_filter.addItems(list(STATUS_FILTER_MAP.keys()))
        form.addRow("Статус:", self.status_filter)

        self.object_filter = QComboBox()
        self.object_filter.addItem("Все объекты")
        form.addRow("Объект:", self.object_filter)

        # S6: фильтры по выгрузке ScanOVAL (report_id / дата скана).
        self.report_id_filter = QComboBox()
        self.report_id_filter.addItem(REPORT_FILTER_ALL)
        self.report_id_filter.setToolTip(
            "№ отчёта ScanOVAL (report_id) из meta корпуса / полей VU"
        )
        form.addRow("№ отчёта:", self.report_id_filter)

        scan_row = QHBoxLayout()
        self.scan_period_enabled = QCheckBox("Учитывать дату скана")
        self.scan_period_enabled.setToolTip(
            "Фильтр по дате сканирования / формирования отчёта ScanOVAL"
        )
        self.scan_period_enabled.toggled.connect(self._on_scan_period_toggled)
        scan_row.addWidget(self.scan_period_enabled)
        scan_row.addWidget(QLabel("с"))
        self.scan_date_from = QDateEdit()
        self.scan_date_from.setCalendarPopup(True)
        self.scan_date_from.setDisplayFormat("dd.MM.yyyy")
        self.scan_date_from.setDate(QDate(2015, 1, 1))
        self.scan_date_from.setEnabled(False)
        scan_row.addWidget(self.scan_date_from)
        scan_row.addWidget(QLabel("по"))
        self.scan_date_to = QDateEdit()
        self.scan_date_to.setCalendarPopup(True)
        self.scan_date_to.setDisplayFormat("dd.MM.yyyy")
        self.scan_date_to.setDate(QDate.currentDate())
        self.scan_date_to.setEnabled(False)
        scan_row.addWidget(self.scan_date_to)
        scan_row.addStretch(1)
        form.addRow("Дата скана:", scan_row)

        apply_row = QHBoxLayout()
        self.apply_btn = QPushButton("Применить")
        self.apply_btn.clicked.connect(self._apply_filters)
        apply_row.addWidget(self.apply_btn)
        apply_row.addStretch(1)
        form.addRow("", apply_row)

        root.addWidget(filters)

        self.scan_meta_label = QLabel("")
        self.scan_meta_label.setWordWrap(True)
        self.scan_meta_label.setStyleSheet("color: #444;")
        root.addWidget(self.scan_meta_label)

        self.summary = QLabel(self._empty_summary())
        self.summary.setWordWrap(True)
        root.addWidget(self.summary)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["VU", "Название VU", "TH", "Сходство", "Статус", "TT"]
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch
        )
        root.addWidget(self.table)

        actions = QHBoxLayout()
        self.export_csv_btn = QPushButton("Экспорт в CSV")
        self.export_csv_btn.clicked.connect(self._export_csv)
        self.print_pdf_btn = QPushButton("Печать / PDF")
        self.print_pdf_btn.clicked.connect(self._print_or_pdf)
        actions.addWidget(self.export_csv_btn)
        actions.addWidget(self.print_pdf_btn)
        actions.addStretch(1)
        root.addLayout(actions)

        self.status_filter.currentIndexChanged.connect(self._apply_filters)
        self.object_filter.currentIndexChanged.connect(self._apply_filters)
        self.report_id_filter.currentIndexChanged.connect(self._apply_filters)
        self.date_from.dateChanged.connect(self._on_date_changed)
        self.date_to.dateChanged.connect(self._on_date_changed)
        self.scan_date_from.dateChanged.connect(self._on_scan_date_changed)
        self.scan_date_to.dateChanged.connect(self._on_scan_date_changed)

    def _empty_summary(self) -> str:
        return (
            "Сводка: уязвимостей — 0 · подтверждённых пар — 0 · "
            "уникальных угроз — 0 · тактик/техник — 0"
        )

    def _on_period_toggled(self, checked: bool) -> None:
        self.date_from.setEnabled(checked)
        self.date_to.setEnabled(checked)
        self._apply_filters()

    def _on_date_changed(self, _date: QDate) -> None:
        if self.period_enabled.isChecked():
            self._apply_filters()

    def _on_scan_period_toggled(self, checked: bool) -> None:
        self.scan_date_from.setEnabled(checked)
        self.scan_date_to.setEnabled(checked)
        self._apply_filters()

    def _on_scan_date_changed(self, _date: QDate) -> None:
        if self.scan_period_enabled.isChecked():
            self._apply_filters()

    def refresh(self) -> None:
        """Обновить список объектов / report_id и таблицу из AppState."""
        self._rebuild_object_filter()
        self._rebuild_report_id_filter()
        self._sync_scan_date_defaults()
        self._update_scan_meta_label()
        self._apply_filters()

    def _default_object(self) -> str:
        meta = self.state.corpus_meta()
        return str(meta.get("object") or "").strip() or "—"

    def _rebuild_object_filter(self) -> None:
        current = self.object_filter.currentText()
        objects: set[str] = set()
        default = self._default_object()
        if default and default != "—":
            objects.add(default)
        for v in (self.state.corpus or {}).get("vulnerabilities") or []:
            obj = _entity_object(v, default)
            if obj and obj != "—":
                objects.add(obj)

        self.object_filter.blockSignals(True)
        self.object_filter.clear()
        self.object_filter.addItem("Все объекты")
        for name in sorted(objects):
            self.object_filter.addItem(name)
        idx = self.object_filter.findText(current)
        self.object_filter.setCurrentIndex(idx if idx >= 0 else 0)
        self.object_filter.blockSignals(False)

    def _rebuild_report_id_filter(self) -> None:
        current = self.report_id_filter.currentText()
        report_ids = self.state.available_report_ids()
        has_scan = self.state.has_scan_meta() or bool(report_ids)

        self.report_id_filter.blockSignals(True)
        self.report_id_filter.clear()
        self.report_id_filter.addItem(REPORT_FILTER_ALL)
        for rid in report_ids:
            self.report_id_filter.addItem(rid)
        idx = self.report_id_filter.findText(current)
        self.report_id_filter.setCurrentIndex(idx if idx >= 0 else 0)
        self.report_id_filter.setEnabled(has_scan)
        self.report_id_filter.blockSignals(False)

        self.scan_period_enabled.setEnabled(has_scan)
        if not has_scan:
            self.scan_period_enabled.blockSignals(True)
            self.scan_period_enabled.setChecked(False)
            self.scan_period_enabled.blockSignals(False)
            self.scan_date_from.setEnabled(False)
            self.scan_date_to.setEnabled(False)

    def _sync_scan_date_defaults(self) -> None:
        """Подставить диапазон дат скана из meta / VU, если есть."""
        dates = self.state.available_scan_dates()
        if not dates:
            return
        # Не затирать ручной выбор, если фильтр уже включён.
        if self.scan_period_enabled.isChecked():
            return
        self.scan_date_from.blockSignals(True)
        self.scan_date_to.blockSignals(True)
        self.scan_date_from.setDate(_qdate(dates[0]))
        self.scan_date_to.setDate(_qdate(dates[-1]))
        self.scan_date_from.blockSignals(False)
        self.scan_date_to.blockSignals(False)

    def _update_scan_meta_label(self) -> None:
        sm = self.state.scan_meta()
        if not self.state.has_scan_meta():
            self.scan_meta_label.setText("")
            self.scan_meta_label.setVisible(False)
            return
        bits = []
        if sm.get("report_id"):
            bits.append(f"отчёт={sm['report_id']}")
        if sm.get("scan_id"):
            bits.append(f"скан={sm['scan_id']}")
        if sm.get("scan_window"):
            bits.append(f"окно={sm['scan_window']}")
        elif sm.get("scan_date"):
            bits.append(f"дата скана={sm['scan_date']}")
        if sm.get("report_formed_at"):
            bits.append(f"сформирован={sm['report_formed_at']}")
        if sm.get("profile"):
            bits.append(f"профиль={sm['profile']}")
        self.scan_meta_label.setText("Выгрузка ScanOVAL: " + " · ".join(bits))
        self.scan_meta_label.setVisible(True)

    def _tt_by_pair(self) -> dict[tuple[str, str], list[str]]:
        mapping: dict[tuple[str, str], list[str]] = {}
        result = self.state.pipeline_result or {}
        for triple in result.get("triples") or []:
            key = (triple.vulnerability, triple.threat)
            mapping.setdefault(key, [])
            label = tactic_label(triple)
            if label not in mapping[key]:
                mapping[key].append(label)
        for key in mapping:
            mapping[key].sort()
        return mapping

    def _collect_rows(self) -> list[dict[str, Any]]:
        if not self.state.has_results():
            return []

        vulns = self.state.vulnerability_by_id()
        threats = self.state.threat_by_id()
        tt_map = self._tt_by_pair()
        default_obj = self._default_object()
        result = self.state.pipeline_result or {}

        status_key = STATUS_FILTER_MAP.get(self.status_filter.currentText())
        object_sel = self.object_filter.currentText()
        report_sel = self.report_id_filter.currentText()
        use_period = self.period_enabled.isChecked()
        year_from = self.date_from.date().year()
        year_to = self.date_to.date().year()
        if use_period and year_from > year_to:
            year_from, year_to = year_to, year_from

        use_scan_period = self.scan_period_enabled.isChecked()
        scan_from = self.scan_date_from.date().toPython()
        scan_to = self.scan_date_to.date().toPython()
        if use_scan_period and scan_from > scan_to:
            scan_from, scan_to = scan_to, scan_from

        rows: list[dict[str, Any]] = []
        for match in result.get("matches_vu_th") or []:
            vu_id = match.source_id
            th_id = match.target_id
            key = (vu_id, th_id)
            status = self.state.match_statuses.get(key, "pending")
            if status_key is not None and status != status_key:
                continue

            vu = vulns.get(vu_id)
            obj = _entity_object(vu, default_obj)
            if object_sel != "Все объекты" and obj != object_sel:
                continue

            if use_period:
                year = _entity_year(vu, vu_id)
                if year is None or year < year_from or year > year_to:
                    continue

            scan_ctx = self.state.vu_scan_context(vu)
            if report_sel != REPORT_FILTER_ALL:
                if scan_ctx.get("report_id") != report_sel:
                    continue

            if use_scan_period:
                scan_date = scan_ctx.get("scan_date")
                if scan_date is None or scan_date < scan_from or scan_date > scan_to:
                    continue

            th = threats.get(th_id) or {}
            rows.append(
                {
                    "vu_id": vu_id,
                    "vu_name": str((vu or {}).get("name") or ""),
                    "th_id": th_id,
                    "th_name": str(th.get("name") or ""),
                    "score": float(match.score),
                    "status": status,
                    "status_label": STATUS_LABELS.get(status, status),
                    "tt": ", ".join(tt_map.get(key, [])),
                    "object": obj,
                    "year": _entity_year(vu, vu_id),
                    "report_id": scan_ctx.get("report_id"),
                    "scan_id": scan_ctx.get("scan_id"),
                    "scan_date": (
                        scan_ctx["scan_date"].isoformat()
                        if scan_ctx.get("scan_date")
                        else None
                    ),
                }
            )

        rows.sort(key=lambda r: (-r["score"], r["vu_id"], r["th_id"]))
        return rows

    def _apply_filters(self) -> None:
        if self.period_enabled.isChecked():
            d0 = self.date_from.date()
            d1 = self.date_to.date()
            if d0 > d1:
                QMessageBox.warning(
                    self,
                    "Фильтры",
                    "Дата «с» не может быть позже даты «по» (период VU).",
                )
                return

        if self.scan_period_enabled.isChecked():
            s0 = self.scan_date_from.date()
            s1 = self.scan_date_to.date()
            if s0 > s1:
                QMessageBox.warning(
                    self,
                    "Фильтры",
                    "Дата «с» не может быть позже даты «по» (дата скана).",
                )
                return

        self._rows = self._collect_rows()
        self._fill_table(self._rows)
        self._update_summary(self._rows)
        has = bool(self._rows) or self.state.has_results()
        self.export_csv_btn.setEnabled(bool(self._rows))
        self.print_pdf_btn.setEnabled(bool(self._rows))
        if not self.state.has_results():
            self.summary.setText(
                self._empty_summary()
                + "\nНет результатов сопоставления. Загрузите корпус на вкладке «Загрузка»."
            )
            self.export_csv_btn.setEnabled(False)
            self.print_pdf_btn.setEnabled(False)
        elif not self._rows and has:
            self.status_message.emit("Отчёт: нет строк по текущим фильтрам")
        else:
            self.status_message.emit(f"Отчёт: строк {len(self._rows)}")

    def _fill_table(self, rows: list[dict[str, Any]]) -> None:
        self.table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            items = [
                QTableWidgetItem(row["vu_id"]),
                QTableWidgetItem(row["vu_name"]),
                QTableWidgetItem(row["th_id"]),
                QTableWidgetItem(f"{row['score']:.4f}"),
                QTableWidgetItem(row["status_label"]),
                QTableWidgetItem(row["tt"] or "—"),
            ]
            items[3].setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            items[3].setBackground(_score_color(row["score"], self.state.model))
            for col, item in enumerate(items):
                self.table.setItem(i, col, item)

    def _update_summary(self, rows: list[dict[str, Any]]) -> None:
        vu_ids = {r["vu_id"] for r in rows}
        th_ids = {r["th_id"] for r in rows}
        confirmed = sum(1 for r in rows if r["status"] == "confirmed")
        tt_ids: set[str] = set()
        for r in rows:
            tt_ids.update(_TT_ID.findall(r["tt"] or ""))
        self.summary.setText(
            f"Сводка: уязвимостей — {len(vu_ids)} · "
            f"подтверждённых пар — {confirmed} · "
            f"уникальных угроз — {len(th_ids)} · "
            f"тактик/техник — {len(tt_ids)} "
            f"(строк в таблице: {len(rows)})"
        )

    def _export_csv(self) -> None:
        if not self._rows:
            QMessageBox.information(
                self,
                "Экспорт CSV",
                "Нет данных для экспорта. Измените фильтры или выполните сопоставление.",
            )
            return

        out_dir = self.state.out_dir or (
            Path(__file__).resolve().parents[1] / "out"
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        default_path = str(out_dir / "report_matches.csv")
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт отчёта в CSV",
            default_path,
            "CSV (*.csv)",
        )
        if not path:
            return

        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(
                    [
                        "vu_id",
                        "vu_name",
                        "th_id",
                        "th_name",
                        "score",
                        "status",
                        "tt",
                        "object",
                        "year",
                        "report_id",
                        "scan_id",
                        "scan_date",
                        "model",
                        "tau",
                    ]
                )
                for r in self._rows:
                    writer.writerow(
                        [
                            r["vu_id"],
                            r["vu_name"],
                            r["th_id"],
                            r["th_name"],
                            f"{r['score']:.6f}",
                            r["status"],
                            r["tt"],
                            r["object"],
                            r["year"] if r["year"] is not None else "",
                            r.get("report_id") or "",
                            r.get("scan_id") or "",
                            r.get("scan_date") or "",
                            self.state.model,
                            f"{self.state.tau:.2f}",
                        ]
                    )
        except OSError as exc:
            QMessageBox.critical(
                self, "Экспорт CSV", f"Не удалось записать файл:\n{exc}"
            )
            return

        self.status_message.emit(f"CSV сохранён: {path}")
        QMessageBox.information(
            self, "Экспорт CSV", f"Отчёт записан в:\n{path}"
        )

    def _build_html(self, rows: list[dict[str, Any]]) -> str:
        meta_obj = self._default_object()
        today = date.today().isoformat()
        sm = self.state.scan_meta()
        scan_bits = []
        if sm.get("report_id"):
            scan_bits.append(f"report_id={sm['report_id']}")
        if sm.get("scan_id"):
            scan_bits.append(f"scan_id={sm['scan_id']}")
        if sm.get("scan_window"):
            scan_bits.append(f"окно={sm['scan_window']}")
        elif sm.get("scan_date"):
            scan_bits.append(f"дата скана={sm['scan_date']}")
        scan_line = (
            f"Выгрузка ScanOVAL: {' · '.join(scan_bits)}<br>"
            if scan_bits
            else ""
        )
        report_filter = self.report_id_filter.currentText()
        lines = [
            "<html><head><meta charset='utf-8'>",
            "<style>"
            "body{font-family:sans-serif;font-size:10pt;}"
            "h1{font-size:14pt;}"
            "table{border-collapse:collapse;width:100%;}"
            "th,td{border:1px solid #444;padding:4px 6px;}"
            "th{background:#eee;}"
            ".hi{background:#c6efce;}"
            ".mid{background:#fff3b0;}"
            ".lo{background:#dcdcdc;}"
            "</style></head><body>",
            "<h1>Отчёт сопоставления VU–TT–TH</h1>",
            f"<p>Дата: {today}<br>"
            f"Объект (корпус): {meta_obj}<br>"
            f"{scan_line}"
            f"Модель: {self.state.model} · τ={self.state.tau:.2f}<br>"
            f"Фильтр статуса: {self.status_filter.currentText()} · "
            f"объект: {self.object_filter.currentText()} · "
            f"№ отчёта: {report_filter}</p>",
            f"<p>{self.summary.text()}</p>",
            "<table><thead><tr>"
            "<th>VU</th><th>Название</th><th>TH</th>"
            "<th>Сходство</th><th>Статус</th><th>TT</th>"
            "</tr></thead><tbody>",
        ]
        for r in rows:
            cls = _score_class(r["score"], self.state.model)
            lines.append(
                "<tr>"
                f"<td>{r['vu_id']}</td>"
                f"<td>{r['vu_name']}</td>"
                f"<td>{r['th_id']}</td>"
                f"<td class='{cls}'>{r['score']:.4f}</td>"
                f"<td>{r['status_label']}</td>"
                f"<td>{r['tt'] or '—'}</td>"
                "</tr>"
            )
        lines.append("</tbody></table></body></html>")
        return "\n".join(lines)

    def _print_or_pdf(self) -> None:
        if not self._rows:
            QMessageBox.information(
                self,
                "Печать / PDF",
                "Нет данных для печати. Измените фильтры или выполните сопоставление.",
            )
            return

        choice = QMessageBox.question(
            self,
            "Печать / PDF",
            "Сохранить отчёт в PDF-файл?\n"
            "«Нет» — открыть диалог печати.",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if choice == QMessageBox.StandardButton.Cancel:
            return

        doc = QTextDocument()
        doc.setHtml(self._build_html(self._rows))

        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        printer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))

        if choice == QMessageBox.StandardButton.Yes:
            out_dir = self.state.out_dir or (
                Path(__file__).resolve().parents[1] / "out"
            )
            out_dir.mkdir(parents=True, exist_ok=True)
            default_path = str(out_dir / "report_matches.pdf")
            path, _ = QFileDialog.getSaveFileName(
                self,
                "Сохранить отчёт в PDF",
                default_path,
                "PDF (*.pdf)",
            )
            if not path:
                return
            if not path.lower().endswith(".pdf"):
                path += ".pdf"
            printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
            printer.setOutputFileName(path)
            doc.print_(printer)
            self.status_message.emit(f"PDF сохранён: {path}")
            QMessageBox.information(
                self, "Печать / PDF", f"PDF записан в:\n{path}"
            )
            return

        dialog = QPrintDialog(printer, self)
        dialog.setWindowTitle("Печать отчёта")
        if dialog.exec() == QPrintDialog.DialogCode.Accepted:
            doc.print_(printer)
            self.status_message.emit("Отчёт отправлен на печать")
