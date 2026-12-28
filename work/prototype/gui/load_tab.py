"""Экран загрузки данных: файл → модель → фоновый конвейер."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from src.vectorize import transformer_unavailable_message, transformer_weights_notice

from .state import AppState
from .workers import PartialLoadWorker, PipelineWorker


MODEL_LABELS = ("TF-IDF", "ruBERT", "SBERT")
MODEL_KEYS = {"TF-IDF": "tfidf", "ruBERT": "rubert", "SBERT": "sbert"}

TYPE_CORPUS = 0
TYPE_VU = 1
TYPE_TH = 2
TYPE_TT = 3

# Уровни риска ScanOVAL: (подпись UI, канон для parse_risk_filter).
_SCANOVAL_RISKS = (
    ("Критический", "Критический"),
    ("Высокий", "Высокий"),
    ("Средний", "Средний"),
    ("Низкий", "Низкий"),
)


class LoadTab(QWidget):
    """Вкладка загрузки: выбор файла/модели и запуск PipelineWorker."""

    pipeline_finished = Signal()
    status_message = Signal(str)

    def __init__(self, state: AppState, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.state = state
        self._worker: PipelineWorker | PartialLoadWorker | None = None
        self._error_count = 0
        self._reverting_model = False
        self._weights_notice_shown: set[str] = set()
        self._build_ui()
        self._sync_counters()
        self._update_scanoval_filters_enabled()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)

        box = QGroupBox("Загрузка корпуса")
        form = QFormLayout(box)

        path_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText(self._path_placeholder())
        self.path_edit.setReadOnly(True)
        self.browse_btn = QPushButton("Обзор…")
        self.browse_btn.clicked.connect(self._browse)
        path_row.addWidget(self.path_edit)
        path_row.addWidget(self.browse_btn)
        form.addRow("Файл:", path_row)

        self.type_combo = QComboBox()
        self.type_combo.addItems(
            [
                "Корпус (VU+TH+TT)",
                "Уязвимости (VU)",
                "Угрозы (TH)",
                "Тактики/техники (TT)",
            ]
        )
        self.type_combo.setToolTip(self._type_tooltip())
        self.type_combo.currentIndexChanged.connect(
            self._update_scanoval_filters_enabled
        )
        form.addRow("Тип выгрузки:", self.type_combo)

        self.model_combo = QComboBox()
        self.model_combo.addItems(list(MODEL_LABELS))
        self.model_combo.currentIndexChanged.connect(self._on_model_changed)
        form.addRow("Модель:", self.model_combo)

        btn_row = QHBoxLayout()
        self.demo_btn = QPushButton("Демо-корпус")
        self.demo_btn.setToolTip("Подставить data/sample_corpus.json")
        self.demo_btn.clicked.connect(self._use_demo)
        self.load_btn = QPushButton("Загрузить")
        self.load_btn.clicked.connect(self._start_load)
        self.load_btn.setEnabled(False)
        btn_row.addWidget(self.demo_btn)
        btn_row.addWidget(self.load_btn)
        btn_row.addStretch(1)
        form.addRow("", btn_row)

        root.addWidget(box)

        # S5: фильтры/лимиты для больших HTML ScanOVAL (~3k VU).
        self.scanoval_box = QGroupBox("Фильтры ScanOVAL (HTML → корпус)")
        scan_form = QFormLayout(self.scanoval_box)

        risk_row = QHBoxLayout()
        self.risk_checks: dict[str, QCheckBox] = {}
        for label, canon in _SCANOVAL_RISKS:
            cb = QCheckBox(label)
            # По умолчанию — критический + высокий (как CLI-пример корпуса).
            cb.setChecked(canon in ("Критический", "Высокий"))
            self.risk_checks[canon] = cb
            risk_row.addWidget(cb)
        risk_row.addStretch(1)
        scan_form.addRow("Уровень риска:", risk_row)

        self.limit_spin = QSpinBox()
        self.limit_spin.setRange(0, 100_000)
        self.limit_spin.setValue(0)
        self.limit_spin.setSpecialValueText("без лимита")
        self.limit_spin.setToolTip(
            "Top-N после фильтра: сначала более высокий риск. "
            "0 = без ограничения."
        )
        scan_form.addRow("Top-N уязвимостей:", self.limit_spin)

        self.dedup_check = QCheckBox("Только уникальные BDU")
        self.dedup_check.setChecked(True)
        self.dedup_check.setToolTip(
            "Склеивать дубли одного BDU:YYYY-NNNNN (разные CPE/пути)."
        )
        scan_form.addRow("", self.dedup_check)

        self.enrich_check = QCheckBox("Обогатить описания из БДУ (vulxml)")
        self.enrich_check.setChecked(False)
        self.enrich_check.setToolTip(
            "Опционально и медленнее: короткие тексты HTML → vulxml/vullist. "
            "Нужен локальный input/bdu/vulxml.xml.gz."
        )
        scan_form.addRow("", self.enrich_check)

        scan_hint = QLabel(
            "Для отчётов ~15 МБ задайте риск и/или Top-N, чтобы не грузить "
            "все ~3 тыс. записей без отбора. Прогресс разбора — ниже."
        )
        scan_hint.setWordWrap(True)
        scan_hint.setStyleSheet("color: #666;")
        scan_form.addRow(scan_hint)

        root.addWidget(self.scanoval_box)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        root.addWidget(self.progress)

        self.progress_label = QLabel("")
        self.progress_label.setStyleSheet("color: #555;")
        root.addWidget(self.progress_label)

        self.counters = QLabel("Обработано: 0 · Ошибок: 0")
        root.addWidget(self.counters)

        self.hint_label = QLabel(self._role_hint_text())
        self.hint_label.setWordWrap(True)
        self.hint_label.setStyleSheet("color: #666;")
        root.addWidget(self.hint_label)
        root.addStretch(1)

        default = Path(__file__).resolve().parents[1] / "data" / "sample_corpus.json"
        if default.is_file():
            self.path_edit.setText(str(default))
            self.load_btn.setEnabled(True)

    def _data_dir(self) -> Path:
        return Path(__file__).resolve().parents[1] / "data"

    def _path_placeholder(self) -> str:
        if self.state.is_admin():
            return (
                "JSON / CSV / HTML ScanOVAL / OVAL XML / vulxml(.gz) / vullist…"
            )
        return "Готовый JSON-корпус или HTML ScanOVAL…"

    def _type_tooltip(self) -> str:
        if self.state.is_admin():
            return (
                "HTML ScanOVAL с типом «Корпус» собирает VU+TH+TT "
                "(thrlist + tactics) и запускает сопоставление. "
                "Тип «Уязвимости» — только список VU. "
                "OVAL XML и vulxml — «Уязвимости»; тип «Корпус» + XML / "
                "частичный CSV·JSON VU тоже собирает VU+TH+TT."
            )
        return (
            "Специалист: готовый JSON-корпус или HTML ScanOVAL "
            "(тип «Корпус»: отчёт + угрозы + тактики и сопоставление). "
            "Тип «Уязвимости» оставляет только список VU. "
            "Сборка из vulxml/xlsx/CSV — у администратора."
        )

    def _role_hint_text(self) -> str:
        if self.state.is_admin():
            return (
                "Полный цикл: JSON-корпус VU+TH+TT, HTML ScanOVAL "
                "(тип «Корпус»: отчёт + thrlist + tactics) или тип «Корпус» "
                "+ vulxml/OVAL. Фильтры риска и Top-N — лимит VU из HTML. "
                "Тип «Уязвимости» для HTML — только список VU, без графа. "
                "CLI: python -m src.import_scanoval --html отчёт.html --corpus."
            )
        return (
            "Роль специалиста: загрузите готовый JSON-корпус или HTML-отчёт "
            "ScanOVAL (тип «Корпус») — соберутся уязвимости, угрозы и тактики, "
            "затем сопоставление и граф. Тип «Уязвимости» — только список VU. "
            "Сборка из vulxml, OVAL и сырых Excel БДУ — администратор."
        )

    def _is_raw_bdu_or_assembly_source(self, path: Path) -> bool:
        """Сырые дампы БДУ / OVAL / Excel и частичный CSV → сборка корпуса."""
        if self._is_vulxml_path(path) or self._is_oval_path(path):
            return True
        if self._is_vullist_path(path):
            return True
        if path.suffix.lower() in {".xlsx", ".xlsm"} and "thr" in path.name.lower():
            return True
        if path.suffix.lower() == ".csv":
            return True
        return False

    def _sync_counters(self) -> None:
        self.counters.setText(
            f"Обработано: {self.state.processed_count} · Ошибок: {self._error_count}"
        )

    def _scanoval_filters_applicable(self) -> bool:
        """Фильтры/лимиты: HTML ScanOVAL, OVAL, тип VU, либо vulxml/vullist."""
        raw = self.path_edit.text().strip()
        if raw:
            path = Path(raw)
            if self._is_html_path(path):
                return True
            if self._is_oval_path(path):
                return True
            if self._is_vulxml_path(path) or self._is_vullist_path(path):
                return True
        return self.type_combo.currentIndex() == TYPE_VU

    def _update_scanoval_filters_enabled(self) -> None:
        enabled = self._scanoval_filters_applicable()
        self.scanoval_box.setEnabled(enabled)

    def _set_busy(self, busy: bool) -> None:
        self.browse_btn.setEnabled(not busy)
        self.demo_btn.setEnabled(not busy)
        self.type_combo.setEnabled(not busy)
        # Смена модели векторизации — параметр администратора.
        self.model_combo.setEnabled(not busy and self.state.is_admin())
        if not self.state.is_admin():
            self.model_combo.setToolTip(
                "Смена модели доступна учётке администратора; "
                "специалист работает с текущей (по умолчанию TF-IDF)."
            )
        self.load_btn.setEnabled(not busy and bool(self.path_edit.text().strip()))
        if busy:
            self.scanoval_box.setEnabled(False)
        else:
            self._update_scanoval_filters_enabled()

    def _scanoval_options(self) -> dict:
        """Параметры S5 для PartialLoadWorker (HTML ScanOVAL)."""
        selected = [
            canon for canon, cb in self.risk_checks.items() if cb.isChecked()
        ]
        # Ничего не отмечено → без фильтра риска (все уровни).
        risk_filter = selected if selected else None
        limit_val = self.limit_spin.value()
        return {
            "risk_filter": risk_filter,
            "limit": limit_val if limit_val > 0 else None,
            "dedup": self.dedup_check.isChecked(),
            "enrich_bdu": self.enrich_check.isChecked(),
        }

    def _use_demo(self) -> None:
        path = self._data_dir() / "sample_corpus.json"
        if not path.is_file():
            QMessageBox.warning(
                self,
                "Демо-корпус",
                f"Файл не найден:\n{path}",
            )
            return
        self.path_edit.setText(str(path))
        self.type_combo.setCurrentIndex(TYPE_CORPUS)
        self.load_btn.setEnabled(True)
        self._update_scanoval_filters_enabled()

    @staticmethod
    def _is_html_path(path: Path) -> bool:
        return path.suffix.lower() in {".html", ".htm"}

    def _autodetect_scanoval_type(self, path: Path) -> None:
        """HTML ScanOVAL → тип «Корпус»: VU + угрозы + тактики и сопоставление."""
        if self._is_html_path(path):
            self.type_combo.setCurrentIndex(TYPE_CORPUS)

    def _autodetect_vullist_type(self, path: Path) -> None:
        """C2: vullist.xlsx → тип «Уязвимости (VU)»."""
        name = path.name.lower()
        if path.suffix.lower() in {".xlsx", ".xlsm"} and "vul" in name:
            self.type_combo.setCurrentIndex(TYPE_VU)

    def _autodetect_vulxml_type(self, path: Path) -> None:
        """C3/C6: vulxml или OVAL XML → тип «Уязвимости (VU)»."""
        if self._is_vulxml_path(path) or self._is_oval_path(path):
            self.type_combo.setCurrentIndex(TYPE_VU)

    @staticmethod
    def _is_vullist_path(path: Path) -> bool:
        name = path.name.lower()
        return path.suffix.lower() in {".xlsx", ".xlsm"} and "vul" in name

    @staticmethod
    def _is_oval_path(path: Path) -> bool:
        """C6: oval_definitions / oval_results (не путать с vulxml)."""
        try:
            from src.converters.detect import SourceKind, detect_source_kind

            return detect_source_kind(path) == SourceKind.OVAL_XML
        except (OSError, ValueError, FileNotFoundError):
            return False

    @staticmethod
    def _is_vulxml_path(path: Path) -> bool:
        """XML БДУ (vulxml), но не OVAL."""
        name = path.name.lower()
        is_xml = name.endswith(".xml.gz") or (
            path.suffix.lower() == ".gz" and ".xml" in name
        ) or path.suffix.lower() == ".xml"
        if not is_xml:
            return False
        try:
            from src.converters.detect import SourceKind, detect_source_kind

            return detect_source_kind(path) == SourceKind.VULXML
        except (OSError, ValueError, FileNotFoundError):
            return True

    def _browse(self) -> None:
        start = self.path_edit.text().strip() or str(self._data_dir())
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Выбор файла выгрузки",
            start,
            "Корпус и выгрузки (*.json *.csv *.html *.htm *.xlsx *.xml *.gz);;"
            "JSON (*.json);;CSV (*.csv);;"
            "HTML ScanOVAL (*.html *.htm);;"
            "Excel БДУ (*.xlsx);;"
            "XML БДУ / OVAL (*.xml *.gz);;Все файлы (*.*)",
        )
        if path:
            chosen = Path(path)
            self.path_edit.setText(str(chosen))
            self._autodetect_scanoval_type(chosen)
            self._autodetect_vullist_type(chosen)
            self._autodetect_vulxml_type(chosen)
            self.load_btn.setEnabled(True)
            self._update_scanoval_filters_enabled()

    def _selected_model(self) -> str:
        label = self.model_combo.currentText()
        return MODEL_KEYS.get(label, "tfidf")

    def _reset_model_to_tfidf(self) -> None:
        self._reverting_model = True
        self.model_combo.setCurrentIndex(0)
        self._reverting_model = False
        if self.state.model != "tfidf":
            self.state.apply_model_defaults("tfidf")
        else:
            self.state.model = "tfidf"

    def _guard_transformer_choice(self, selected: str, *, warn_weights: bool) -> bool:
        """Вернуть False, если нейросетевую модель выбрать нельзя."""
        blocked = transformer_unavailable_message(selected)
        if blocked:
            QMessageBox.warning(self, "Модель", blocked)
            self._reset_model_to_tfidf()
            return False
        if warn_weights:
            notice = transformer_weights_notice(selected)
            if notice and selected not in self._weights_notice_shown:
                self._weights_notice_shown.add(selected)
                QMessageBox.information(self, "Модель", notice)
        return True

    def _on_model_changed(self, _index: int = 0) -> None:
        """Смена модели подставляет порог, который можно править в поле τ."""
        if self._reverting_model:
            return
        selected = self._selected_model()
        if selected in {"sbert", "rubert"}:
            if not self._guard_transformer_choice(selected, warn_weights=True):
                return
        if not self.state.is_admin():
            return
        if selected != self.state.model:
            self.state.apply_model_defaults(selected)

    def _start_load(self) -> None:
        raw = self.path_edit.text().strip()
        if not raw:
            QMessageBox.warning(self, "Загрузка", "Сначала выберите файл выгрузки.")
            return

        path = Path(raw)
        if not path.exists():
            QMessageBox.critical(self, "Загрузка", f"Файл не найден:\n{path}")
            self._error_count += 1
            self._sync_counters()
            return

        if path.stat().st_size == 0:
            QMessageBox.critical(self, "Загрузка", f"Пустой файл:\n{path}")
            self._error_count += 1
            self._sync_counters()
            return

        # Специалист: готовый JSON-корпус / ScanOVAL HTML;
        # vulxml, OVAL, xlsx БДУ, частичный CSV → администратор (CLI/GUI admin).
        if not self.state.is_admin() and self._is_raw_bdu_or_assembly_source(path):
            QMessageBox.warning(
                self,
                "Загрузка",
                "Сборка корпуса из сырых дампов БДУ (vulxml / vullist / thrlist), "
                "OVAL XML и частичных CSV выполняется администратором "
                "(CLI или учётная запись admin в GUI).\n"
                "В GUI специалиста используйте готовый JSON-корпус "
                "или HTML-отчёт ScanOVAL.",
            )
            self._error_count += 1
            self._sync_counters()
            return

        kind = self.type_combo.currentIndex()

        # HTML ScanOVAL: тип «Корпус» — сборка VU+TH+TT и сопоставление;
        # тип «Уязвимости» — только список VU, без графа.
        if self._is_html_path(path):
            if kind in (TYPE_TH, TYPE_TT):
                QMessageBox.warning(
                    self,
                    "Загрузка",
                    "HTML-отчёт ScanOVAL содержит уязвимости.\n"
                    "Тип «Корпус» добавит угрозы и тактики и построит граф.\n"
                    "Тип «Уязвимости» загрузит только список VU.",
                )
                self._error_count += 1
                self._sync_counters()
                return
            if kind == TYPE_VU:
                self._run_partial(path, "vu")
                return
            self._run_pipeline(path)
            return

        if kind == TYPE_CORPUS:
            suffix = path.suffix.lower()
            is_json = suffix == ".json"
            is_csv = suffix == ".csv"
            is_bdu_vu = (
                self._is_vulxml_path(path)
                or self._is_vullist_path(path)
                or self._is_oval_path(path)
            )
            if not is_json and not is_csv and not is_bdu_vu:
                QMessageBox.warning(
                    self,
                    "Загрузка",
                    "Полный корпус: JSON (data/sample_corpus.json), "
                    "частичный CSV/JSON VU (C4: + thrlist + tactics), "
                    "XML/XLSX БДУ (vulxml / vullist) или OVAL XML.\n"
                    "HTML ScanOVAL загружается как тип «Корпус» "
                    "(отчёт + thrlist + tactics).",
                )
                self._error_count += 1
                self._sync_counters()
                return
            # C4: частичный CSV/JSON VU → полный корпус (+ thrlist + tactics).
            entity = "VU" if is_csv else None
            self._run_pipeline(path, entity_kind=entity)
        else:
            if (
                self._is_vulxml_path(path) or self._is_oval_path(path)
            ) and kind in (TYPE_TH, TYPE_TT):
                QMessageBox.warning(
                    self,
                    "Загрузка",
                    "vulxml / OVAL содержат только уязвимости (VU).\n"
                    "Выберите «Уязвимости (VU)» или «Корпус (VU+TH+TT)».",
                )
                self._error_count += 1
                self._sync_counters()
                return
            entity = {TYPE_VU: "vu", TYPE_TH: "th", TYPE_TT: "tt"}[kind]
            self._run_partial(path, entity)

    def _run_pipeline(
        self, path: Path, *, entity_kind: str | None = None
    ) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(
                self, "Загрузка", "Дождитесь окончания текущей операции."
            )
            return

        if not self.state.is_admin():
            # Специалист не меняет модель — фиксируем TF-IDF / текущую в state.
            self.model_combo.setCurrentIndex(0)
        selected = self._selected_model()
        if selected in {"sbert", "rubert"}:
            if not self._guard_transformer_choice(selected, warn_weights=True):
                return
        if selected != self.state.model:
            self.state.apply_model_defaults(selected)
        else:
            self.state.model = selected
        out_dir = self.state.out_dir or (Path(__file__).resolve().parents[1] / "out")
        self.state.out_dir = out_dir
        self.state.audit_event(
            "corpus_load_start",
            entity_type="file",
            entity_id=str(path),
            details={"model": self.state.model, "mode": "pipeline"},
        )

        self.progress.setValue(0)
        self.progress_label.setText("Запуск…")
        self._set_busy(True)
        self.status_message.emit("Загрузка и сопоставление…")

        vul_limit = None
        risk_filter = None
        dedup = True
        enrich_bdu = False
        if self._is_html_path(path):
            opts = self._scanoval_options()
            vul_limit = opts.get("limit")
            risk_filter = opts.get("risk_filter")
            dedup = bool(opts.get("dedup", True))
            enrich_bdu = bool(opts.get("enrich_bdu", False))
            bits = []
            if risk_filter:
                bits.append("риск=" + ",".join(risk_filter))
            bits.append(f"top-N={vul_limit}" if vul_limit else "без top-N")
            self.progress_label.setText(
                "Сборка корпуса из ScanOVAL (+ угрозы и тактики; "
                + "; ".join(bits)
                + ")…"
            )
        elif (
            self._is_vulxml_path(path)
            or self._is_vullist_path(path)
            or self._is_oval_path(path)
        ):
            limit_val = self.limit_spin.value()
            vul_limit = limit_val if limit_val > 0 else 50
            label = "OVAL" if self._is_oval_path(path) else "БДУ"
            self.progress_label.setText(
                f"Сборка корпуса из {label} (VU≤{vul_limit})…"
            )
        elif path.suffix.lower() in {".csv", ".json"} and entity_kind:
            self.progress_label.setText(
                "Сборка корпуса из частичной выгрузки (+ thrlist + tactics)…"
            )

        worker = PipelineWorker(
            path=path,
            model=self.state.model,
            tau=self.state.tau,
            tau_triples=self.state.requested_tau_triples(),
            top_k=self.state.top_k,
            out_dir=out_dir,
            export=True,
            vul_limit=vul_limit,
            entity_kind=entity_kind,
            risk_filter=risk_filter,
            dedup=dedup,
            enrich_bdu=enrich_bdu,
            parent=self,
        )
        worker.signals.progress.connect(self._on_progress)
        worker.signals.error.connect(self._on_error)
        worker.signals.finished.connect(self._on_pipeline_finished)
        worker.finished.connect(self._on_thread_finished)
        self._worker = worker
        worker.start()

    def _run_partial(self, path: Path, entity: str) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(
                self, "Загрузка", "Дождитесь окончания текущей операции."
            )
            return

        self.progress.setValue(0)
        opts = self._scanoval_options() if self._is_html_path(path) else {}
        if self._is_oval_path(path) and entity == "vu":
            # OVAL: те же фильтры риска / Top-N / enrich, что у ScanOVAL.
            opts = self._scanoval_options()
        if not opts and (
            (self._is_vullist_path(path) or self._is_vulxml_path(path))
            and entity == "vu"
        ):
            # Top-N из того же спиннера (без фильтра риска HTML).
            limit_val = self.limit_spin.value()
            opts = {"limit": limit_val if limit_val > 0 else None}
        if opts and self._is_html_path(path):
            bits = []
            if opts.get("risk_filter"):
                bits.append("риск=" + ",".join(opts["risk_filter"]))
            if opts.get("limit"):
                bits.append(f"top-N={opts['limit']}")
            bits.append("уник.BDU" if opts.get("dedup") else "без дедупа")
            if opts.get("enrich_bdu"):
                bits.append("enrich-bdu")
            self.progress_label.setText(
                "Загрузка ScanOVAL… (" + "; ".join(bits) + ")"
            )
        elif self._is_oval_path(path):
            lim = opts.get("limit")
            self.progress_label.setText(
                f"Загрузка OVAL… (top-N={lim})"
                if lim
                else "Загрузка OVAL…"
            )
        elif self._is_vulxml_path(path):
            lim = opts.get("limit")
            self.progress_label.setText(
                f"Загрузка vulxml… (выборка={lim})"
                if lim
                else "Загрузка vulxml… (выборка по умолчанию 50)"
            )
        elif self._is_vullist_path(path):
            lim = opts.get("limit")
            self.progress_label.setText(
                f"Загрузка vullist.xlsx… (top-N={lim})"
                if lim
                else "Загрузка vullist.xlsx… (выборка по умолчанию 50)"
            )
        else:
            self.progress_label.setText("Загрузка выгрузки…")
        self._set_busy(True)
        self.status_message.emit("Загрузка частичной выгрузки…")

        worker = PartialLoadWorker(
            path=path,
            entity_kind=entity,
            base_corpus=self.state.corpus,
            risk_filter=opts.get("risk_filter"),
            limit=opts.get("limit"),
            dedup=bool(opts.get("dedup", True)),
            enrich_bdu=bool(opts.get("enrich_bdu", False)),
            parent=self,
        )
        worker.signals.progress.connect(self._on_progress)
        worker.signals.error.connect(self._on_error)
        worker.signals.finished.connect(self._on_partial_finished)
        worker.finished.connect(self._on_thread_finished)
        self._worker = worker
        worker.start()

    def _on_progress(self, percent: int, message: str) -> None:
        self.progress.setValue(percent)
        if message:
            self.progress_label.setText(message)
            self.status_message.emit(message)

    def _on_error(self, message: str) -> None:
        self._error_count += 1
        self._sync_counters()
        self.progress_label.setText("Ошибка")
        self.status_message.emit("Ошибка загрузки")
        QMessageBox.critical(self, "Ошибка загрузки", message)

    def _on_pipeline_finished(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        corpus = data.get("corpus")
        result = data.get("result")
        if not isinstance(corpus, dict) or result is None:
            self._on_error("Конвейер вернул пустой результат.")
            return

        self.state.reset_results()
        self.state.corpus = corpus
        self.state.corpus_path = Path(data["corpus_path"]) if data.get("corpus_path") else None
        self.state.pipeline_result = result
        self.state.model = str(data.get("model") or self.state.model)
        if data.get("tau") is not None:
            self.state.tau = float(data["tau"])
        if data.get("tau_triples") is not None:
            self.state.tau_triples = float(data["tau_triples"])
        self.state.processed_count = int(data.get("processed") or 0)
        self.state.load_errors.clear()

        # Все пары VU–TH из выдачи — в статусе «ожидает» (экспертная валидация — G3).
        for match in result.get("matches_vu_th") or []:
            key = (match.source_id, match.target_id)
            self.state.match_statuses[key] = "pending"

        self._sync_counters()
        metrics = result.get("metrics") or {}
        triples = len(result.get("triples") or [])
        self.state.audit_event(
            "corpus_load_ok",
            entity_type="corpus",
            entity_id=str(self.state.corpus_path) if self.state.corpus_path else None,
            details={
                "vu": self.state.vulnerability_count(),
                "th": self.state.threat_count(),
                "tt": self.state.tactic_count(),
                "triples": triples,
                "f1": metrics.get("f1"),
            },
        )
        msg = (
            f"Готово: VU={self.state.vulnerability_count()}, "
            f"TH={self.state.threat_count()}, TT={self.state.tactic_count()}; "
            f"троек={triples}; F1={metrics.get('f1', 0):.3f}"
        )
        self.progress_label.setText(msg)
        self.status_message.emit(msg)
        self.pipeline_finished.emit()

        out = self.state.out_dir
        empty_hint = ""
        if triples == 0:
            empty_hint = (
                f"\nТроек нет при τ={self.state.tau:.2f} "
                f"(тройки — {self.state.tau_triples:.4f}). "
                "Снизьте порог на «Сопоставлении» и «Графе» и пересчитайте."
            )
        QMessageBox.information(
            self,
            "Загрузка",
            f"Корпус обработан.\n"
            f"Уязвимостей: {self.state.vulnerability_count()}\n"
            f"Угроз: {self.state.threat_count()}\n"
            f"Тактик/техник: {self.state.tactic_count()}\n"
            f"Троек: {triples}\n"
            f"Результаты: {out}"
            f"{empty_hint}",
        )

    def _on_partial_finished(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        corpus = data.get("corpus")
        if not isinstance(corpus, dict):
            self._on_error("Не удалось загрузить выгрузку.")
            return

        self.state.reset_results()
        self.state.corpus = corpus
        self.state.corpus_path = Path(data["corpus_path"]) if data.get("corpus_path") else None
        self.state.processed_count = int(data.get("processed") or 0)
        self._sync_counters()

        key = data.get("entity_key", "")
        source = data.get("source") or ""
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        if source == "scanoval_html":
            report_id = meta.get("report_id") or "—"
            scan_id = meta.get("scan_id") or "—"
            parser_meta = meta.get("parser") if isinstance(meta.get("parser"), dict) else {}
            raw_n = parser_meta.get("rows_raw")
            uniq_n = parser_meta.get("unique_before_filter")
            after_risk = parser_meta.get("after_risk_filter")
            filter_bits = []
            if raw_n is not None:
                filter_bits.append(f"строк={raw_n}")
            if uniq_n is not None:
                filter_bits.append(f"уник.={uniq_n}")
            if after_risk is not None:
                filter_bits.append(f"после риска={after_risk}")
            filter_bits.append(f"VU={self.state.processed_count}")
            msg = (
                f"ScanOVAL: {'; '.join(filter_bits)}; "
                f"отчёт={report_id}; скан={scan_id}. "
                "Для сопоставления нужен полный корпус VU+TH+TT "
                "(data/scanoval_corpus.json или CLI --corpus)."
            )
        elif source == "vulxml":
            msg = (
                f"vulxml: загружено VU={self.state.processed_count}. "
                "Для сопоставления выберите тип «Корпус (VU+TH+TT)» "
                "и тот же XML (соберётся с thrlist + tactics) "
                "либо готовый data/bdu_corpus.json."
            )
        else:
            msg = (
                f"Загружено записей: {self.state.processed_count} ({key}). "
                "Для сопоставления нужен полный корпус VU+TH+TT."
            )
        self.progress_label.setText(msg)
        self.status_message.emit(msg)
        self.pipeline_finished.emit()
        QMessageBox.information(self, "Загрузка", msg)

    def _on_thread_finished(self) -> None:
        self._set_busy(False)
        self._worker = None
