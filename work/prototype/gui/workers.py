"""Фоновые потоки (QThread) для длительных операций GUI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from PySide6.QtCore import QObject, QThread, Signal

from src.converters.bdu import convert_vulxml_sample, convert_vullist
from src.converters.detect import SourceKind, detect_source_kind
from src.converters.oval import convert_oval_vu, looks_like_oval
from src.converters.partial import load_entity_csv, load_partial_json
from src.converters.registry import convert_to_corpus
from src.converters.scanoval import (
    convert_scanoval_corpus,
    convert_scanoval_vu,
    looks_like_scanoval,
)
from src.graph_builder import build_graph, link_pairs
from src.pipeline import export_results, load_corpus, run_pipeline
from src.similarity import applied_tau_triples, default_tau, default_tau_triples
from src.vectorize import vectorize_status


def _use_default_tau_triples(model: str, tau_triples: float) -> bool:
    return abs(float(tau_triples) - default_tau_triples(model)) < 1e-12


class WorkerSignals(QObject):
    """Сигналы прогресса и завершения фоновой задачи."""

    progress = Signal(int, str)  # percent, message
    finished = Signal(object)  # result payload
    error = Signal(str)  # human-readable Russian message


class BaseWorker(QThread):
    """Базовый QThread с сигналами; подклассы переопределяют run()."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.signals = WorkerSignals()

    def emit_progress(self, percent: int, message: str = "") -> None:
        self.signals.progress.emit(max(0, min(100, percent)), message)

    def emit_error(self, message: str) -> None:
        self.signals.error.emit(message)

    def emit_finished(self, result: Any) -> None:
        self.signals.finished.emit(result)


def _model_key(label: str) -> str:
    mapping = {
        "tf-idf": "tfidf",
        "tfidf": "tfidf",
        "rubert": "rubert",
        "sbert": "sbert",
    }
    return mapping.get(label.strip().lower(), label.strip().lower())


def _russian_error(exc: BaseException) -> str:
    """Преобразует типичные исключения конвейера в сообщения на русском."""
    if isinstance(exc, FileNotFoundError):
        return f"Файл не найден: {exc}"
    if isinstance(exc, json.JSONDecodeError):
        return (
            "Некорректная структура JSON: файл повреждён или не является "
            f"допустимым JSON (строка {exc.lineno})."
        )
    if isinstance(exc, ValueError):
        text = str(exc)
        if "Пустой файл" in text or "пуст" in text.lower():
            return text
        if "Порог" in text or "τ" in text:
            return text
        if "структур" in text.lower():
            return text
        return f"Ошибка данных: {text}"
    if isinstance(exc, RuntimeError):
        return f"Ошибка выполнения: {exc}"
    return f"Неожиданная ошибка: {exc}"


class PipelineWorker(BaseWorker):
    """Загрузка корпуса → run_pipeline → export_results (без дублирования алгоритмов).

    JSON-корпус — как раньше. C3: ``*.xml`` / ``*.xml.gz`` (и vullist.xlsx);
    C4: частичный CSV/JSON VU → полный корпус (+ thrlist + tactics);
    C5: HTML ScanOVAL → полный корпус (+ thrlist + tactics), затем сопоставление;
    C6: OVAL definitions/results XML → полный корпус.
    """

    def __init__(
        self,
        path: Path,
        model: str = "tfidf",
        tau: float = default_tau("tfidf"),
        tau_triples: float = default_tau_triples("tfidf"),
        top_k: int = 5,
        out_dir: Path | None = None,
        export: bool = True,
        *,
        vul_limit: int | None = None,
        entity_kind: str | None = None,
        risk_filter: str | Sequence[str] | None = None,
        dedup: bool = True,
        enrich_bdu: bool = False,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.path = Path(path)
        self.model = _model_key(model)
        self.tau = tau
        self.tau_triples = tau_triples
        self.top_k = top_k
        self.out_dir = Path(out_dir) if out_dir else None
        self.export = export
        self.vul_limit = vul_limit
        self.entity_kind = entity_kind
        self.risk_filter = risk_filter
        self.dedup = dedup
        self.enrich_bdu = enrich_bdu

    def run(self) -> None:
        try:
            self.emit_progress(5, "Чтение корпуса…")
            suffix = self.path.suffix.lower()
            source_kind = detect_source_kind(
                self.path, entity_hint=self.entity_kind
            )
            if source_kind == SourceKind.SCANOVAL_HTML or suffix in {
                ".html",
                ".htm",
            }:
                corpus = self._load_scanoval_corpus()
            elif source_kind == SourceKind.JSON_CORPUS:
                corpus = load_corpus(self.path)
            elif source_kind in {
                SourceKind.CSV_PARTIAL,
                SourceKind.JSON_PARTIAL,
            }:
                self.emit_progress(
                    8,
                    "Сборка корпуса из частичной выгрузки "
                    "(+ thrlist + tactics)…",
                )
                corpus = convert_to_corpus(
                    self.path,
                    entity_kind=self.entity_kind,
                    as_full_corpus=True,
                )
            elif source_kind in {
                SourceKind.VULXML,
                SourceKind.VULLIST_XLSX,
                SourceKind.OVAL_XML,
            }:
                limit = 50 if self.vul_limit is None else self.vul_limit
                if source_kind == SourceKind.VULXML:
                    label = "vulxml"
                elif source_kind == SourceKind.VULLIST_XLSX:
                    label = "vullist.xlsx"
                else:
                    label = "OVAL XML"
                self.emit_progress(
                    8, f"Сборка корпуса из {label} (VU≤{limit} + thrlist + tactics)…"
                )
                corpus = convert_to_corpus(
                    self.path,
                    as_full_corpus=True,
                    limit=limit,
                    include_demo=True,
                )
            else:
                raise ValueError(
                    "Полный цикл ожидает JSON-корпус VU+TH+TT, "
                    "частичный CSV/JSON (C4), HTML ScanOVAL, XML БДУ "
                    "(vulxml.xml / .xml.gz) / vullist.xlsx "
                    "или OVAL XML (definitions/results) "
                    "(сборка с thrlist + tactics)."
                )
            n = (
                len(corpus.get("vulnerabilities") or [])
                + len(corpus.get("threats") or [])
                + len(corpus.get("tactics") or [])
            )
            self.emit_progress(
                60,
                f"Корпус загружен ({n} записей). {vectorize_status(self.model)}",
            )

            result = run_pipeline(
                corpus,
                top_k=self.top_k,
                threshold=self.tau,
                theta_vu_th=self.tau_triples,
                theta_vu_tt=self.tau_triples,
                theta_th_tt=self.tau_triples,
                model=self.model,
                adapt_tau_triples=_use_default_tau_triples(self.model, self.tau_triples),
            )
            self.emit_progress(85, "Сопоставление завершено. Сохранение…")

            if self.export and self.out_dir is not None:
                export_results(result, self.out_dir)

            applied_triples = applied_tau_triples(result.get("params"), self.tau_triples)
            self.emit_progress(100, "Готово")
            self.emit_finished(
                {
                    "corpus": corpus,
                    "corpus_path": self.path,
                    "result": result,
                    "model": self.model,
                    "tau": self.tau,
                    "tau_triples": applied_triples,
                    "top_k": self.top_k,
                    "processed": n,
                    "errors": 0,
                }
            )
        except (FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            self.emit_error(_russian_error(exc))
        except Exception as exc:  # noqa: BLE001 — показать в GUI
            self.emit_error(_russian_error(exc))

    def _load_scanoval_corpus(self) -> dict[str, Any]:
        """HTML ScanOVAL + thrlist + tactics → корпус, готовый к run_pipeline."""
        if not looks_like_scanoval(self.path):
            raise ValueError(
                "Файл не похож на HTML-отчёт ScanOVAL "
                "(нет таблицы BDU / reportInfo / vulnerabilitiesTbl). "
                "Сохраните отчёт из ScanOVAL («Веб-страница, полностью») "
                "или выберите другой файл."
            )

        def on_progress(stage: str, current: int, total: int | None) -> None:
            pct, message = _scanoval_progress_percent(stage, current, total)
            # Разбор HTML занимает первую половину; дальше векторизация.
            self.emit_progress(int(pct * 0.55), message)

        size_mb = self.path.stat().st_size / (1024 * 1024)
        self.emit_progress(3, f"Старт разбора ScanOVAL ({size_mb:.1f} МБ)…")
        corpus = convert_scanoval_corpus(
            self.path,
            risk_filter=self.risk_filter,
            limit=self.vul_limit,
            dedup=self.dedup,
            enrich_bdu=self.enrich_bdu,
            progress=on_progress,
        )
        vulns = list(corpus.get("vulnerabilities") or [])
        if not vulns:
            raise ValueError(
                "В отчёте ScanOVAL не найдено уязвимостей "
                "(пустая таблица или фильтр риска / top-N отсёк все записи)."
            )
        return corpus


class CorpusPipelineWorker(BaseWorker):
    """Пересчёт run_pipeline по корпусу в памяти (смена τ без повторного чтения файла)."""

    def __init__(
        self,
        corpus: dict[str, Any],
        model: str = "tfidf",
        tau: float = default_tau("tfidf"),
        tau_triples: float = default_tau_triples("tfidf"),
        top_k: int = 5,
        out_dir: Path | None = None,
        export: bool = True,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.corpus = corpus
        self.model = _model_key(model)
        self.tau = tau
        self.tau_triples = tau_triples
        self.top_k = top_k
        self.out_dir = Path(out_dir) if out_dir else None
        self.export = export

    def run(self) -> None:
        try:
            if not (0.0 <= self.tau <= 1.0):
                raise ValueError(
                    f"Порог τ должен быть в [0; 1], получено: {self.tau}"
                )
            n = (
                len(self.corpus.get("vulnerabilities") or [])
                + len(self.corpus.get("threats") or [])
                + len(self.corpus.get("tactics") or [])
            )
            self.emit_progress(
                15,
                f"{vectorize_status(self.model)} Записей: {n}.",
            )
            result = run_pipeline(
                self.corpus,
                top_k=self.top_k,
                threshold=self.tau,
                theta_vu_th=self.tau_triples,
                theta_vu_tt=self.tau_triples,
                theta_th_tt=self.tau_triples,
                model=self.model,
                adapt_tau_triples=_use_default_tau_triples(self.model, self.tau_triples),
            )
            self.emit_progress(85, "Сопоставление завершено. Сохранение…")
            if self.export and self.out_dir is not None:
                export_results(result, self.out_dir)
            applied_triples = applied_tau_triples(result.get("params"), self.tau_triples)
            self.emit_progress(100, "Готово")
            self.emit_finished(
                {
                    "corpus": self.corpus,
                    "result": result,
                    "model": self.model,
                    "tau": self.tau,
                    "tau_triples": applied_triples,
                    "top_k": self.top_k,
                    "processed": n,
                    "errors": 0,
                }
            )
        except (FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            self.emit_error(_russian_error(exc))
        except Exception as exc:  # noqa: BLE001
            self.emit_error(_russian_error(exc))


def _scanoval_progress_percent(stage: str, current: int, total: int | None) -> tuple[int, str]:
    """Маппинг колбэка parse_scanoval → (процент, сообщение на русском)."""
    stage = (stage or "").lower()
    labels = {
        "read": "Чтение HTML ScanOVAL…",
        "meta": "Разбор метаданных отчёта…",
        "table": "Разбор таблицы уязвимостей…",
        "cards": "Разбор карточек BDU…",
        "filter": "Фильтры риска / top-N…",
        "enrich_vulxml": "Обогащение из vulxml…",
        "enrich_vullist": "Обогащение из vullist…",
        "threats": "Загрузка угроз…",
        "tactics": "Загрузка тактик…",
    }
    msg = labels.get(stage, f"Обработка ({stage})…")
    if stage == "read":
        if total and total > 0:
            mb = current / (1024 * 1024)
            total_mb = total / (1024 * 1024)
            frac = max(0.0, min(1.0, current / total))
            return 5 + int(10 * frac), f"{msg} {mb:.1f}/{total_mb:.1f} МБ"
        return 12, msg
    if stage == "meta":
        return 18, msg
    if stage == "table":
        if total and total > 0:
            frac = max(0.0, min(1.0, current / total))
            return 20 + int(50 * frac), f"{msg} {current}/{total}"
        if current > 0:
            return min(68, 25 + current // 80), f"{msg} {current}"
        return 22, msg
    if stage == "cards":
        return 72, msg
    if stage == "filter":
        if total and total > 0:
            return 76, f"{msg} осталось {current} из {total}"
        return 75, msg
    if stage.startswith("enrich"):
        if total and total > 0:
            frac = max(0.0, min(1.0, current / total))
            return 78 + int(18 * frac), f"{msg} {current}/{total}"
        return 85, msg
    if stage in ("threats", "tactics"):
        if current:
            return 70, f"{msg} {current}"
        return 68, msg
    return 50, msg


class PartialLoadWorker(BaseWorker):
    """Загрузка частичной выгрузки VU / TH / TT в память (без полного конвейера).

    S4: HTML ScanOVAL → список VU через ``parse_scanoval`` (QThread).
    """

    ENTITY_KEYS = {
        "vu": "vulnerabilities",
        "th": "threats",
        "tt": "tactics",
    }

    def __init__(
        self,
        path: Path,
        entity_kind: str,
        base_corpus: dict[str, Any] | None = None,
        *,
        risk_filter: str | Sequence[str] | None = None,
        limit: int | None = None,
        dedup: bool = True,
        enrich_bdu: bool = False,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.path = Path(path)
        self.entity_kind = entity_kind.lower()
        self.base_corpus = base_corpus
        self.risk_filter = risk_filter
        self.limit = limit
        self.dedup = dedup
        self.enrich_bdu = enrich_bdu

    def _load_scanoval_vu(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if self.entity_kind != "vu":
            raise ValueError(
                "HTML-отчёт ScanOVAL содержит только уязвимости (VU). "
                "Выберите тип выгрузки «Уязвимости (VU)»."
            )
        if not looks_like_scanoval(self.path):
            raise ValueError(
                "Файл не похож на HTML-отчёт ScanOVAL "
                "(нет таблицы BDU / reportInfo / vulnerabilitiesTbl). "
                "Сохраните отчёт из ScanOVAL («Веб-страница, полностью») "
                "или выберите другой файл."
            )

        def on_progress(stage: str, current: int, total: int | None) -> None:
            pct, message = _scanoval_progress_percent(stage, current, total)
            self.emit_progress(pct, message)

        size_mb = self.path.stat().st_size / (1024 * 1024)
        self.emit_progress(3, f"Старт разбора ScanOVAL ({size_mb:.1f} МБ)…")
        payload = convert_scanoval_vu(
            self.path,
            risk_filter=self.risk_filter,
            limit=self.limit,
            dedup=self.dedup,
            enrich_bdu=self.enrich_bdu,
            progress=on_progress,
        )
        items = list(payload.get("vulnerabilities") or [])
        if not items:
            raise ValueError(
                "В отчёте ScanOVAL не найдено уязвимостей "
                "(пустая таблица или фильтр риска / top-N отсёк все записи)."
            )
        meta = dict(payload.get("meta") or {})
        return items, meta

    def run(self) -> None:
        try:
            key = self.ENTITY_KEYS.get(self.entity_kind)
            if key is None:
                raise ValueError(
                    "Неизвестный тип выгрузки: ожидается VU, TH или TT"
                )

            suffix = self.path.suffix.lower()
            self.emit_progress(10, "Чтение файла…")

            source_kind = detect_source_kind(
                self.path, entity_hint=self.entity_kind
            )

            scanoval_meta: dict[str, Any] | None = None
            source_label = suffix.lstrip(".")
            if source_kind == SourceKind.SCANOVAL_HTML or suffix in {
                ".html",
                ".htm",
            }:
                items, scanoval_meta = self._load_scanoval_vu()
                source_label = "scanoval_html"
            elif source_kind == SourceKind.OVAL_XML or looks_like_oval(self.path):
                if self.entity_kind != "vu":
                    raise ValueError(
                        "OVAL XML содержит только уязвимости (VU). "
                        "Выберите тип «Уязвимости (VU)» или «Корпус (VU+TH+TT)»."
                    )

                def on_oval_progress(
                    stage: str, current: int, total: int | None
                ) -> None:
                    pct, message = _scanoval_progress_percent(stage, current, total)
                    self.emit_progress(pct, message)

                size_mb = self.path.stat().st_size / (1024 * 1024)
                self.emit_progress(15, f"Чтение OVAL ({size_mb:.1f} МБ)…")
                payload = convert_oval_vu(
                    self.path,
                    limit=self.limit,
                    risk_filter=self.risk_filter,
                    dedup=self.dedup,
                    enrich_bdu=self.enrich_bdu,
                    progress=on_oval_progress,
                )
                items = list(payload.get("vulnerabilities") or [])
                scanoval_meta = dict(payload.get("meta") or {})
                if not items:
                    raise ValueError(
                        "В OVAL XML не найдено уязвимостей "
                        "(definitions без vulnerability / results без true)."
                    )
                self.emit_progress(80, f"Загружено VU: {len(items)}")
                source_label = "oval_xml"
            elif source_kind == SourceKind.VULXML:
                if self.entity_kind != "vu":
                    raise ValueError(
                        "vulxml (XML/.xml.gz) содержит только уязвимости (VU). "
                        "Выберите тип «Уязвимости (VU)» или «Корпус (VU+TH+TT)»."
                    )
                size_mb = self.path.stat().st_size / (1024 * 1024)
                self.emit_progress(
                    15, f"Чтение vulxml ({size_mb:.1f} МБ, выборка)…"
                )
                limit = 50 if self.limit is None else self.limit
                items = convert_vulxml_sample(
                    self.path,
                    limit=limit,
                    include_demo=True,
                )
                if not items:
                    raise ValueError(
                        "В vulxml не найдено уязвимостей "
                        "(пустой дамп или фильтр выборки отсёк все записи)."
                    )
                self.emit_progress(80, f"Загружено VU: {len(items)}")
                source_label = "vulxml"
            elif source_kind == SourceKind.VULLIST_XLSX:
                if self.entity_kind != "vu":
                    raise ValueError(
                        "vullist.xlsx содержит только уязвимости (VU). "
                        "Выберите тип выгрузки «Уязвимости (VU)»."
                    )
                self.emit_progress(20, "Чтение vullist.xlsx…")
                items = convert_vullist(
                    self.path,
                    limit=self.limit,
                    include_demo=True,
                )
                if not items:
                    raise ValueError(
                        "В vullist.xlsx не найдено уязвимостей "
                        "(пустой лист или фильтр статуса отсёк все записи)."
                    )
                self.emit_progress(80, f"Загружено VU: {len(items)}")
                source_label = "vullist_xlsx"
            elif source_kind == SourceKind.CSV_PARTIAL or suffix == ".csv":
                items = load_entity_csv(self.path)
            elif source_kind in {
                SourceKind.JSON_CORPUS,
                SourceKind.JSON_PARTIAL,
            } or suffix == ".json":
                items = load_partial_json(self.path, key)
            else:
                raise ValueError(
                    "Поддерживаются файлы JSON, CSV, HTML ScanOVAL, "
                    "OVAL XML (definitions/results), "
                    "vulxml (.xml / .xml.gz) и vullist.xlsx "
                    "(полный цикл — JSON-корпус или тип «Корпус» + XML)."
                )

            corpus: dict[str, Any] = {
                "vulnerabilities": [],
                "threats": [],
                "tactics": [],
                "expert_links": [],
            }
            if self.base_corpus:
                for k in corpus:
                    value = self.base_corpus.get(k)
                    if isinstance(value, list):
                        corpus[k] = list(value)
                base_meta = self.base_corpus.get("meta")
                if isinstance(base_meta, dict):
                    corpus["meta"] = dict(base_meta)

            corpus[key] = items
            if scanoval_meta is not None:
                corpus["meta"] = scanoval_meta

            self.emit_progress(100, "Загрузка завершена")
            self.emit_finished(
                {
                    "corpus": corpus,
                    "corpus_path": self.path,
                    "result": None,
                    "entity_key": key,
                    "processed": len(items),
                    "errors": 0,
                    "partial": True,
                    "source": source_label,
                    "meta": scanoval_meta,
                }
            )
        except (FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            self.emit_error(_russian_error(exc))
        except Exception as exc:  # noqa: BLE001
            self.emit_error(_russian_error(exc))


class GraphRebuildWorker(BaseWorker):
    """Пересборка троек, связей ниже порога и графа G' из уже посчитанных пар."""

    def __init__(
        self,
        matches_vu_th: list[Any],
        matches_vu_tt: list[Any],
        matches_th_tt: list[Any],
        tau_triples: float = default_tau_triples("tfidf"),
        scores_vu_tt: dict | None = None,
        scores_th_tt: dict | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.matches_vu_th = matches_vu_th
        self.matches_vu_tt = matches_vu_tt
        self.matches_th_tt = matches_th_tt
        self.tau_triples = tau_triples
        self.scores_vu_tt = scores_vu_tt or {}
        self.scores_th_tt = scores_th_tt or {}

    def run(self) -> None:
        try:
            if not (0.0 <= self.tau_triples <= 1.0):
                raise ValueError(
                    f"Порог τ должен быть в [0; 1], получено: {self.tau_triples}"
                )
            if not self.matches_vu_th:
                raise ValueError(
                    "Нет результатов сопоставления. "
                    "Загрузите корпус и выполните сопоставление на вкладке «Загрузка»."
                )

            self.emit_progress(20, "Поиск троек VU–TT–TH…")
            triples = link_pairs(
                self.matches_vu_th,
                self.matches_vu_tt,
                self.matches_th_tt,
                self.scores_vu_tt,
                self.scores_th_tt,
                theta_vu_th=self.tau_triples,
                theta_vu_tt=self.tau_triples,
                theta_th_tt=self.tau_triples,
            )
            self.emit_progress(70, "Построение графа G'…")
            graph = build_graph(triples)
            n_support = sum(1 for t in triples if t.is_support)
            self.emit_progress(100, "Готово")
            self.emit_finished(
                {
                    "triples": triples,
                    "graph": graph,
                    "tau_triples": self.tau_triples,
                    "n_triples": len(triples) - n_support,
                    "n_support": n_support,
                    "n_nodes": graph.number_of_nodes(),
                    "n_edges": graph.number_of_edges(),
                }
            )
        except (FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            self.emit_error(_russian_error(exc))
        except Exception as exc:  # noqa: BLE001
            self.emit_error(_russian_error(exc))
