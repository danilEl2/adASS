"""Экран графа сценария G' (VU–TT–TH): визуализация, τ, экспорт."""

from __future__ import annotations

from pathlib import Path

import networkx as nx
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from src.similarity import default_tau_triples

from .state import AppState
from .workers import GraphRebuildWorker

# Легенда по ТЗ: угроза — зелёный, тактика/техника — синий, уязвимость — красный
KIND_COLORS = {
    "vulnerability": "#e74c3c",
    "threat": "#27ae60",
    "tactic": "#3498db",
}
KIND_LABELS = {
    "vulnerability": "Уязвимость (VU)",
    "threat": "Угроза (TH)",
    "tactic": "Тактика/техника (TT)",
}


def _draw_graph_figure(graph: nx.Graph):
    """Отрисовка G' в matplotlib Figure (вызывается в GUI-потоке)."""
    import matplotlib

    matplotlib.use("Agg", force=False)
    from matplotlib.figure import Figure
    from matplotlib.lines import Line2D

    fig = Figure(figsize=(8.5, 5.5), dpi=100)
    ax = fig.add_subplot(111)
    ax.set_title("Усечённый граф сценария G' (VU–TT–TH)", fontsize=11)
    ax.set_axis_off()

    if graph.number_of_nodes() == 0:
        ax.text(
            0.5,
            0.5,
            "Нет вершин при текущем пороге τ и фильтрах.\n"
            "Уменьшите τ, снимите часть фильтров или нажмите «Построить».",
            ha="center",
            va="center",
            transform=ax.transAxes,
            fontsize=11,
            color="#555",
        )
        fig.tight_layout()
        return fig

    # spring_layout на малом графе стабилен; seed для воспроизводимости
    pos = nx.spring_layout(graph, seed=42, k=1.4 / max(graph.number_of_nodes(), 1) ** 0.5)

    node_colors = [
        KIND_COLORS.get(graph.nodes[n].get("kind"), "#888888") for n in graph.nodes()
    ]
    plain_edges = [
        (u, v) for u, v, data in graph.edges(data=True) if not data.get("support")
    ]
    support_edges = [
        (u, v) for u, v, data in graph.edges(data=True) if data.get("support")
    ]

    def _widths(edges: list[tuple[str, str]]) -> list[float]:
        return [
            0.8 + 2.5 * float(graph.edges[edge].get("weight", 0.1)) for edge in edges
        ]

    if plain_edges:
        nx.draw_networkx_edges(
            graph,
            pos,
            ax=ax,
            edgelist=plain_edges,
            width=_widths(plain_edges),
            edge_color="#aaaaaa",
            alpha=0.75,
        )
    if support_edges:
        nx.draw_networkx_edges(
            graph,
            pos,
            ax=ax,
            edgelist=support_edges,
            width=_widths(support_edges),
            edge_color="#e67e22",
            style="dashed",
            alpha=0.95,
        )
    nx.draw_networkx_nodes(
        graph,
        pos,
        ax=ax,
        node_color=node_colors,
        node_size=520,
        linewidths=0.6,
        edgecolors="#333333",
    )
    nx.draw_networkx_labels(
        graph,
        pos,
        ax=ax,
        font_size=7,
        font_color="#111111",
    )

    legend_handles = [
        Line2D(
            [0],
            [0],
            marker="o",
            color="w",
            markerfacecolor=KIND_COLORS[kind],
            markeredgecolor="#333",
            markersize=10,
            label=KIND_LABELS[kind],
        )
        for kind in ("vulnerability", "tactic", "threat")
    ]
    if support_edges:
        legend_handles.append(
            Line2D(
                [0],
                [0],
                color="#e67e22",
                linestyle="--",
                linewidth=1.6,
                label="Ниже порога",
            )
        )
    ax.legend(handles=legend_handles, loc="lower left", framealpha=0.92, fontsize=8)
    fig.tight_layout()
    return fig


def _kind_group(kind: str) -> str | None:
    key = (kind or "").lower()
    if key in {"vulnerability", "vu"}:
        return "VU"
    if key in {"tactic", "tt"}:
        return "TT"
    if key in {"threat", "th"}:
        return "TH"
    return None


def filter_scenario_graph(
    graph: nx.Graph,
    *,
    min_weight: float,
    show_vu: bool,
    show_tt: bool,
    show_th: bool,
    status: str | None,
    only_in_triples: bool,
    triples: list,
    statuses: dict[tuple[str, str], str],
) -> nx.Graph:
    """Вид графа: вес ребра, типы вершин, статус пары VU–TH, только тройки."""
    allowed = set()
    if show_vu:
        allowed.add("VU")
    if show_tt:
        allowed.add("TT")
    if show_th:
        allowed.add("TH")

    in_triple: set[str] = set()
    real_triples = []
    for triple in triples:
        if getattr(triple, "is_support", False):
            continue
        real_triples.append(triple)
        in_triple.add(triple.vulnerability)
        in_triple.add(triple.threat)
        in_triple.add(triple.tactic)

    def pair_ok(vu: str, th: str) -> bool:
        if status is None:
            return True
        return statuses.get((vu, th), "pending") == status

    def edge_ok(u: str, v: str, data: dict) -> bool:
        if status is None:
            return True
        rel = str(data.get("relation") or "")
        if rel == "vu-th":
            if _kind_group(str(graph.nodes[u].get("kind"))) == "VU":
                return pair_ok(u, v)
            return pair_ok(v, u)
        for triple in real_triples:
            if not pair_ok(triple.vulnerability, triple.threat):
                continue
            ends = {u, v}
            if rel == "vu-tt" and ends == {triple.vulnerability, triple.tactic}:
                return True
            if rel == "th-tt" and ends == {triple.threat, triple.tactic}:
                return True
        return False

    view = nx.Graph()
    for node, data in graph.nodes(data=True):
        group = _kind_group(str(data.get("kind")))
        if group not in allowed:
            continue
        if only_in_triples and node not in in_triple:
            continue
        view.add_node(node, **data)

    for left, right, data in graph.edges(data=True):
        if left not in view or right not in view:
            continue
        if float(data.get("weight") or 0.0) < min_weight:
            continue
        if not edge_ok(left, right, data):
            continue
        view.add_edge(left, right, **data)

    orphans = [
        node
        for node in list(view.nodes)
        if view.degree(node) == 0 and graph.degree(node) > 0
    ]
    view.remove_nodes_from(orphans)
    return view


def _export_html(graph: nx.Graph, path: Path) -> None:
    """Автономный HTML графа: SVG без pyvis и без CDN."""
    import html as html_lib

    pos = nx.spring_layout(graph, seed=42, k=1.4 / max(graph.number_of_nodes(), 1) ** 0.5)
    width, height, pad = 1100, 760, 48
    xs = [float(pos[n][0]) for n in graph.nodes] or [0.0]
    ys = [float(pos[n][1]) for n in graph.nodes] or [0.0]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    span_x = max(max_x - min_x, 1e-6)
    span_y = max(max_y - min_y, 1e-6)

    def _xy(node: object) -> tuple[float, float]:
        x = pad + (float(pos[node][0]) - min_x) / span_x * (width - 2 * pad)
        y = pad + (float(pos[node][1]) - min_y) / span_y * (height - 2 * pad)
        return x, y

    parts = [
        "<!DOCTYPE html>",
        "<html lang='ru'><head><meta charset='utf-8'>",
        "<title>Граф G' VU–TT–TH</title>",
        "<style>"
        "body{font-family:sans-serif;background:#fff;color:#111;margin:16px;}"
        "svg{border:1px solid #ccc;background:#fff;}"
        ".lg span{margin-right:12px;}"
        "</style></head><body>",
        "<h1>Граф сценария G'</h1>",
        "<p class='lg'>"
        "<span style='color:#e74c3c;'>● уязвимость (VU)</span>"
        "<span style='color:#3498db;'>● тактика/техника (TT)</span>"
        "<span style='color:#27ae60;'>● угроза (TH)</span>"
        "</p>",
        f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' "
        f"viewBox='0 0 {width} {height}'>",
    ]
    for u, v, data in graph.edges(data=True):
        x1, y1 = _xy(u)
        x2, y2 = _xy(v)
        weight = float(data.get("weight", 0.0))
        title = html_lib.escape(
            f"{data.get('relation', '')}: {weight:.4f}"
            + ("; ниже порога" if data.get("support") else "")
        )
        stroke = "#e67e22" if data.get("support") else "#aaaaaa"
        dash = " stroke-dasharray='6 4'" if data.get("support") else ""
        parts.append(
            f"<line x1='{x1:.1f}' y1='{y1:.1f}' x2='{x2:.1f}' y2='{y2:.1f}' "
            f"stroke='{stroke}' stroke-width='1.4'{dash}><title>{title}</title></line>"
        )
    for node, data in graph.nodes(data=True):
        x, y = _xy(node)
        kind = str(data.get("kind") or "")
        color = KIND_COLORS.get(kind, "#888888")
        label = html_lib.escape(str(node))
        title = html_lib.escape(f"{KIND_LABELS.get(kind, kind)}: {node}")
        parts.append(
            f"<circle cx='{x:.1f}' cy='{y:.1f}' r='9' fill='{color}' "
            f"stroke='#333' stroke-width='1'><title>{title}</title></circle>"
        )
        parts.append(
            f"<text x='{x + 12:.1f}' y='{y + 4:.1f}' font-size='11' fill='#111'>{label}</text>"
        )
    parts.append("</svg></body></html>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def _export_pyvis_html(graph: nx.Graph, path: Path) -> None:
    """Совместимость: HTML больше не требует pyvis."""
    _export_html(graph, path)


class GraphTab(QWidget):
    """Вкладка визуализации и экспорта усечённого графа G'."""

    status_message = Signal(str)
    graph_changed = Signal()

    def __init__(self, state: AppState, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.state = state
        self._worker: GraphRebuildWorker | None = None
        self._canvas = None
        self._figure = None
        self._current_graph: nx.Graph | None = None
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)

        top = QHBoxLayout()
        top.addWidget(QLabel("Порог τ (тройки):"))
        self.tau_spin = QDoubleSpinBox()
        self.tau_spin.setRange(0.0, 1.0)
        self.tau_spin.setSingleStep(0.01)
        self.tau_spin.setDecimals(4)
        self.tau_spin.setValue(self.state.tau_triples)
        self.tau_spin.setToolTip(
            "Порог троек по баллу s. Для TF-IDF по умолчанию 0,40, для SBERT — 0,9659, "
            "для ruBERT — 0,9635. Если стартовый порог выше всех троек корпуса, "
            "после загрузки поле показывает сниженное значение. "
            "При загрузке другого корпуса и пересчёте автоматический порог определяется заново. "
            "Этот порог применяется ко всем трём рёбрам "
            "и к чекбоксу «только вершины, входящие в тройки». "
            "Значение можно изменить и нажать «Построить». "
            "Изменение доступно учётке администратора."
        )
        top.addWidget(self.tau_spin)

        self.build_btn = QPushButton("Построить")
        self.build_btn.clicked.connect(self._rebuild)
        top.addWidget(self.build_btn)

        self.export_btn = QPushButton("Экспорт")
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export)
        top.addWidget(self.export_btn)

        top.addStretch(1)
        self.busy_label = QLabel("")
        self.busy_label.setStyleSheet("color: #555;")
        top.addWidget(self.busy_label)
        root.addLayout(top)

        legend = QLabel(
            "Легенда:  "
            "<span style='color:#e74c3c;'>● уязвимость (VU)</span>  ·  "
            "<span style='color:#3498db;'>● тактика/техника (TT)</span>  ·  "
            "<span style='color:#27ae60;'>● угроза (TH)</span>"
        )
        legend.setTextFormat(Qt.TextFormat.RichText)
        root.addWidget(legend)

        filters = QGroupBox("Фильтры отображения")
        filters_layout = QVBoxLayout(filters)
        weight_row = QHBoxLayout()
        weight_row.addWidget(QLabel("Минимальный вес ребра:"))
        self.weight_slider = QSlider(Qt.Orientation.Horizontal)
        self.weight_slider.setRange(0, 100)
        self.weight_slider.setValue(0)
        self.weight_slider.setSingleStep(1)
        self.weight_slider.setPageStep(5)
        self.weight_slider.setToolTip(
            "Скрывает рёбра легче заданного веса (тот же балл s, что и порог τ). "
            "На демонстрационном TF-IDF оставьте 0,00: порог 0,20 убирает почти все рёбра."
        )
        self.weight_slider.valueChanged.connect(self._on_view_filter_changed)
        weight_row.addWidget(self.weight_slider, stretch=1)
        self.weight_value = QLabel("0,00")
        self.weight_value.setMinimumWidth(36)
        weight_row.addWidget(self.weight_value)
        filters_layout.addLayout(weight_row)

        kind_row = QHBoxLayout()
        self.chk_vu = QCheckBox("VU")
        self.chk_tt = QCheckBox("TT")
        self.chk_th = QCheckBox("TH")
        for box in (self.chk_vu, self.chk_tt, self.chk_th):
            box.setChecked(True)
            box.toggled.connect(self._on_view_filter_changed)
            kind_row.addWidget(box)
        kind_row.addWidget(QLabel("Статус:"))
        self.status_combo = QComboBox()
        self.status_combo.addItem("Все", None)
        self.status_combo.addItem("Подтверждённые", "confirmed")
        self.status_combo.addItem("Ожидающие", "pending")
        self.status_combo.addItem("Отклонённые", "rejected")
        self.status_combo.setToolTip(
            "Оставляет рёбра троек, у которых пара VU–TH в выбранном статусе."
        )
        self.status_combo.currentIndexChanged.connect(self._on_view_filter_changed)
        kind_row.addWidget(self.status_combo)
        self.only_triples = QCheckBox("Только вершины, входящие в тройки")
        self.only_triples.setToolTip(
            "Оставляет вершины троек, построенных при текущем пороге τ "
            "(то же значение, что уходит в поиск троек). "
            "Связи «ниже порога» скрываются."
        )
        self.only_triples.toggled.connect(self._on_view_filter_changed)
        kind_row.addWidget(self.only_triples)
        kind_row.addStretch(1)
        filters_layout.addLayout(kind_row)
        root.addWidget(filters)

        self.summary = QLabel(self._empty_summary())
        self.summary.setWordWrap(True)
        root.addWidget(self.summary)

        canvas_box = QGroupBox("Граф G' (VU–TT–TH)")
        canvas_layout = QVBoxLayout(canvas_box)
        self.canvas_host = QWidget()
        self.canvas_layout = QVBoxLayout(self.canvas_host)
        self.canvas_layout.setContentsMargins(0, 0, 0, 0)
        self.placeholder = QLabel(
            "Нет данных для графа. Загрузите корпус на вкладке «Загрузка», "
            "затем нажмите «Построить»."
        )
        self.placeholder.setWordWrap(True)
        self.placeholder.setMinimumHeight(280)
        self.placeholder.setStyleSheet(
            "background: #f5f5f5; border: 1px dashed #aaa; padding: 12px;"
        )
        self.canvas_layout.addWidget(self.placeholder)
        canvas_layout.addWidget(self.canvas_host)
        root.addWidget(canvas_box, stretch=1)

    def _empty_summary(self) -> str:
        return "Сводка: троек — 0 · вершин — 0 · рёбер — 0"

    def refresh(self) -> None:
        """Подтянуть τ из состояния и отрисовать текущий граф из pipeline_result."""
        self.tau_spin.blockSignals(True)
        self.tau_spin.setValue(self.state.tau_triples)
        self.tau_spin.blockSignals(False)

        result = self.state.pipeline_result
        if not result:
            self._current_graph = None
            self._clear_canvas(
                "Нет результатов сопоставления. "
                "Загрузите корпус на вкладке «Загрузка»."
            )
            self.summary.setText(self._empty_summary())
            self.export_btn.setEnabled(False)
            self.build_btn.setEnabled(False)
            return

        self.build_btn.setEnabled(self._worker is None)
        graph = result.get("graph")
        triples = result.get("triples") or []
        if graph is None:
            self._current_graph = None
            self.summary.setText(self._empty_summary())
            self.export_btn.setEnabled(False)
            self._clear_canvas("В результате нет графа. Нажмите «Построить».")
            return

        self._current_graph = graph
        view = self._view_graph()
        shown = view if view is not None else graph
        self.summary.setText(
            f"Сводка: троек — {len(triples)} · "
            f"на экране вершин — {shown.number_of_nodes()} из {graph.number_of_nodes()} · "
            f"рёбер — {shown.number_of_edges()} из {graph.number_of_edges()} · "
            f"τ={self.state.tau_triples:.4f}"
        )
        self.export_btn.setEnabled(shown.number_of_nodes() > 0)
        self._render(shown)
        self._set_busy(False)

    def _min_edge_weight(self) -> float:
        return self.weight_slider.value() / 100.0

    def _view_graph(self) -> nx.Graph | None:
        graph = self._current_graph
        if graph is None:
            return None
        result = self.state.pipeline_result or {}
        status = self.status_combo.currentData()
        if not isinstance(status, str):
            status = None
        return filter_scenario_graph(
            graph,
            min_weight=self._min_edge_weight(),
            show_vu=self.chk_vu.isChecked(),
            show_tt=self.chk_tt.isChecked(),
            show_th=self.chk_th.isChecked(),
            status=status,
            only_in_triples=self.only_triples.isChecked(),
            triples=list(result.get("triples") or []),
            statuses=self.state.match_statuses,
        )

    def _on_view_filter_changed(self, *_args: object) -> None:
        self.weight_value.setText(f"{self._min_edge_weight():.2f}".replace(".", ","))
        if self._current_graph is None or self._worker is not None:
            return
        self.refresh()

    def _clear_canvas(self, message: str) -> None:
        self._remove_canvas_widget()
        self.placeholder = QLabel(message)
        self.placeholder.setWordWrap(True)
        self.placeholder.setMinimumHeight(280)
        self.placeholder.setStyleSheet(
            "background: #f5f5f5; border: 1px dashed #aaa; padding: 12px;"
        )
        self.canvas_layout.addWidget(self.placeholder)
        self._figure = None

    def _remove_canvas_widget(self) -> None:
        while self.canvas_layout.count():
            item = self.canvas_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()
        self._canvas = None

    def _render(self, graph: nx.Graph) -> None:
        try:
            fig = _draw_graph_figure(graph)
        except Exception as exc:  # noqa: BLE001
            self._clear_canvas(f"Не удалось отрисовать граф:\n{exc}")
            QMessageBox.critical(
                self,
                "Граф",
                f"Ошибка отрисовки (нужен matplotlib):\n{exc}",
            )
            return

        try:
            from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
        except ImportError:
            try:
                from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg
            except ImportError as exc:
                self._clear_canvas(
                    "Для визуализации установите matplotlib:\n"
                    "pip install matplotlib"
                )
                QMessageBox.warning(
                    self,
                    "Граф",
                    "Пакет matplotlib не найден. Установите: pip install matplotlib",
                )
                return

        self._remove_canvas_widget()
        self._figure = fig
        self._canvas = FigureCanvasQTAgg(fig)
        self._canvas.setMinimumHeight(320)
        self.canvas_layout.addWidget(self._canvas)
        self._canvas.draw_idle()

    def _set_busy(self, busy: bool) -> None:
        can_build = not busy and self.state.has_results()
        # Порог τ троек — настройка администратора; «Построить» с текущим τ
        # доступно и специалисту для обновления вида графа.
        self.build_btn.setEnabled(can_build)
        view = self._view_graph()
        self.export_btn.setEnabled(
            not busy and view is not None and view.number_of_nodes() > 0
        )
        self.tau_spin.setEnabled(can_build and self.state.is_admin())
        if not self.state.is_admin():
            self.tau_spin.setToolTip(
                "Настройка τ троек доступна учётке администратора."
            )

    def _rebuild(self) -> None:
        if self._worker is not None:
            return
        if not self.state.has_results():
            QMessageBox.warning(
                self,
                "Граф",
                "Нет результатов сопоставления. "
                "Загрузите корпус на вкладке «Загрузка».",
            )
            return

        tau = float(self.tau_spin.value())
        if not self.state.is_admin():
            # Специалист строит граф с уже заданным администратором τ.
            tau = float(self.state.tau_triples)
            self.tau_spin.blockSignals(True)
            self.tau_spin.setValue(tau)
            self.tau_spin.blockSignals(False)
        elif self.state.tau_triples_auto:
            displayed = self.tau_spin.textFromValue(float(self.state.tau_triples))
            if self.tau_spin.textFromValue(tau) == displayed:
                tau = float(self.state.tau_triples)
        if not (0.0 <= tau <= 1.0):
            QMessageBox.warning(
                self,
                "Порог τ",
                f"Порог τ должен быть в [0; 1], получено: {tau}",
            )
            return

        result = self.state.pipeline_result or {}
        vu_th = result.get("matches_vu_th") or []
        vu_tt = result.get("matches_vu_tt") or []
        th_tt = result.get("matches_th_tt") or []
        scores_vu_tt = result.get("scores_vu_tt") or {}
        scores_th_tt = result.get("scores_th_tt") or {}
        if not vu_th:
            QMessageBox.warning(
                self,
                "Граф",
                "В результате нет пар VU–TH для построения троек.",
            )
            return

        if self.state.is_admin() and abs(tau - float(self.state.tau_triples)) > 1e-12:
            self.state.tau_triples_auto = (
                abs(tau - default_tau_triples(self.state.model)) < 1e-12
            )
            self.state.audit_event(
                "tau_triples_change",
                entity_type="graph",
                details={"tau_triples": tau},
            )
        self.state.tau_triples = tau
        self.state.audit_event(
            "graph_rebuild",
            entity_type="graph",
            details={"tau_triples": tau},
        )
        self.busy_label.setText("Построение…")
        self._set_busy(True)
        self.status_message.emit(f"Построение графа G' с τ={tau:.4f}…")

        worker = GraphRebuildWorker(
            matches_vu_th=list(vu_th),
            matches_vu_tt=list(vu_tt),
            matches_th_tt=list(th_tt),
            tau_triples=tau,
            scores_vu_tt=scores_vu_tt,
            scores_th_tt=scores_th_tt,
            parent=self,
        )
        worker.signals.progress.connect(self._on_progress)
        worker.signals.error.connect(self._on_error)
        worker.signals.finished.connect(self._on_finished)
        worker.finished.connect(self._on_thread_finished)
        self._worker = worker
        worker.start()

    def _on_progress(self, percent: int, message: str) -> None:
        text = message or f"{percent}%"
        self.busy_label.setText(text)
        self.status_message.emit(text)

    def _on_error(self, message: str) -> None:
        self.busy_label.setText("Ошибка")
        self.status_message.emit("Ошибка построения графа")
        QMessageBox.critical(self, "Ошибка графа", message)

    def _on_finished(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        triples = data.get("triples")
        graph = data.get("graph")
        if graph is None or triples is None:
            self._on_error("Рабочий поток вернул пустой граф.")
            return

        tau = float(data.get("tau_triples", self.state.tau_triples))
        self.state.tau_triples = tau
        if self.state.pipeline_result is not None:
            self.state.pipeline_result["triples"] = triples
            self.state.pipeline_result["graph"] = graph
            params = self.state.pipeline_result.setdefault("params", {})
            params["tau_triples"] = {
                "vu_th": tau,
                "vu_tt": tau,
                "th_tt": tau,
            }

        # Сохранить GraphML рядом с остальным out/
        out_dir = self.state.out_dir or (
            Path(__file__).resolve().parents[1] / "out"
        )
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            nx.write_graphml(graph, out_dir / "scenario.graphml")
        except OSError:
            pass

        self._current_graph = graph
        self.busy_label.setText("Готово")
        self.refresh()
        self.graph_changed.emit()
        msg = (
            f"Граф G': троек={data.get('n_triples', len(triples))}, "
            f"ниже порога={data.get('n_support', 0)}, "
            f"вершин={data.get('n_nodes', graph.number_of_nodes())}, "
            f"рёбер={data.get('n_edges', graph.number_of_edges())}, "
            f"τ={tau:.4f}"
        )
        self.status_message.emit(msg)

    def _on_thread_finished(self) -> None:
        self._worker = None
        self._set_busy(False)
        if not self.busy_label.text().startswith("Ошибка"):
            self.busy_label.setText("")

    def _export(self) -> None:
        graph = self._view_graph()
        if graph is None or graph.number_of_nodes() == 0:
            QMessageBox.information(
                self,
                "Экспорт",
                "Нет графа для экспорта. Нажмите «Построить».",
            )
            return

        out_dir = self.state.out_dir or (
            Path(__file__).resolve().parents[1] / "out"
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        default_path = str(out_dir / "scenario.graphml")
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Экспорт графа G'",
            default_path,
            "GraphML (*.graphml);;PNG (*.png);;HTML (*.html)",
        )
        if not path:
            return

        path_obj = Path(path)
        filt = (selected_filter or "").lower()
        suffix = path_obj.suffix.lower()

        try:
            if "png" in filt or suffix == ".png":
                if suffix != ".png":
                    path_obj = path_obj.with_suffix(".png")
                self._export_png(path_obj, graph)
            elif "html" in filt or suffix == ".html":
                if suffix != ".html":
                    path_obj = path_obj.with_suffix(".html")
                _export_html(graph, path_obj)
            else:
                if suffix != ".graphml":
                    path_obj = path_obj.with_suffix(".graphml")
                nx.write_graphml(graph, path_obj)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(
                self, "Экспорт", f"Не удалось сохранить файл:\n{exc}"
            )
            return

        self.status_message.emit(f"Граф экспортирован: {path_obj}")
        QMessageBox.information(
            self, "Экспорт", f"Граф записан в:\n{path_obj}"
        )

    def _export_png(self, path: Path, graph: nx.Graph) -> None:
        fig = self._figure
        if fig is None:
            fig = _draw_graph_figure(graph)
        fig.savefig(path, dpi=150, bbox_inches="tight", facecolor="white")
