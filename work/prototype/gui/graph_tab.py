"""Экран графа сценария G' (VU–TT–TH): визуализация, τ, экспорт."""

from __future__ import annotations

from pathlib import Path

import networkx as nx
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDoubleSpinBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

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
            "Нет вершин при текущем пороге τ.\nУменьшите τ и нажмите «Построить».",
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


def _export_pyvis_html(graph: nx.Graph, path: Path) -> None:
    """Опциональный HTML через pyvis (если пакет установлен)."""
    try:
        from pyvis.network import Network
    except ImportError as exc:
        raise RuntimeError(
            "Пакет pyvis не установлен. Экспортируйте GraphML/PNG "
            "или установите: pip install pyvis"
        ) from exc

    net = Network(
        height="700px",
        width="100%",
        bgcolor="#ffffff",
        font_color="#111111",
        directed=False,
    )
    net.barnes_hut()
    for node, data in graph.nodes(data=True):
        kind = data.get("kind", "")
        net.add_node(
            node,
            label=str(node),
            color=KIND_COLORS.get(kind, "#888888"),
            title=f"{KIND_LABELS.get(kind, kind)}: {node}",
        )
    for u, v, data in graph.edges(data=True):
        weight = float(data.get("weight", 0.0))
        title = f"{data.get('relation', '')}: {weight:.4f}"
        if data.get("support"):
            title = f"{title}; ниже порога"
        net.add_edge(u, v, value=weight, title=title)
    net.write_html(str(path), open_browser=False, notebook=False)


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
        self.tau_spin.setDecimals(2)
        self.tau_spin.setValue(self.state.tau_triples)
        self.tau_spin.setToolTip(
            "Порог троек по нормированному баллу s = c / (c + 0,03), "
            "где c — сырой косинус TF-IDF. "
            "Порог 0,85 соответствует сырому косинусу около 0,17. "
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
        self.summary.setText(
            f"Сводка: троек — {len(triples)} · "
            f"вершин — {graph.number_of_nodes()} · "
            f"рёбер — {graph.number_of_edges()} · "
            f"τ={self.state.tau_triples:.2f}"
        )
        self.export_btn.setEnabled(graph.number_of_nodes() > 0)
        self._render(graph)
        self._set_busy(False)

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
        self.export_btn.setEnabled(
            not busy and self._current_graph is not None
            and self._current_graph.number_of_nodes() > 0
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
        self.status_message.emit(f"Построение графа G' с τ={tau:.2f}…")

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
            f"τ={tau:.2f}"
        )
        self.status_message.emit(msg)

    def _on_thread_finished(self) -> None:
        self._worker = None
        self._set_busy(False)
        if not self.busy_label.text().startswith("Ошибка"):
            self.busy_label.setText("")

    def _export(self) -> None:
        graph = self._current_graph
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
            "GraphML (*.graphml);;PNG (*.png);;HTML pyvis (*.html)",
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
                _export_pyvis_html(graph, path_obj)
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
