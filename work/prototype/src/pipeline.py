"""Конвейер метода сопоставления VU–TT–TH."""

from __future__ import annotations

import csv
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import networkx as nx
import numpy as np

from .fstec_ids import apply_fstec_tactic_ids
from .graph_builder import KIND_TRIPLE, build_graph, find_triples, link_pairs
from .similarity import (
    DEFAULT_TAU,
    DEFAULT_TAU_TRIPLES,
    SCORE_BETA,
    RankedMatch,
    build_relation_matrix,
    evaluate_against_expert,
    normalize_matrix,
    positive_score_map,
    relative_delta_for,
    relax_tau_triples_if_no_triple,
    top_k_matches,
    uses_relative_fill,
)
from .host_sanitize import sanitize_corpus_payload
from .vectorize import build_vector_space, save_embeddings


def load_corpus(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Файл корпуса не найден: {path}")
    if path.stat().st_size == 0:
        raise ValueError(f"Пустой файл корпуса: {path}")
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    for key in ("vulnerabilities", "threats", "tactics"):
        if key not in data or not isinstance(data[key], list):
            raise ValueError(
                f"Некорректная структура корпуса: ожидается список в поле {key!r}"
            )
    return sanitize_corpus_payload(data)


def run_pipeline(
    corpus: Dict[str, Any],
    top_k: int = 5,
    threshold: float = DEFAULT_TAU,
    theta_vu_th: float = DEFAULT_TAU_TRIPLES,
    theta_vu_tt: float = DEFAULT_TAU_TRIPLES,
    theta_th_tt: float = DEFAULT_TAU_TRIPLES,
    model: str = "tfidf",
    seed: int = 42,
    adapt_tau_triples: bool = False,
) -> Dict[str, Any]:
    if not (0.0 <= threshold <= 1.0):
        raise ValueError(f"Порог τ должен быть в [0; 1], получено: {threshold}")
    for name, val in (
        ("theta_vu_th", theta_vu_th),
        ("theta_vu_tt", theta_vu_tt),
        ("theta_th_tt", theta_th_tt),
    ):
        if not (0.0 <= val <= 1.0):
            raise ValueError(f"Порог {name} должен быть в [0; 1], получено: {val}")

    np.random.seed(seed)
    apply_fstec_tactic_ids(corpus)

    vulns = corpus["vulnerabilities"]
    threats = corpus["threats"]
    tactics = corpus["tactics"]
    if not vulns or not threats or not tactics:
        raise ValueError("Корпус пуст: нужны непустые vulnerabilities, threats, tactics")

    ids: List[str] = []
    texts: List[str] = []
    kinds: List[str] = []
    for item, kind in (
        *((v, "vulnerability") for v in vulns),
        *((t, "threat") for t in threats),
        *((t, "tactic") for t in tactics),
    ):
        ids.append(item["id"])
        text = item.get("text") or item.get("description") or item.get("raw_text") or ""
        name = item.get("name") or ""
        texts.append(f"{name} {text}".strip())
        kinds.append(kind)

    space = build_vector_space(ids, texts, kinds, model=model)

    vu_ids, th_ids, m_vu_th = build_relation_matrix(space, "vulnerability", "threat")
    vu_ids_tt, tt_ids, m_vu_tt = build_relation_matrix(space, "vulnerability", "tactic")
    th_ids2, tt_ids2, m_th_tt = build_relation_matrix(space, "threat", "tactic")
    m_vu_th = normalize_matrix(m_vu_th)
    m_vu_tt = normalize_matrix(m_vu_tt)
    m_th_tt = normalize_matrix(m_th_tt)
    scores_vu_tt = positive_score_map(vu_ids_tt, tt_ids, m_vu_tt)
    scores_th_tt = positive_score_map(th_ids2, tt_ids2, m_th_tt)
    relative_fill = uses_relative_fill(model)
    relative_delta = relative_delta_for(model)

    matches_vu_th = top_k_matches(
        vu_ids,
        th_ids,
        m_vu_th,
        "vu-th",
        top_k=top_k,
        threshold=threshold,
        relative_fill=relative_fill,
        relative_delta=relative_delta,
    )
    # Добор слабых кандидатов — только для угроз по уязвимости (задание 21.12).
    matches_vu_tt = top_k_matches(
        vu_ids,
        tt_ids,
        m_vu_tt,
        "vu-tt",
        top_k=top_k,
        threshold=threshold,
        relative_fill=False,
    )
    matches_th_tt = top_k_matches(
        th_ids2,
        tt_ids2,
        m_th_tt,
        "th-tt",
        top_k=top_k,
        threshold=threshold,
        relative_fill=False,
    )

    theta_requested = {
        "vu_th": float(theta_vu_th),
        "vu_tt": float(theta_vu_tt),
        "th_tt": float(theta_th_tt),
    }
    tau_triples_adapted = False
    triples = link_pairs(
        matches_vu_th,
        matches_vu_tt,
        matches_th_tt,
        scores_vu_tt,
        scores_th_tt,
        theta_vu_th=theta_vu_th,
        theta_vu_tt=theta_vu_tt,
        theta_th_tt=theta_th_tt,
    )
    same_theta = theta_vu_th == theta_vu_tt == theta_th_tt
    if adapt_tau_triples and same_theta and not any(t.kind == KIND_TRIPLE for t in triples):
        candidates = find_triples(
            matches_vu_th,
            matches_vu_tt,
            matches_th_tt,
            theta_vu_th=0.0,
            theta_vu_tt=0.0,
            theta_th_tt=0.0,
        )
        relaxed = relax_tau_triples_if_no_triple(
            [t.min_score for t in candidates],
            theta_vu_th,
        )
        if relaxed < theta_vu_th:
            theta_vu_th = theta_vu_tt = theta_th_tt = relaxed
            tau_triples_adapted = True
            triples = link_pairs(
                matches_vu_th,
                matches_vu_tt,
                matches_th_tt,
                scores_vu_tt,
                scores_th_tt,
                theta_vu_th=theta_vu_th,
                theta_vu_tt=theta_vu_tt,
                theta_th_tt=theta_th_tt,
            )
    graph = build_graph(triples)

    expert_pairs = [
        (e["vulnerability"], e["threat"]) for e in corpus.get("expert_links", [])
    ]
    # Метрики только по VU с разметкой (частичная разметка расширенного корпуса).
    labeled_vu = {v for v, _ in expert_pairs}
    eval_vul_ids = (
        [v["id"] for v in vulns if v["id"] in labeled_vu]
        if labeled_vu
        else [v["id"] for v in vulns]
    )

    # Для метрик берём top-2 угрозы на каждую размеченную VU.
    pred_pairs = set()
    per_vu: Dict[str, List[RankedMatch]] = {}
    for m in matches_vu_th:
        if labeled_vu and m.source_id not in labeled_vu:
            continue
        per_vu.setdefault(m.source_id, []).append(m)
    for vu in per_vu:
        per_vu[vu] = sorted(per_vu[vu], key=lambda x: x.score, reverse=True)
    for rows in per_vu.values():
        for m in rows[:2]:
            pred_pairs.add((m.source_id, m.target_id))

    metrics = evaluate_against_expert(
        sorted(pred_pairs),
        expert_pairs,
        eval_vul_ids,
        [t["id"] for t in threats],
        ranked_by_vu=per_vu,
    )

    return {
        "matches_vu_th": matches_vu_th,
        "matches_vu_tt": matches_vu_tt,
        "matches_th_tt": matches_th_tt,
        "triples": triples,
        "graph": graph,
        "metrics": metrics,
        "space": space,
        "scores_vu_tt": scores_vu_tt,
        "scores_th_tt": scores_th_tt,
        "params": {
            "model": model,
            "top_k": top_k,
            "tau": threshold,
            "score": "c/(c+beta)",
            "score_beta": SCORE_BETA,
            "relative_fill": relative_fill,
            "relative_delta": relative_delta,
            "tau_triples": {
                "vu_th": theta_vu_th,
                "vu_tt": theta_vu_tt,
                "th_tt": theta_th_tt,
            },
            "tau_triples_requested": theta_requested,
            "tau_triples_adapted": tau_triples_adapted,
            "seed": seed,
        },
    }


def _write_matches_md(path: Path, matches: List[RankedMatch], title: str) -> None:
    lines = [f"# {title}", "", "| Источник | Цель | s |", "| --- | --- | ---: |"]
    for m in matches:
        lines.append(f"| {m.source_id} | {m.target_id} | {m.score:.4f} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_matches_csv(path: Path, matches: List[RankedMatch]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["source_id", "target_id", "score", "relation"])
        for m in matches:
            writer.writerow([m.source_id, m.target_id, f"{m.score:.6f}", m.relation])


def export_results(result: Dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    _write_matches_md(out_dir / "matches_vu_th.md", result["matches_vu_th"], "Сопоставление VU–TH")
    _write_matches_md(out_dir / "matches_vu_tt.md", result["matches_vu_tt"], "Сопоставление VU–TT")
    _write_matches_md(out_dir / "matches_th_tt.md", result["matches_th_tt"], "Сопоставление TH–TT")
    _write_matches_csv(out_dir / "matches_vu_th.csv", result["matches_vu_th"])
    _write_matches_csv(out_dir / "matches_vu_tt.csv", result["matches_vu_tt"])
    _write_matches_csv(out_dir / "matches_th_tt.csv", result["matches_th_tt"])

    triples_path = out_dir / "triples.csv"
    with triples_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "vulnerability",
                "threat",
                "tactic",
                "score_vu_th",
                "score_vu_tt",
                "score_th_tt",
                "min_score",
                "kind",
            ]
        )
        for t in result["triples"]:
            writer.writerow(
                [
                    t.vulnerability,
                    t.threat,
                    t.tactic,
                    f"{t.score_vu_th:.4f}",
                    f"{t.score_vu_tt:.4f}",
                    f"{t.score_th_tt:.4f}",
                    f"{t.min_score:.4f}",
                    t.kind,
                ]
            )

    graph: nx.Graph = result["graph"]
    nx.write_graphml(graph, out_dir / "scenario.graphml")

    space = result.get("space")
    if space is not None:
        save_embeddings(str(out_dir / "embeddings.npz"), space)

    metrics_path = out_dir / "metrics.json"
    metrics_path.write_text(
        json.dumps(result["metrics"], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    params = result.get("params", {})
    from . import __version__

    versions = {
        "SVU": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "numpy": np.__version__,
    }
    try:
        import sklearn  # noqa: WPS433

        versions["scikit-learn"] = sklearn.__version__
    except Exception:  # noqa: BLE001
        pass
    try:
        import networkx as _nx  # noqa: WPS433

        versions["networkx"] = _nx.__version__
    except Exception:  # noqa: BLE001
        pass

    summary = [
        "# Результаты прогона прототипа",
        "",
        f"Время (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
        "## Параметры",
        "",
        f"- model: `{params.get('model', 'tfidf')}`",
        f"- top_k: `{params.get('top_k')}`",
        f"- tau: `{params.get('tau')}`",
        f"- score: `{params.get('score')}` beta=`{params.get('score_beta')}`",
        f"- relative_fill: `{params.get('relative_fill')}`",
        f"- relative_delta: `{params.get('relative_delta')}`",
        f"- tau_triples: `{params.get('tau_triples')}`",
        f"- tau_triples_adapted: `{params.get('tau_triples_adapted', False)}`",
        f"- seed: `{params.get('seed')}`",
        "",
        "## Версии",
        "",
    ]
    for k, v in versions.items():
        summary.append(f"- {k}: `{v}`")
    summary.extend(
        [
            "",
            "## Метрики (VU–TH vs экспертная разметка)",
            "",
            "| Метрика | Значение |",
            "| --- | ---: |",
        ]
    )
    for key in ("accuracy", "precision", "recall", "f1", "mrr"):
        if key in result["metrics"]:
            summary.append(f"| {key} | {result['metrics'][key]:.4f} |")
    summary.extend(
        [
            "",
            f"Число троек Vul–Th–TT: **{len(result['triples'])}**",
            f"Вершин графа: **{graph.number_of_nodes()}**, рёбер: **{graph.number_of_edges()}**",
            "",
            "Файлы: `matches_*.md/.csv`, `triples.csv`, `scenario.graphml`, `embeddings.npz`, `metrics.json`.",
            "",
            "## Негативное тестирование",
            "",
            "Отдельно: `python -m src.negative_tests` (результаты — в выводе и при желании в `out/negative_tests.md`).",
            "",
        ]
    )
    (out_dir / "summary.md").write_text("\n".join(summary), encoding="utf-8")
