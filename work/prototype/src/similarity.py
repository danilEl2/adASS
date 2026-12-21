"""Матрицы семантической близости и приоритизация."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

import numpy as np

from .vectorize import VectorSpace, cosine_matrix, subset_rows

# Порог сравнивается с косинусом L2-нормированных векторов, без пересчёта шкалы.
# TF-IDF на демо: рабочие пары около 0,07–0,13; 0,70 не оставляет ни одной пары.
# SBERT: косинус лежит около 0,79–0,91, поэтому порог 0,70 пары не отсекает.
DEFAULT_TAU = 0.07
DEFAULT_TAU_TRIPLES = 0.02

_MODEL_TAU = {
    "tfidf": 0.07,
    "tf-idf": 0.07,
    "sbert": 0.88,
    "sentencerubert": 0.88,
    "rubert": 0.88,
    "transformer": 0.88,
}
_MODEL_TAU_TRIPLES = {
    "tfidf": 0.02,
    "tf-idf": 0.02,
    "sbert": 0.85,
    "sentencerubert": 0.85,
    "rubert": 0.85,
    "transformer": 0.85,
}


def _model_key(model: str | None) -> str:
    return (model or "tfidf").lower().strip()


def default_tau(model: str | None = "tfidf") -> float:
    """Порог пар по умолчанию для модели: значение, которое можно выставить в GUI."""
    return float(_MODEL_TAU.get(_model_key(model), DEFAULT_TAU))


def default_tau_triples(model: str | None = "tfidf") -> float:
    """Порог троек по умолчанию для модели."""
    return float(_MODEL_TAU_TRIPLES.get(_model_key(model), DEFAULT_TAU_TRIPLES))


@dataclass
class RankedMatch:
    source_id: str
    target_id: str
    score: float
    relation: str


def build_relation_matrix(
    space: VectorSpace,
    left_kind: str,
    right_kind: str,
) -> Tuple[List[str], List[str], np.ndarray]:
    left_ids, left_mat = subset_rows(space, left_kind)
    right_ids, right_mat = subset_rows(space, right_kind)
    return left_ids, right_ids, cosine_matrix(left_mat, right_mat)


def positive_score_map(
    left_ids: Sequence[str],
    right_ids: Sequence[str],
    matrix: np.ndarray,
) -> Dict[str, Dict[str, float]]:
    """Полный словарь положительных баллов: нулевая близость связью не является."""
    out: Dict[str, Dict[str, float]] = {}
    for i, src in enumerate(left_ids):
        row: Dict[str, float] = {}
        for j, dst in enumerate(right_ids):
            val = float(matrix[i, j])
            if val > 0.0:
                row[dst] = val
        out[src] = row
    return out


def top_k_matches(
    left_ids: Sequence[str],
    right_ids: Sequence[str],
    matrix: np.ndarray,
    relation: str,
    top_k: int = 10,
    threshold: float = 0.0,
) -> List[RankedMatch]:
    matches: List[RankedMatch] = []
    for i, src in enumerate(left_ids):
        row = matrix[i]
        order = np.argsort(-row)
        taken = 0
        for j in order:
            score = float(row[j])
            # Ноль — нет общих признаков; в выдачу не берём даже при пороге 0.
            if score <= 0.0 or score < threshold:
                break
            matches.append(
                RankedMatch(
                    source_id=src,
                    target_id=right_ids[j],
                    score=score,
                    relation=relation,
                )
            )
            taken += 1
            if taken >= top_k:
                break
    return matches


def score_lookup(matches: Sequence[RankedMatch]) -> Dict[Tuple[str, str], float]:
    return {(m.source_id, m.target_id): m.score for m in matches}


def mean_reciprocal_rank(
    ranked_by_vu: Dict[str, List[RankedMatch]],
    expert_pairs: Sequence[Tuple[str, str]],
) -> float:
    """MRR: средний обратный ранг первой верной угрозы в выдаче по VU."""
    gold_by_vu: Dict[str, set[str]] = {}
    for v, t in expert_pairs:
        gold_by_vu.setdefault(v, set()).add(t)
    if not gold_by_vu:
        return 0.0
    rr_sum = 0.0
    n = 0
    for vu, gold in gold_by_vu.items():
        ranked = ranked_by_vu.get(vu, [])
        rank = None
        for i, m in enumerate(ranked, start=1):
            if m.target_id in gold:
                rank = i
                break
        if rank is not None:
            rr_sum += 1.0 / rank
        n += 1
    return rr_sum / n if n else 0.0


def evaluate_against_expert(
    predicted_pairs: Sequence[Tuple[str, str]],
    expert_pairs: Sequence[Tuple[str, str]],
    all_vul_ids: Sequence[str],
    all_threat_ids: Sequence[str],
    *,
    ranked_by_vu: Dict[str, List[RankedMatch]] | None = None,
) -> Dict[str, float]:
    """Бинарная оценка на пространстве пар VU–TH (+ опционально MRR)."""
    pred = set(predicted_pairs)
    gold = set(expert_pairs)
    universe = {(v, t) for v in all_vul_ids for t in all_threat_ids}

    tp = len(pred & gold)
    fp = len(pred - gold)
    fn = len(gold - pred)
    tn = len(universe) - tp - fp - fn

    accuracy = (tp + tn) / len(universe) if universe else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    mrr = (
        mean_reciprocal_rank(ranked_by_vu, expert_pairs)
        if ranked_by_vu is not None
        else 0.0
    )
    return {
        "tp": float(tp),
        "fp": float(fp),
        "fn": float(fn),
        "tn": float(tn),
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "mrr": mrr,
    }
