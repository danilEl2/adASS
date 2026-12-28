"""Матрицы семантической близости и приоритизация."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

import numpy as np

from .vectorize import VectorSpace, cosine_matrix, subset_rows

# Нормировка сырого косинуса: s(c) = c / (c + β), строго возрастает, s(0)=0.
# Порог и выдача сравниваются с баллом s, не с сырым косинусом.
# TF-IDF на демо: рабочие пары s около 0,70–0,90; τ = 0,60 оставляет кандидатов.
# SBERT: s лежит около 0,966–0,968, поэтому абсолютный τ = 0,80 пары не отсекает.
SCORE_BETA = 0.03
DEFAULT_TAU = 0.60
DEFAULT_TAU_TRIPLES = 0.40
SBERT_RELATIVE_MIN = 0.60
# Для каждой VU оставляем пары с s ≥ s_max − Δ: абсолютный 0,80 хвост SBERT не режет.
SBERT_RELATIVE_DELTA = 0.002

_MODEL_TAU = {
    "tfidf": 0.60,
    "tf-idf": 0.60,
    "sbert": 0.80,
    "sentencerubert": 0.80,
    "rubert": 0.80,
    "transformer": 0.80,
}
# Эквивалент прежних порогов косинуса 0,02 / 0,85 на шкале s.
# ruBERT стартует с 0,9635; если этот порог выше всех троек текущей выдачи,
# конвейер снижает его до сильнейших троек корпуса.
_MODEL_TAU_TRIPLES = {
    "tfidf": 0.40,
    "tf-idf": 0.40,
    "sbert": 0.9659,
    "sentencerubert": 0.9659,
    "rubert": 0.9635,
    "transformer": 0.9635,
}
_SBERT_KEYS = {"sbert", "sentencerubert", "rubert", "transformer"}


def _model_key(model: str | None) -> str:
    return (model or "tfidf").lower().strip()


def default_tau(model: str | None = "tfidf") -> float:
    """Порог пар по умолчанию для модели: значение, которое можно выставить в GUI."""
    return float(_MODEL_TAU.get(_model_key(model), DEFAULT_TAU))


def default_tau_triples(model: str | None = "tfidf") -> float:
    """Порог троек по умолчанию для модели."""
    return float(_MODEL_TAU_TRIPLES.get(_model_key(model), DEFAULT_TAU_TRIPLES))


def relax_tau_triples_if_no_triple(min_scores: Sequence[float], tau: float) -> float:
    """Если порог выше всех кандидатов, опустить его до сильнейшей тройки корпуса."""
    values = [float(s) for s in min_scores if float(s) > 0.0]
    requested = float(tau)
    if not values:
        return requested
    if any(score >= requested for score in values):
        return requested
    peak = max(values)
    relaxed = math.floor(peak * 10000 + 1e-9) / 10000.0
    if relaxed <= 0.0 or not any(score >= relaxed for score in values):
        return peak
    return relaxed


def applied_tau_triples(params: Dict[str, Any] | None, fallback: float) -> float:
    """Порог троек, с которым собран текущий граф."""
    raw = (params or {}).get("tau_triples")
    if isinstance(raw, dict) and raw.get("vu_th") is not None:
        return float(raw["vu_th"])
    if raw is not None and not isinstance(raw, dict):
        return float(raw)
    return float(fallback)


def uses_relative_fill(model: str | None) -> bool:
    """Добор слабых кандидатов VU–TH нужен SBERT: абсолютный порог top-k не режет."""
    return _model_key(model) in _SBERT_KEYS


def relative_delta_for(model: str | None) -> float | None:
    """Относительный зазор Δ для SBERT; у TF-IDF относительный порог не применяется."""
    if _model_key(model) in _SBERT_KEYS:
        return SBERT_RELATIVE_DELTA
    return None


def normalize_score(cosine: float) -> float:
    """Нормированный балл s(c) = c / (c + 0,03)."""
    c = float(cosine)
    if c < 0.0:
        c = 0.0
    elif c > 1.0:
        c = 1.0
    return c / (c + SCORE_BETA)


def normalize_matrix(matrix: np.ndarray) -> np.ndarray:
    """Та же нормировка по всем элементам матрицы косинусов."""
    clipped = np.clip(matrix, 0.0, 1.0)
    return clipped / (clipped + SCORE_BETA)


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
    *,
    relative_fill: bool = False,
    relative_min: float = SBERT_RELATIVE_MIN,
    relative_delta: float | None = None,
) -> List[RankedMatch]:
    matches: List[RankedMatch] = []
    extra_k = max(int(top_k), 0)
    use_relative = relative_delta is not None and float(relative_delta) >= 0.0
    delta = float(relative_delta) if use_relative else 0.0
    for i, src in enumerate(left_ids):
        row = matrix[i]
        order = np.argsort(-row)
        s_max = float(np.max(row)) if row.size else 0.0
        # Абсолютный τ и относительный s_max − Δ действуют вместе.
        row_threshold = float(threshold)
        fill_floor = float(relative_min)
        if use_relative and s_max > 0.0:
            rel_floor = s_max - delta
            row_threshold = max(row_threshold, rel_floor)
            fill_floor = max(fill_floor, rel_floor)
        taken = 0
        kept_scores: List[float] = []
        for j in order:
            score = float(row[j])
            # Ноль — нет общих признаков; в выдачу не берём даже при пороге 0.
            if score <= 0.0 or score < row_threshold:
                break
            matches.append(
                RankedMatch(
                    source_id=src,
                    target_id=right_ids[j],
                    score=score,
                    relation=relation,
                )
            )
            kept_scores.append(score)
            taken += 1
            if taken >= top_k:
                break
        # Если абсолютный порог не снял ни одного из top-k, добираем следующих
        # кандидатов с меньшим сходством, но не ниже fill_floor.
        if (
            relative_fill
            and extra_k > 0
            and taken >= top_k
            and kept_scores
            and all(s >= threshold for s in kept_scores)
        ):
            extra = 0
            start = taken
            for j in order[start:]:
                score = float(row[j])
                if score <= 0.0 or score < fill_floor:
                    break
                matches.append(
                    RankedMatch(
                        source_id=src,
                        target_id=right_ids[j],
                        score=score,
                        relation=relation,
                    )
                )
                extra += 1
                if extra >= extra_k:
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
