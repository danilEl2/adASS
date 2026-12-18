"""Матрицы семантической близости и приоритизация."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

import numpy as np

from .vectorize import VectorSpace, cosine_matrix, subset_rows

# Нормировка сырого косинуса TF-IDF: s(c) = c / (c + β), строго возрастает, s(0)=0.
# s >= 0,7  <=>  c >= 0,07. Это не косинус Doc2Vec из диссертации.
SCORE_BETA = 0.03

# Демонстрационный TF-IDF. Пары не отсекаются до экспертной валидации.
# Порог 0,7 на балле s соответствует сырому косинусу 0,07 и режет пары 0,04–0,13.
DEFAULT_TAU = 0.0
# Один порог на все три ребра тройки (и на min_score).
# 0,85 на балле s — сырой косинус около 0,17; тройки демо-корпуса (0,02–0,08) пропадают.
DEFAULT_TAU_TRIPLES = 0.02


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
