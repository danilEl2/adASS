"""Построение и прореживание графа сценария VU–TT–TH."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

import networkx as nx

from .similarity import DEFAULT_TAU_TRIPLES, RankedMatch


KIND_TRIPLE = "triple"
KIND_SUPPORT = "support"
KIND_SUPPORT_OUTSIDE_TOPK = "support_outside_topk"

_MARK = {
    KIND_SUPPORT: "ниже порога",
    KIND_SUPPORT_OUTSIDE_TOPK: "ниже порога, вне верхних k",
}


@dataclass
class Triple:
    vulnerability: str
    threat: str
    tactic: str
    score_vu_th: float
    score_vu_tt: float
    score_th_tt: float
    kind: str = KIND_TRIPLE

    @property
    def min_score(self) -> float:
        return min(self.score_vu_th, self.score_vu_tt, self.score_th_tt)

    @property
    def is_support(self) -> bool:
        return self.kind != KIND_TRIPLE


def tactic_label(triple: Triple) -> str:
    """Подпись техники в отчёте: у связи ниже порога есть пометка, у тройки — нет."""
    mark = _MARK.get(triple.kind)
    if not mark:
        return triple.tactic
    return f"{triple.tactic} ({mark})"


def _index_scores(matches: Sequence[RankedMatch]) -> Dict[Tuple[str, str], float]:
    return {(m.source_id, m.target_id): m.score for m in matches}


def find_triples(
    vu_th: Sequence[RankedMatch],
    vu_tt: Sequence[RankedMatch],
    th_tt: Sequence[RankedMatch],
    theta_vu_th: float = DEFAULT_TAU_TRIPLES,
    theta_vu_tt: float = DEFAULT_TAU_TRIPLES,
    theta_th_tt: float = DEFAULT_TAU_TRIPLES,
) -> List[Triple]:
    """
    Правило троек Vul–Th–TT: все три парные близости не ниже порогов.

    Пороги сравниваются с нормированным баллом s(c), не с сырым косинусом.
    Нулевая близость тройку не образует.
    """
    s_vu_th = _index_scores(vu_th)
    s_vu_tt = _index_scores(vu_tt)
    # th_tt: source=threat, target=tactic  OR we store as th->tt
    s_th_tt = _index_scores(th_tt)

    vulns = {m.source_id for m in vu_th} | {m.source_id for m in vu_tt}
    threats = {m.target_id for m in vu_th}
    tactics = {m.target_id for m in vu_tt}

    triples: List[Triple] = []
    for vu in vulns:
        for th in threats:
            w1 = s_vu_th.get((vu, th))
            if w1 is None or w1 <= 0.0 or w1 < theta_vu_th:
                continue
            for tt in tactics:
                w2 = s_vu_tt.get((vu, tt))
                w3 = s_th_tt.get((th, tt))
                if w2 is None or w3 is None:
                    continue
                if w2 <= 0.0 or w3 <= 0.0:
                    continue
                if w2 < theta_vu_tt or w3 < theta_th_tt:
                    continue
                triples.append(
                    Triple(
                        vulnerability=vu,
                        threat=th,
                        tactic=tt,
                        score_vu_th=w1,
                        score_vu_tt=w2,
                        score_th_tt=w3,
                    )
                )
    triples.sort(key=lambda t: t.min_score, reverse=True)
    return triples


def _ids_by_source(matches: Sequence[RankedMatch]) -> Dict[str, set[str]]:
    out: Dict[str, set[str]] = {}
    for match in matches:
        out.setdefault(match.source_id, set()).add(match.target_id)
    return out


def select_supports(
    pairs: Sequence[Tuple[str, str]],
    triples: Sequence[Triple],
    sim_vu_tt: Dict[str, Dict[str, float]],
    sim_th_tt: Dict[str, Dict[str, float]],
    *,
    theta_vu_tt: float,
    theta_th_tt: float,
    pair_scores: Dict[Tuple[str, str], float] | None = None,
    top_k_vu: Dict[str, set[str]] | None = None,
    top_k_th: Dict[str, set[str]] | None = None,
) -> List[Triple]:
    """Вариант G: если тройки нет, одна техника t* = argmax min(sim(v,t), sim(h,t)).

    Поиск по всему справочнику. Нулевой минимум ниже порога не ставим.
    Связь ниже порога не заменяет уже прошедшие тройки.
    """
    covered = {(t.vulnerability, t.threat) for t in triples}
    vu_top = top_k_vu or {}
    th_top = top_k_th or {}
    supports: List[Triple] = []
    seen: set[Tuple[str, str]] = set()
    for vu, th in pairs:
        key = (vu, th)
        if key in covered or key in seen:
            continue
        seen.add(key)
        left_row = sim_vu_tt.get(vu) or {}
        right_row = sim_th_tt.get(th) or {}
        common = left_row.keys() & right_row.keys()
        if not common:
            continue
        tactic = min(common, key=lambda tid: (-min(left_row[tid], right_row[tid]), tid))
        left = float(left_row[tactic])
        right = float(right_row[tactic])
        if min(left, right) <= 0.0:
            continue
        in_top = tactic in vu_top.get(vu, set()) and tactic in th_top.get(th, set())
        above = left >= theta_vu_tt and right >= theta_th_tt
        kind = (
            KIND_SUPPORT_OUTSIDE_TOPK
            if above and not in_top
            else KIND_SUPPORT
        )
        score_pair = float((pair_scores or {}).get(key, min(left, right)))
        supports.append(
            Triple(
                vulnerability=vu,
                threat=th,
                tactic=tactic,
                score_vu_th=score_pair,
                score_vu_tt=left,
                score_th_tt=right,
                kind=kind,
            )
        )
    supports.sort(key=lambda t: t.min_score, reverse=True)
    return supports


def link_pairs(
    vu_th: Sequence[RankedMatch],
    vu_tt: Sequence[RankedMatch],
    th_tt: Sequence[RankedMatch],
    sim_vu_tt: Dict[str, Dict[str, float]],
    sim_th_tt: Dict[str, Dict[str, float]],
    *,
    theta_vu_th: float,
    theta_vu_tt: float,
    theta_th_tt: float,
) -> List[Triple]:
    """Тройки выше порога и одна техника ниже порога на пару без тройки."""
    triples = find_triples(
        vu_th,
        vu_tt,
        th_tt,
        theta_vu_th=theta_vu_th,
        theta_vu_tt=theta_vu_tt,
        theta_th_tt=theta_th_tt,
    )
    pair_scores = {(m.source_id, m.target_id): m.score for m in vu_th}
    supports = select_supports(
        list(pair_scores),
        triples,
        sim_vu_tt,
        sim_th_tt,
        theta_vu_tt=theta_vu_tt,
        theta_th_tt=theta_th_tt,
        pair_scores=pair_scores,
        top_k_vu=_ids_by_source(vu_tt),
        top_k_th=_ids_by_source(th_tt),
    )
    return triples + supports


def _put_edge(
    graph: nx.Graph,
    left: str,
    right: str,
    *,
    weight: float,
    relation: str,
    support: bool,
) -> None:
    """Ребро тройки не затирается более поздней связью ниже порога той же пары."""
    if graph.has_edge(left, right):
        data = graph.edges[left, right]
        if data.get("support") and not support:
            data["support"] = False
            data["weight"] = weight
            data["relation"] = relation
        return
    graph.add_edge(
        left,
        right,
        weight=weight,
        relation=relation,
        support=bool(support),
    )


def build_graph(
    triples: Iterable[Triple],
    extra_edges: Sequence[RankedMatch] | None = None,
) -> nx.Graph:
    g = nx.Graph()
    ordered = sorted(triples, key=lambda t: t.is_support)
    for t in ordered:
        g.add_node(t.vulnerability, kind="vulnerability")
        g.add_node(t.threat, kind="threat")
        g.add_node(t.tactic, kind="tactic")
        _put_edge(
            g,
            t.vulnerability,
            t.threat,
            weight=t.score_vu_th,
            relation="vu-th",
            support=False,
        )
        _put_edge(
            g,
            t.vulnerability,
            t.tactic,
            weight=t.score_vu_tt,
            relation="vu-tt",
            support=t.is_support,
        )
        _put_edge(
            g,
            t.threat,
            t.tactic,
            weight=t.score_th_tt,
            relation="th-tt",
            support=t.is_support,
        )

    if extra_edges:
        for m in extra_edges:
            if not g.has_node(m.source_id):
                g.add_node(m.source_id, kind=m.relation.split("-")[0])
            if not g.has_node(m.target_id):
                g.add_node(m.target_id, kind=m.relation.split("-")[-1])
            if not g.has_edge(m.source_id, m.target_id):
                g.add_edge(
                    m.source_id,
                    m.target_id,
                    weight=m.score,
                    relation=m.relation,
                )
    return g
