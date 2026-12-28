"""Цветовая шкала балла s: от порога τ и распределения текущей выдачи."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from PySide6.QtGui import QColor

# Те же заливки, что раньше стояли в таблицах сопоставления и отчёта.
COLOR_HIGH = QColor(198, 239, 206)
COLOR_MID = QColor(255, 243, 176)
COLOR_LOW = QColor(220, 220, 220)
# Светлая заливка, поэтому цифры всегда тёмные: в тёмной теме палитры текст иначе белый.
COLOR_SCORE_FG = QColor(20, 20, 20)

# Разница меньше этого порога на шкале s не даёт устойчивого деления на зоны.
MIN_SPREAD = 1e-6


@dataclass(frozen=True)
class ColorScale:
    """Границы зелёной и жёлтой зоны для текущих результатов."""

    high: float
    mid: float
    adaptive: bool
    tau: float

    def zone(self, score: float) -> str:
        value = float(score)
        if value >= self.high:
            return "high"
        if value >= self.mid:
            return "mid"
        return "low"

    def color(self, score: float) -> QColor:
        zone = self.zone(score)
        if zone == "high":
            return COLOR_HIGH
        if zone == "mid":
            return COLOR_MID
        return COLOR_LOW

    def foreground(self) -> QColor:
        return COLOR_SCORE_FG

    def css_class(self, score: float) -> str:
        zone = self.zone(score)
        if zone == "high":
            return "hi"
        if zone == "mid":
            return "mid"
        return "lo"

    def tooltip(self) -> str:
        mode = (
            "по разбросу баллов текущей выдачи"
            if self.adaptive
            else "от порога τ текущей модели"
        )
        return (
            f"Цвет сходства считается {mode}: "
            f"зелёный ≥ {self.high:.4f}, "
            f"жёлтый ≥ {self.mid:.4f}, "
            f"серый ниже {self.mid:.4f}. "
            "При смене модели, порога или корпуса шкала пересчитывается."
        )


def threshold_bands(tau: float) -> tuple[float, float]:
    """Полосы от порога пар: серый ниже τ, зелёный от середины отрезка [τ; 1]."""
    tau_clamped = min(max(float(tau), 0.0), 1.0)
    high = tau_clamped + 0.5 * (1.0 - tau_clamped)
    if high < tau_clamped:
        high = tau_clamped
    return high, tau_clamped


def match_scores(matches: Iterable[Any] | None) -> list[float]:
    """Баллы VU–TH из объектов RankedMatch или словарей выдачи."""
    scores: list[float] = []
    for item in matches or []:
        if hasattr(item, "score"):
            scores.append(float(item.score))
        elif isinstance(item, dict) and item.get("score") is not None:
            scores.append(float(item["score"]))
    return scores


def _zones_for(scores: Sequence[float], high: float, mid: float) -> set[str]:
    zones: set[str] = set()
    for score in scores:
        if score >= high:
            zones.add("high")
        elif score >= mid:
            zones.add("mid")
        else:
            zones.add("low")
    return zones


def build_color_scale(scores: Sequence[float], tau: float) -> ColorScale:
    """Сначала полосы от τ; если вся выдача в одной зоне — трети диапазона баллов."""
    high, mid = threshold_bands(tau)
    values = [float(s) for s in scores]
    if not values:
        return ColorScale(high=high, mid=mid, adaptive=False, tau=float(tau))

    spread = max(values) - min(values)
    zones = _zones_for(values, high, mid)
    if len(zones) >= 2 or spread < MIN_SPREAD:
        return ColorScale(high=high, mid=mid, adaptive=False, tau=float(tau))

    lo = min(values)
    hi = max(values)
    span = hi - lo
    mid_a = lo + span / 3.0
    high_a = lo + 2.0 * span / 3.0
    return ColorScale(high=high_a, mid=mid_a, adaptive=True, tau=float(tau))


def apply_score_item_colors(item: Any, scale: ColorScale, score: float) -> None:
    """Заливка зоны и тёмный текст: фон ячейки светлый в любой теме."""
    item.setBackground(scale.color(score))
    item.setForeground(scale.foreground())


def scale_from_result(result: dict[str, Any] | None, tau: float) -> ColorScale:
    """Шкала по matches_vu_th и τ того прогона, который сейчас показан."""
    payload = result or {}
    params = payload.get("params") or {}
    run_tau = float(params["tau"]) if params.get("tau") is not None else float(tau)
    return build_color_scale(match_scores(payload.get("matches_vu_th")), run_tau)
