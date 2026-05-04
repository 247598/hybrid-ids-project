"""Temporal sequence model utilities.

Builds a simple transition probability model from label sequences and scores
predicted sequences for unlikely transitions.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict


def build_transition_model(labels: list[str], smoothing: float = 1.0) -> dict:
    """Return transition probabilities + metadata for a label sequence."""
    cleaned = [str(label) for label in labels if label is not None]
    if len(cleaned) < 2:
        return {"labels": [], "matrix": {}, "smoothing": smoothing, "total_transitions": 0}

    counts: dict[str, Counter] = defaultdict(Counter)
    label_counts = Counter(cleaned)
    for prev, curr in zip(cleaned[:-1], cleaned[1:]):
        counts[prev][curr] += 1

    label_list = sorted(label_counts.keys())
    matrix: dict[str, dict] = {}
    for prev in label_list:
        row = {}
        total = float(sum(counts[prev].values()))
        denom = total + smoothing * len(label_list)
        for curr in label_list:
            row[curr] = (counts[prev][curr] + smoothing) / denom
        matrix[prev] = row

    return {
        "labels": label_list,
        "matrix": matrix,
        "smoothing": float(smoothing),
        "total_transitions": int(sum(sum(c.values()) for c in counts.values())),
    }


def score_sequence(
    labels: list[str],
    model: dict | None,
    *,
    low_prob_threshold: float = 0.02,
    max_alerts: int = 25,
) -> dict:
    """Score a sequence against a transition model and flag low-prob transitions."""
    if not labels or len(labels) < 2:
        return {
            "avg_nll": 0.0,
            "low_prob_transitions": [],
            "total_transitions": 0,
            "used_model": False,
        }

    if not model or not model.get("matrix"):
        return {
            "avg_nll": 0.0,
            "low_prob_transitions": [],
            "total_transitions": len(labels) - 1,
            "used_model": False,
        }

    matrix = model.get("matrix", {})
    alerts = []
    nll = []
    for idx, (prev, curr) in enumerate(zip(labels[:-1], labels[1:])):
        row = matrix.get(prev, {})
        prob = float(row.get(curr, 0.0))
        safe_prob = max(prob, 1e-9)
        nll.append(-math.log(safe_prob))
        if prob <= low_prob_threshold:
            alerts.append(
                {
                    "index": idx,
                    "prev": prev,
                    "curr": curr,
                    "prob": round(prob, 6),
                }
            )

    avg_nll = sum(nll) / len(nll) if nll else 0.0
    return {
        "avg_nll": round(float(avg_nll), 6),
        "low_prob_transitions": alerts[:max_alerts],
        "total_transitions": len(labels) - 1,
        "used_model": True,
    }
