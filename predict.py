"""Inference utilities for XGBoost IDS model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import xgboost as xgb

try:
    import pandas as pd
except Exception:
    pd = None

try:
    from FINAL_GRAPH_IDS.graph_embedding import build_graphs_from_rows
except Exception:
    from graph_embedding import build_graphs_from_rows

_CACHE: dict[str, object] = {}


def _artifact_paths(model_dir: str | Path | None = None) -> dict[str, Path]:
    root = Path(model_dir or "models")
    return {
        "model": root / "ids_model.pkl",
        "encoder": root / "label_encoder.pkl",
        "selector": root / "feature_selector.pkl",
        "graph_embedder": root / "graph_embedder.pkl",
        "metadata": root / "metadata.json",
    }


def load_artifacts(model_dir: str | Path | None = None) -> tuple[object, object, dict]:
    paths = _artifact_paths(model_dir)
    key = str(Path(model_dir or "models").resolve())
    if f"{key}:model" in _CACHE:
        return (
            _CACHE[f"{key}:model"],
            _CACHE[f"{key}:encoder"],
            _CACHE[f"{key}:metadata"],
        )

    required = [paths["model"], paths["encoder"], paths["metadata"]]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise FileNotFoundError(
            "Missing model artifacts. Run training first. Missing files: " + ", ".join(missing)
        )

    model = joblib.load(paths["model"])
    encoder = joblib.load(paths["encoder"])
    metadata = json.loads(paths["metadata"].read_text(encoding="utf-8"))
    selector = joblib.load(paths["selector"]) if paths["selector"].exists() else None
    graph_embedder = (
        joblib.load(paths["graph_embedder"]) if paths["graph_embedder"].exists() else None
    )

    _CACHE[f"{key}:model"] = model
    _CACHE[f"{key}:encoder"] = encoder
    _CACHE[f"{key}:selector"] = selector
    _CACHE[f"{key}:graph_embedder"] = graph_embedder
    _CACHE[f"{key}:metadata"] = metadata
    return model, encoder, metadata


def _normalize_sample(sample_vector: Iterable[float], max_packets: int) -> np.ndarray:
    values = []
    for value in sample_vector:
        try:
            values.append(float(value))
        except (TypeError, ValueError):
            values.append(0.0)

    if len(values) < max_packets:
        values.extend([0.0] * (max_packets - len(values)))
    return np.asarray(values[:max_packets], dtype=np.float32).reshape(1, -1)


def _normalize_full_sample(sample_vector: Iterable[float], expected_len: int) -> np.ndarray:
    values = []
    for value in sample_vector:
        try:
            values.append(float(value))
        except (TypeError, ValueError):
            values.append(0.0)

    if len(values) < expected_len:
        values.extend([0.0] * (expected_len - len(values)))
    return np.asarray(values[:expected_len], dtype=np.float32).reshape(1, -1)


def _prepare_model_input(sample_vector: Iterable[float], model_dir: str | Path | None = None) -> tuple[np.ndarray, list[str], object, object, dict]:
    model, encoder, metadata = load_artifacts(model_dir=model_dir)
    cache_key = str(Path(model_dir or "models").resolve())
    selector = _CACHE.get(f"{cache_key}:selector")
    graph_embedder = _CACHE.get(f"{cache_key}:graph_embedder")

    feature_columns = metadata.get("feature_columns", [])
    all_numeric_columns = metadata.get("all_numeric_columns", feature_columns)
    max_packets = int(metadata.get("max_packets", len(feature_columns) or 20))
    fusion_meta = metadata.get("hybrid_fusion", {})
    fusion_enabled = bool(fusion_meta.get("enabled", False)) and graph_embedder is not None
    graph_feature_names = fusion_meta.get("graph_feature_names", [])

    if all_numeric_columns:
        sample_full = _normalize_full_sample(sample_vector, expected_len=len(all_numeric_columns))
    else:
        sample_full = _normalize_sample(sample_vector, max_packets=max_packets)

    if selector is not None and all_numeric_columns:
        if pd is not None:
            sample_df = pd.DataFrame(sample_full, columns=all_numeric_columns)
            tabular = selector.transform(sample_df)
        else:
            tabular = selector.transform(sample_full)
        tabular_columns = list(feature_columns)
    else:
        tabular = sample_full[:, :max_packets]
        tabular_columns = (
            list(feature_columns[: tabular.shape[1]])
            if feature_columns
            else [f"f{i}" for i in range(tabular.shape[1])]
        )

    if fusion_enabled:
        graphs = build_graphs_from_rows(sample_full)
        graph_vectors = graph_embedder.transform(graphs).astype(np.float32, copy=False)
        sample_model = np.hstack([tabular.astype(np.float32, copy=False), graph_vectors])
        if graph_feature_names:
            graph_columns = list(graph_feature_names[: graph_vectors.shape[1]])
        else:
            graph_columns = [f"graph_emb_{i}" for i in range(graph_vectors.shape[1])]
        model_columns = tabular_columns + graph_columns
    else:
        sample_model = tabular
        model_columns = tabular_columns

    return sample_model, model_columns, model, encoder, metadata


def _top_feature_explanations(model: object, sample_model: np.ndarray, feature_names: list[str], pred_idx: int, top_k: int) -> list[dict]:
    try:
        dmatrix = xgb.DMatrix(sample_model, feature_names=feature_names)
        contribs = model.get_booster().predict(dmatrix, pred_contribs=True)
        contrib_values = None
        if contribs.ndim == 3:
            contrib_values = contribs[0, int(pred_idx), :-1]
        elif contribs.ndim == 2:
            contrib_values = contribs[0, :-1]
        if contrib_values is None:
            return []
    except Exception:
        return []

    ranked = np.argsort(np.abs(contrib_values))[::-1][: max(1, int(top_k))]
    rows = []
    for idx in ranked:
        impact = float(contrib_values[idx])
        rows.append(
            {
                "feature": feature_names[idx] if idx < len(feature_names) else f"f{idx}",
                "value": round(float(sample_model[0, idx]), 6),
                "contribution": round(impact, 6),
                "direction": "increase_risk" if impact >= 0 else "decrease_risk",
            }
        )
    return rows


def predict_attack(sample_vector: Iterable[float], model_dir: str | Path | None = None) -> tuple[str, float]:
    """Predict attack label and confidence for one numeric feature vector."""
    sample, _, model, encoder, _ = _prepare_model_input(sample_vector, model_dir=model_dir)
    pred_idx = model.predict(sample)
    label = encoder.inverse_transform(pred_idx)[0]

    if hasattr(model, "predict_proba"):
        confidence = float(np.max(model.predict_proba(sample)[0]))
    else:
        confidence = 1.0
    return label, confidence


def predict_attack_with_explanation(
    sample_vector: Iterable[float],
    model_dir: str | Path | None = None,
    top_k: int = 5,
) -> dict:
    sample, feature_names, model, encoder, _ = _prepare_model_input(sample_vector, model_dir=model_dir)
    pred_idx_arr = model.predict(sample)
    pred_idx = int(pred_idx_arr[0])
    label = encoder.inverse_transform(pred_idx_arr)[0]

    if hasattr(model, "predict_proba"):
        confidence = float(np.max(model.predict_proba(sample)[0]))
    else:
        confidence = 1.0

    top_features = _top_feature_explanations(
        model=model,
        sample_model=sample,
        feature_names=feature_names,
        pred_idx=pred_idx,
        top_k=top_k,
    )

    return {
        "attack_type": label,
        "confidence": confidence,
        "top_features": top_features,
    }
