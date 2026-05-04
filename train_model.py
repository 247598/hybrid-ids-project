"""Train an IDS model using XGBoost on tabular flow features."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_selection import SelectKBest, mutual_info_classif
from sklearn.metrics import (
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

try:
    from FINAL_GRAPH_IDS.temporal_model import build_transition_model
    from FINAL_GRAPH_IDS.graph_embedding import Graph2VecEmbedding, build_graphs_from_rows
    from FINAL_GRAPH_IDS.preprocess import list_parquet_files, preprocess_data
except Exception:
    from temporal_model import build_transition_model
    from graph_embedding import Graph2VecEmbedding, build_graphs_from_rows
    from preprocess import list_parquet_files, preprocess_data

try:
    import pandas as pd
except Exception:
    pd = None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Train IDS model with XGBoost.")
    parser.add_argument("--dataset-dir", default="dataset", help="Directory with parquet files.")
    parser.add_argument("--model-dir", default="models", help="Directory to store model artifacts.")
    parser.add_argument(
        "--max-packets",
        type=int,
        default=20,
        help="How many numeric feature columns from each row are used.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Optional cap on number of rows used for training.",
    )
    parser.add_argument(
        "--graph-dim",
        type=int,
        default=16,
        help="Graph embedding dimension used for hybrid feature fusion.",
    )
    parser.add_argument(
        "--disable-graph-fusion",
        action="store_true",
        help="Disable graph embedding fusion and train on tabular selected features only.",
    )
    parser.add_argument(
        "--feedback-csv",
        default=None,
        help="Optional active-learning feedback CSV (Label + numeric feature columns).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help=(
            "Enable fast demo mode: disables graph fusion, caps rows to 50k (if not set), "
            "and uses a lighter XGBoost configuration."
        ),
    )
    return parser


def train_ids(
    dataset_dir: str,
    model_dir: str,
    max_packets: int,
    max_rows: int | None,
    graph_dim: int,
    disable_graph_fusion: bool,
    fast: bool,
    feedback_csv: str | None,
) -> None:
    effective_disable_graph_fusion = disable_graph_fusion
    effective_max_rows = max_rows
    if fast:
        effective_disable_graph_fusion = True
        if effective_max_rows is None:
            effective_max_rows = 50_000

    files = list_parquet_files(dataset_dir)
    X, y = preprocess_data(files, max_rows=effective_max_rows, float_dtype="float32")

    feedback_rows = 0
    if feedback_csv:
        if pd is None:
            raise RuntimeError("pandas is required to load feedback CSV data.")
        fb = pd.read_csv(feedback_csv)
        if "Label" not in fb.columns:
            raise ValueError("Feedback CSV must include a 'Label' column.")
        fb_y = fb["Label"].astype(str).fillna("Unknown")
        fb_X = fb.drop(columns=["Label"])
        fb_X = fb_X.select_dtypes(include=["number"]).fillna(0.0)
        if not fb_X.empty:
            fb_X = fb_X.reindex(columns=X.columns, fill_value=0.0)
            X = pd.concat([X, fb_X], ignore_index=True)
            y = pd.concat([y, fb_y], ignore_index=True)
            feedback_rows = int(len(fb_X))

    all_feature_columns = list(X.columns)
    if not all_feature_columns:
        raise ValueError("No numeric feature columns selected for training.")

    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(y.to_numpy())
    n_classes = int(len(encoder.classes_))
    if n_classes < 2:
        raise ValueError("Training requires at least 2 classes.")

    k = min(max_packets, len(all_feature_columns))
    selector = SelectKBest(score_func=mutual_info_classif, k=k)
    X_selected = selector.fit_transform(X, y_encoded)
    selected_mask = selector.get_support()
    feature_columns = [name for name, selected in zip(all_feature_columns, selected_mask) if selected]
    feature_scores = {
        name: float(score)
        for name, score in zip(all_feature_columns, selector.scores_)
        if score is not None
    }
    if not feature_columns:
        raise ValueError("Feature selection produced no usable columns.")

    hybrid_fusion_enabled = not effective_disable_graph_fusion
    graph_embedder = None
    graph_feature_names: list[str] = []
    if hybrid_fusion_enabled:
        graph_embedder = Graph2VecEmbedding(dimensions=graph_dim)
        graphs = build_graphs_from_rows(X.to_numpy(dtype=np.float32, copy=False))
        graph_embedder.fit(graphs)
        graph_vectors = graph_embedder.transform(graphs).astype(np.float32, copy=False)
        graph_feature_names = [f"graph_emb_{idx}" for idx in range(graph_vectors.shape[1])]
        X_model = np.hstack([X_selected.astype(np.float32, copy=False), graph_vectors])
    else:
        X_model = X_selected

    X_train, X_test, y_train, y_test = train_test_split(
        X_model,
        y_encoded,
        test_size=0.2,
        random_state=42,
        stratify=y_encoded,
    )

    if fast:
        xgb_kwargs = {
            "n_estimators": 120,
            "max_depth": 4,
            "learning_rate": 0.1,
            "subsample": 0.85,
            "colsample_bytree": 0.85,
            "eval_metric": "mlogloss",
            "random_state": 42,
            "n_jobs": -1,
            "tree_method": "hist",
        }
    else:
        xgb_kwargs = {
            "n_estimators": 300,
            "max_depth": 6,
            "learning_rate": 0.08,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "eval_metric": "mlogloss",
            "random_state": 42,
            "n_jobs": -1,
            "tree_method": "hist",
        }
    if n_classes == 2:
        xgb_kwargs["objective"] = "binary:logistic"
    else:
        xgb_kwargs["objective"] = "multi:softprob"
        xgb_kwargs["num_class"] = n_classes

    model = XGBClassifier(**xgb_kwargs)
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    report = classification_report(y_test, preds, target_names=encoder.classes_)
    print(report)

    report_dict = classification_report(y_test, preds, target_names=encoder.classes_, output_dict=True)
    labels = list(range(n_classes))
    matrix = confusion_matrix(y_test, preds, labels=labels)
    metrics = {
        "balanced_accuracy": float(balanced_accuracy_score(y_test, preds)),
        "f1_macro": float(f1_score(y_test, preds, average="macro", zero_division=0)),
        "f1_weighted": float(f1_score(y_test, preds, average="weighted", zero_division=0)),
        "precision_macro": float(precision_score(y_test, preds, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y_test, preds, average="macro", zero_division=0)),
        "classification_report": report_dict,
        "confusion_matrix": matrix.tolist(),
        "label_order": encoder.classes_.tolist(),
    }

    output_dir = Path(model_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    temporal_model = build_transition_model([str(label) for label in y.to_numpy().tolist()])
    (output_dir / "temporal_model.json").write_text(
        json.dumps(temporal_model, indent=2),
        encoding="utf-8",
    )

    joblib.dump(model, output_dir / "ids_model.pkl")
    joblib.dump(encoder, output_dir / "label_encoder.pkl")
    joblib.dump(selector, output_dir / "feature_selector.pkl")
    if graph_embedder is not None:
        joblib.dump(graph_embedder, output_dir / "graph_embedder.pkl")

    metadata = {
        "model_type": "xgboost",
        "feature_columns": feature_columns,
        "all_numeric_columns": all_feature_columns,
        "max_packets": max_packets,
        "fast_mode": bool(fast),
        "effective_max_rows": int(effective_max_rows) if effective_max_rows else None,
        "feature_selection": {
            "method": "SelectKBest(mutual_info_classif)",
            "selected_k": int(k),
            "selected_count": int(len(feature_columns)),
            "scores": feature_scores,
        },
        "hybrid_fusion": {
            "enabled": bool(hybrid_fusion_enabled),
            "graph_dimensions": int(graph_dim if hybrid_fusion_enabled else 0),
            "graph_feature_names": graph_feature_names,
            "tabular_feature_count": int(len(feature_columns)),
            "model_feature_count": int(X_model.shape[1]),
        },
        "n_samples": int(X_model.shape[0]),
        "n_features": int(X_model.shape[1]),
        "n_classes": int(len(encoder.classes_)),
        "classes": encoder.classes_.tolist(),
        "feedback_rows": feedback_rows,
        "temporal_model": {
            "enabled": True,
            "path": "temporal_model.json",
            "total_transitions": int(temporal_model.get("total_transitions", 0)),
        },
    }
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output_dir / "training_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Model artifacts saved in: {output_dir.resolve()}")


def main() -> None:
    args = build_arg_parser().parse_args()
    train_ids(
        dataset_dir=args.dataset_dir,
        model_dir=args.model_dir,
        max_packets=args.max_packets,
        max_rows=args.max_rows,
        graph_dim=args.graph_dim,
        disable_graph_fusion=args.disable_graph_fusion,
        fast=args.fast,
        feedback_csv=args.feedback_csv,
    )


if __name__ == "__main__":
    main()
