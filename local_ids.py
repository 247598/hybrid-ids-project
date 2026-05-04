"""Local CLI for IDS prediction on CSV files."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

try:
    from FINAL_GRAPH_IDS.predict import _artifact_paths, predict_attack
except Exception:
    from predict import _artifact_paths, predict_attack


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run IDS prediction on CSV rows.")
    parser.add_argument("csv_file", help="Input CSV path.")
    parser.add_argument("--rows", type=int, default=10, help="Number of rows to analyze.")
    parser.add_argument("--model-dir", default="models", help="Directory holding model artifacts.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    csv_path = Path(args.csv_file)
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    df = pd.read_csv(csv_path)
    if df.empty:
        raise ValueError("Input CSV is empty.")

    numeric = df.select_dtypes(include=["number"]).fillna(0.0)
    if numeric.empty:
        raise ValueError("CSV does not contain numeric columns.")

    metadata_path = _artifact_paths(args.model_dir)["metadata"]
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        expected_columns = metadata.get("all_numeric_columns") or metadata.get("feature_columns", [])
        if expected_columns:
            present = [c for c in expected_columns if c in df.columns]
            if present:
                numeric = (
                    df.reindex(columns=expected_columns)
                    .apply(pd.to_numeric, errors="coerce")
                    .fillna(0.0)
                )

    row_count = max(1, min(args.rows, len(numeric)))
    print(f"Analyzing {row_count} rows from {csv_path}...")

    for idx in range(row_count):
        sample = numeric.iloc[idx].to_list()
        label, confidence = predict_attack(sample, model_dir=args.model_dir)
        print(f"row={idx} label={label} confidence={confidence:.4f}")


if __name__ == "__main__":
    main()
