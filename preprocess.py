"""Dataset loading and preprocessing."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd


def list_parquet_files(dataset_dir: str | Path) -> list[Path]:
    """Return sorted parquet files inside dataset directory."""
    root = Path(dataset_dir)
    files = sorted(root.glob("*.parquet"))
    if not files:
        raise FileNotFoundError(f"No .parquet files found in: {root}")
    return files


def preprocess_data(
    files: Iterable[str | Path],
    max_rows: int | None = None,
    float_dtype: str = "float32",
) -> tuple[pd.DataFrame, pd.Series]:
    """Load parquet files, keep numeric features and return X, y.

    If `max_rows` is provided, reading stops once that many rows are collected.
    """
    frames = []
    total_rows = 0

    for file_path in files:
        path = Path(file_path)
        frame = pd.read_parquet(path)
        if max_rows is not None and max_rows > 0:
            remaining = max_rows - total_rows
            if remaining <= 0:
                break
            if len(frame) > remaining:
                frame = frame.iloc[:remaining].copy()
        frames.append(frame)
        total_rows += len(frame)
        if max_rows is not None and max_rows > 0 and total_rows >= max_rows:
            break

    df = pd.concat(frames, ignore_index=True)
    if "Label" not in df.columns:
        raise ValueError("Expected 'Label' column in dataset.")

    y = df["Label"].astype(str).fillna("Unknown")
    X = df.drop(columns=["Label"])
    X = X.select_dtypes(include=["number"]).astype(float_dtype, copy=False)
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    if X.empty:
        raise ValueError("No numeric features available after preprocessing.")

    return X, y
