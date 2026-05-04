"""Simulated realtime CSV writer.

Streams rows from a source CSV into a destination CSV at a fixed interval.
Use this to mimic live flow data being converted into CSV.
"""

from __future__ import annotations

import argparse
import csv
import time
from pathlib import Path


def resolve_path(value: str, base: Path) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream CSV rows into a realtime CSV file.")
    parser.add_argument(
        "--source",
        default="sample_inputs/sample_mixed_batch.csv",
        help="Source CSV to replay (relative to project root).",
    )
    parser.add_argument(
        "--dest",
        default="uploads/realtime_live.csv",
        help="Destination CSV (will be created/appended).",
    )
    parser.add_argument("--interval", type=float, default=0.25, help="Seconds between rows.")
    parser.add_argument("--loop", action="store_true", help="Loop source when finished.")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    source_path = resolve_path(args.source, base_dir)
    dest_path = resolve_path(args.dest, base_dir)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    if not source_path.exists():
        raise SystemExit(f"Source CSV not found: {source_path}")

    # Load source header once
    with source_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
    if not header:
        raise SystemExit("Source CSV has no header row.")

    # Ensure destination has header
    if not dest_path.exists() or dest_path.stat().st_size == 0:
        with dest_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(header)

    while True:
        with source_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                with dest_path.open("a", encoding="utf-8", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=header)
                    writer.writerow(row)
                time.sleep(max(0.0, float(args.interval)))

        if not args.loop:
            break


if __name__ == "__main__":
    main()
