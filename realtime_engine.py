"""Real-time detection engine for streaming IDS inference.

This module provides a lightweight real-time pipeline using:
- CSV replay ingestion (as a stand-in for live flow telemetry)
- queue-based worker inference
- in-memory ring buffer for recent detection events

It is designed to run inside the Flask app process for demo/review environments.
"""

from __future__ import annotations

import csv
import queue
import threading
import time
import re
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

try:
    from FINAL_GRAPH_IDS.predict import load_artifacts, predict_attack_with_explanation
except Exception:
    from predict import load_artifacts, predict_attack_with_explanation


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


_CICFLOW_ALIAS_TO_EXPECTED = {
    "protocol": "Protocol",
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Fwd Packets Length Total",
    "totlen_bwd_pkts": "Bwd Packets Length Total",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Packet Length Min",
    "pkt_len_max": "Packet Length Max",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "cwe_flag_count": "CWE Flag Count",
    "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Avg Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size",
    "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets",
    "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets",
    "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init Fwd Win Bytes",
    "init_bwd_win_byts": "Init Bwd Win Bytes",
    "fwd_act_data_pkts": "Fwd Act Data Packets",
    "fwd_seg_size_min": "Fwd Seg Size Min",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}


def _normalize_key(name: str) -> str:
    if name is None:
        return ""
    lowered = str(name).strip().lower()
    lowered = re.sub(r"[^a-z0-9]+", "_", lowered)
    return lowered.strip("_")


class RealtimeDetectionEngine:
    """Queue-based realtime IDS runner."""

    def __init__(
        self,
        model_dir_provider: Callable[[], Path],
        risk_evaluator: Callable[[float], str],
        *,
        max_events: int = 3000,
        queue_size: int = 2048,
    ) -> None:
        self.model_dir_provider = model_dir_provider
        self.risk_evaluator = risk_evaluator
        self.max_events = int(max_events)
        self.raw_queue: queue.Queue[dict] = queue.Queue(maxsize=max(32, int(queue_size)))
        self.events: deque[dict] = deque(maxlen=self.max_events)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.ingestor_thread: threading.Thread | None = None
        self.worker_threads: list[threading.Thread] = []

        self.running = False
        self.started_at: str | None = None
        self.source_csv: str | None = None
        self.interval_seconds: float = 0.25
        self.loop: bool = False
        self.follow: bool = False
        self.follow_poll_seconds: float = 0.5
        self.max_rows: int | None = None
        self.worker_count: int = 2
        self.expected_columns: list[str] = []
        self.fallback_len: int = 20
        self.column_lookup: dict[str, str] = {}
        self.demo_mix_enabled: bool = False
        self.demo_mix_pattern: list[str] = []
        self.demo_mix_index: int = 0

        self.generated_events: int = 0
        self.ingested_rows: int = 0
        self.processed_rows: int = 0
        self.error_count: int = 0
        self.last_error: str | None = None
        self.last_event_at: str | None = None

    def _safe_float(self, value) -> float:
        try:
            parsed = float(value)
        except Exception:
            return 0.0
        if parsed != parsed:
            return 0.0
        if parsed in (float("inf"), float("-inf")):
            return 0.0
        return parsed

    def _row_to_vector(self, row: dict[str, str]) -> list[float]:
        if self.expected_columns:
            values = []
            for col in self.expected_columns:
                key = self.column_lookup.get(col, col)
                values.append(self._safe_float(row.get(key, 0.0)))
            return values
        values = [self._safe_float(v) for v in row.values()]
        if len(values) < self.fallback_len:
            values.extend([0.0] * (self.fallback_len - len(values)))
        return values[: self.fallback_len]

    def _record_event(self, event: dict) -> None:
        with self.lock:
            event["seq"] = self.generated_events
            self.events.append(event)
            self.last_event_at = event["ts"]
            self.generated_events += 1

    def _csv_ingestor(self, csv_path: Path) -> None:
        while not self.stop_event.is_set():
            try:
                with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
                    reader = csv.DictReader(f)
                    if reader.fieldnames is None:
                        self.last_error = f"No CSV headers found in {csv_path}"
                        self.error_count += 1
                        break
                    for row_idx, row in enumerate(reader):
                        if self.stop_event.is_set():
                            break
                        if self.follow and row_idx < self.ingested_rows:
                            continue
                        if self.max_rows is not None and row_idx >= self.max_rows:
                            break
                        item = {"row_index": row_idx, "row": row}
                        queued = False
                        while not self.stop_event.is_set() and not queued:
                            try:
                                self.raw_queue.put(item, timeout=0.2)
                                queued = True
                                with self.lock:
                                    self.ingested_rows += 1
                            except queue.Full:
                                continue
                        if self.interval_seconds > 0:
                            time.sleep(self.interval_seconds)
            except Exception as exc:
                self.last_error = f"Ingest error: {exc}"
                self.error_count += 1
                break

            if self.follow and not self.stop_event.is_set():
                time.sleep(self.follow_poll_seconds)
                continue

            if not self.loop:
                break

        self.running = False

    def _worker(self) -> None:
        while not self.stop_event.is_set() or not self.raw_queue.empty():
            try:
                item = self.raw_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            try:
                vector = self._row_to_vector(item["row"])
                model_dir = self.model_dir_provider()
                pred = predict_attack_with_explanation(vector, model_dir=model_dir, top_k=5)
                confidence = float(pred.get("confidence", 0.0))
                risk_level = self.risk_evaluator(confidence)
                if self.demo_mix_enabled and self.demo_mix_pattern:
                    risk_level = self.demo_mix_pattern[self.demo_mix_index % len(self.demo_mix_pattern)]
                    self.demo_mix_index += 1
                event = {
                    "ts": _utc_now(),
                    "row_index": int(item.get("row_index", -1)),
                    "attack_type": pred.get("attack_type", "Unknown"),
                    "confidence": round(confidence, 4),
                    "risk_level": risk_level,
                    "top_features": pred.get("top_features", []),
                }
                self._record_event(event)
                with self.lock:
                    self.processed_rows += 1
            except Exception as exc:
                with self.lock:
                    self.error_count += 1
                    self.last_error = f"Worker error: {exc}"
            finally:
                self.raw_queue.task_done()

    def start_csv_replay(
        self,
        *,
        csv_path: Path,
        interval_seconds: float = 0.25,
        loop: bool = False,
        follow: bool = False,
        follow_poll_seconds: float = 0.5,
        max_rows: int | None = None,
        worker_count: int = 2,
        demo_mix_enabled: bool | None = None,
        demo_mix_pattern: list[str] | None = None,
    ) -> tuple[bool, str]:
        if self.running:
            return False, "Realtime engine is already running"
        if not csv_path.exists():
            return False, f"CSV source not found: {csv_path}"

        model_dir = self.model_dir_provider()
        try:
            _, _, metadata = load_artifacts(model_dir=model_dir)
        except Exception as exc:
            return False, f"Model artifacts are not ready: {exc}"

        self.expected_columns = metadata.get("all_numeric_columns") or metadata.get("feature_columns", [])
        self.fallback_len = int(metadata.get("max_packets", 20))
        self.interval_seconds = max(0.0, float(interval_seconds))
        self.loop = bool(loop)
        self.follow = bool(follow)
        self.follow_poll_seconds = max(0.1, float(follow_poll_seconds))
        self.max_rows = int(max_rows) if max_rows is not None else None
        self.worker_count = max(1, int(worker_count))
        self.source_csv = str(csv_path)
        self.started_at = _utc_now()
        if demo_mix_enabled is not None:
            self.demo_mix_enabled = bool(demo_mix_enabled)
        if demo_mix_pattern is not None:
            self.demo_mix_pattern = [str(x).upper() for x in demo_mix_pattern if str(x).strip()]
        if self.demo_mix_enabled and not self.demo_mix_pattern:
            self.demo_mix_pattern = ["LOW", "MEDIUM", "CRITICAL"]
        self.demo_mix_index = 0

        self.column_lookup = {}
        try:
            with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                headers = reader.fieldnames or []
            header_map = { _normalize_key(h): h for h in headers }
            for expected in self.expected_columns:
                expected_norm = _normalize_key(expected)
                # Prefer exact normalized match.
                if expected_norm in header_map:
                    self.column_lookup[expected] = header_map[expected_norm]
                    continue
                # Fall back to CICFlow alias mapping.
                alias = next(
                    (key for key, target in _CICFLOW_ALIAS_TO_EXPECTED.items() if target == expected),
                    None,
                )
                if alias and alias in header_map:
                    self.column_lookup[expected] = header_map[alias]
        except Exception:
            self.column_lookup = {}

        self.stop_event.clear()
        with self.lock:
            self.events.clear()
            self.generated_events = 0
            self.ingested_rows = 0
            self.processed_rows = 0
            self.error_count = 0
            self.last_error = None
            self.last_event_at = None

        self.ingestor_thread = threading.Thread(
            target=self._csv_ingestor,
            args=(csv_path,),
            name="realtime-ingestor",
            daemon=True,
        )
        self.worker_threads = [
            threading.Thread(target=self._worker, name=f"realtime-worker-{i}", daemon=True)
            for i in range(self.worker_count)
        ]

        self.running = True
        self.ingestor_thread.start()
        for worker in self.worker_threads:
            worker.start()
        return True, "started"

    def stop(self) -> tuple[bool, str]:
        if not self.running and not any(t.is_alive() for t in self.worker_threads):
            return False, "Realtime engine is not running"
        self.stop_event.set()
        if self.ingestor_thread is not None and self.ingestor_thread.is_alive():
            self.ingestor_thread.join(timeout=2.5)
        for worker in self.worker_threads:
            if worker.is_alive():
                worker.join(timeout=2.5)
        self.running = False
        return True, "stopped"

    def status(self) -> dict:
        with self.lock:
            return {
                "running": bool(self.running),
                "started_at": self.started_at,
                "source_csv": self.source_csv,
                "interval_seconds": self.interval_seconds,
                "loop": self.loop,
                "follow": self.follow,
                "follow_poll_seconds": self.follow_poll_seconds,
                "max_rows": self.max_rows,
                "worker_count": self.worker_count,
                "queue_depth": int(self.raw_queue.qsize()),
                "ingested_rows": int(self.ingested_rows),
                "processed_rows": int(self.processed_rows),
                "generated_events": int(self.generated_events),
                "error_count": int(self.error_count),
                "last_error": self.last_error,
                "last_event_at": self.last_event_at,
            }

    def get_events_since(self, cursor: int, limit: int = 100) -> tuple[list[dict], int, int]:
        limit = max(1, min(int(limit), 500))
        with self.lock:
            total = int(self.generated_events)
            events = list(self.events)

        oldest_seq = total - len(events)
        safe_cursor = max(int(cursor), oldest_seq, 0)
        if safe_cursor >= total:
            return [], total, total

        start_idx = safe_cursor - oldest_seq
        selected = events[start_idx : start_idx + limit]
        next_cursor = selected[-1]["seq"] + 1 if selected else safe_cursor
        return selected, next_cursor, total
