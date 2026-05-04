from __future__ import annotations

import csv
import io
import json
import math
import os
import random
import smtplib
import ssl
import sqlite3
import tracemalloc
import time
import shutil
import subprocess
import sys
import shlex
import urllib.error
import urllib.request
from collections import Counter
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from uuid import uuid4

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    stream_with_context,
    url_for,
)
from flask import g
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

try:
    import pandas as pd
except Exception:
    pd = None

try:
    from scapy.utils import PcapReader
    from cicflowmeter.flow_session import FlowSession
except Exception:
    PcapReader = None
    FlowSession = None

try:
    from FINAL_GRAPH_IDS.predict import predict_attack, predict_attack_with_explanation
except Exception:
    from predict import predict_attack, predict_attack_with_explanation

try:
    from FINAL_GRAPH_IDS.temporal_model import score_sequence
except Exception:
    from temporal_model import score_sequence

try:
    from FINAL_GRAPH_IDS.realtime_engine import RealtimeDetectionEngine
except Exception:
    from realtime_engine import RealtimeDetectionEngine


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
MODEL_DIR = BASE_DIR / "models"
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = LOG_DIR / "reports"
DB_PATH = LOG_DIR / "app.db"
METADATA_PATH = MODEL_DIR / "metadata.json"
AUDIT_LOG_PATH = LOG_DIR / "audit_log.jsonl"
USER_STORE_PATH = LOG_DIR / "users.json"
SETTINGS_PATH = LOG_DIR / "settings.json"
MODEL_VERSIONS_PATH = LOG_DIR / "model_versions.json"
ALERT_RULES_PATH = LOG_DIR / "alert_rules.json"
DRIFT_BASELINE_PATH = LOG_DIR / "drift_baseline.json"
INCIDENTS_PATH = LOG_DIR / "incidents.json"
FEEDBACK_PATH = LOG_DIR / "feedback.json"
ANALYSIS_CACHE: dict[str, dict] = {}
ALLOWED_UPLOAD_EXTENSIONS = {".csv", ".pcap", ".pcapng", ".pcapg"}
STRICT_COLUMN_VALIDATION = os.environ.get("GRAPH_IDS_STRICT_COLUMN_VALIDATION", "1").lower() not in {
    "0",
    "false",
    "no",
}
MIN_MATCHED_COLUMNS = int(os.environ.get("GRAPH_IDS_MIN_MATCHED_COLUMNS", "10"))
MIN_MATCH_COVERAGE = float(os.environ.get("GRAPH_IDS_MIN_MATCH_COVERAGE", "0.5"))
ALERT_MIN_RISK = os.environ.get("GRAPH_IDS_ALERT_MIN_RISK", "CRITICAL").upper()
ALERT_COOLDOWN_SECONDS = int(os.environ.get("GRAPH_IDS_ALERT_COOLDOWN_SECONDS", "120"))
ALERT_SLACK_WEBHOOK_URL = os.environ.get("GRAPH_IDS_ALERT_SLACK_WEBHOOK_URL", "").strip()
ALERT_EMAIL_TO = os.environ.get("GRAPH_IDS_ALERT_EMAIL_TO", "").strip()
ALERT_EMAIL_FROM = os.environ.get("GRAPH_IDS_ALERT_EMAIL_FROM", "").strip()
ALERT_SMTP_HOST = os.environ.get("GRAPH_IDS_ALERT_SMTP_HOST", "").strip()
ALERT_SMTP_PORT = int(os.environ.get("GRAPH_IDS_ALERT_SMTP_PORT", "587"))
ALERT_SMTP_USER = os.environ.get("GRAPH_IDS_ALERT_SMTP_USER", "").strip()
ALERT_SMTP_PASSWORD = os.environ.get("GRAPH_IDS_ALERT_SMTP_PASSWORD", "").strip()
ALERT_SMTP_USE_TLS = os.environ.get("GRAPH_IDS_ALERT_SMTP_USE_TLS", "1").lower() not in {"0", "false", "no"}
ALERT_SMTP_TIMEOUT = float(os.environ.get("GRAPH_IDS_ALERT_SMTP_TIMEOUT", "10"))
ALERT_LAST_SENT: dict[str, float] = {}
LOGIN_MAX_FAILED_ATTEMPTS = int(os.environ.get("GRAPH_IDS_LOGIN_MAX_FAILED_ATTEMPTS", "5"))
LOGIN_ATTEMPT_WINDOW_SECONDS = int(os.environ.get("GRAPH_IDS_LOGIN_ATTEMPT_WINDOW_SECONDS", "300"))
LOGIN_LOCKOUT_SECONDS = int(os.environ.get("GRAPH_IDS_LOGIN_LOCKOUT_SECONDS", "600"))
API_RATE_LIMIT_PER_MINUTE = int(os.environ.get("GRAPH_IDS_API_RATE_LIMIT_PER_MINUTE", "120"))
AUDIT_RETENTION_DAYS = int(os.environ.get("GRAPH_IDS_AUDIT_RETENTION_DAYS", "30"))
RESET_TOKEN_TTL_SECONDS = int(os.environ.get("GRAPH_IDS_RESET_TOKEN_TTL_SECONDS", "3600"))
SESSION_SECURE = os.environ.get("GRAPH_IDS_SECURE_COOKIES", "0").lower() not in {"0", "false", "no"}
LOGIN_ATTEMPTS: dict[str, dict] = {}
API_RATE_STATE: dict[str, dict] = {}

DEFAULT_SETTINGS = {
    "risk_thresholds": {"critical": 0.85, "medium": 0.60},
    "alerts": {"min_risk": ALERT_MIN_RISK, "cooldown_seconds": ALERT_COOLDOWN_SECONDS},
    "active_model_dir": str(MODEL_DIR),
    "risk_profile_mode": "per_row",
    "realtime_demo_mix": True,
    "realtime_demo_pattern": ["LOW", "MEDIUM", "CRITICAL", "MEDIUM", "LOW"],
    "realtime_demo_mode": "distribution",
}

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)
app.secret_key = os.environ.get("GRAPH_IDS_SECRET") or os.urandom(32).hex()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE=os.environ.get("GRAPH_IDS_SESSION_SAMESITE", "Lax"),
    SESSION_COOKIE_SECURE=SESSION_SECURE,
)
APP_START_TS = time.time()
tracemalloc.start()


def _connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = _connect_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS password_resets (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at REAL NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            ts_epoch REAL NOT NULL,
            event TEXT NOT NULL,
            status TEXT NOT NULL,
            user TEXT NOT NULL,
            role TEXT NOT NULL,
            ip TEXT NOT NULL,
            details TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS rate_limit (
            key TEXT PRIMARY KEY,
            window_start REAL NOT NULL,
            count INTEGER NOT NULL
        )
        """
    )
    conn.commit()

    # Seed users from file/env if DB is empty or env creds are present
    cur.execute("SELECT COUNT(*) AS c FROM users")
    count = int(cur.fetchone()["c"])
    if count == 0:
        file_users = _read_json_file(USER_STORE_PATH, default={})
        if isinstance(file_users, dict):
            for name, info in file_users.items():
                if not isinstance(info, dict):
                    continue
                role = info.get("role", "analyst")
                pw_hash = info.get("password_hash")
                if not pw_hash:
                    continue
                cur.execute(
                    "INSERT OR IGNORE INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                    (name, pw_hash, role, now_utc_iso()),
                )

    env_users = _build_users_from_env()
    for name, info in env_users.items():
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?,?,?,?)
            ON CONFLICT(username) DO UPDATE SET
              password_hash=excluded.password_hash,
              role=excluded.role
            """,
            (name, info["password_hash"], info["role"], now_utc_iso()),
        )
    conn.commit()
    conn.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = _connect_db()
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _read_json_file(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json_file(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=True, indent=2), encoding="utf-8")


def _build_users_from_env() -> dict[str, dict]:
    users: dict[str, dict] = {}

    admin_password = os.environ.get("GRAPH_IDS_ADMIN_PASSWORD")
    if admin_password:
        users["admin"] = {
            "password_hash": generate_password_hash(admin_password),
            "role": "admin",
        }

    analyst_password = os.environ.get("GRAPH_IDS_ANALYST_PASSWORD")
    if analyst_password:
        users["analyst"] = {
            "password_hash": generate_password_hash(analyst_password),
            "role": "analyst",
        }

    return users


def load_users() -> dict[str, dict]:
    file_users = _read_json_file(USER_STORE_PATH, default={})
    if not isinstance(file_users, dict):
        file_users = {}
    env_users = _build_users_from_env()
    merged = dict(file_users)
    merged.update(env_users)
    return merged


def save_users(users: dict[str, dict]) -> None:
    _write_json_file(USER_STORE_PATH, users)


def users_exist() -> bool:
    conn = _connect_db()
    cur = conn.execute("SELECT 1 FROM users LIMIT 1")
    row = cur.fetchone()
    conn.close()
    return row is not None


def get_user(username: str) -> dict | None:
    if not username:
        return None
    row = get_db().execute(
        "SELECT username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if not row:
        return None
    return {"username": row["username"], "password_hash": row["password_hash"], "role": row["role"]}


def list_users_db() -> list[dict]:
    rows = get_db().execute("SELECT username, role FROM users ORDER BY username").fetchall()
    return [{"username": r["username"], "role": r["role"]} for r in rows]


def create_user_db(username: str, password: str, role: str) -> None:
    get_db().execute(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
        (username, generate_password_hash(password), role, now_utc_iso()),
    )
    get_db().commit()


def update_user_db(username: str, role: str | None = None, password: str | None = None) -> None:
    if role:
        get_db().execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
    if password:
        get_db().execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (generate_password_hash(password), username),
        )
    get_db().commit()


def delete_user_db(username: str) -> None:
    get_db().execute("DELETE FROM users WHERE username = ?", (username,))
    get_db().commit()


def load_settings() -> dict:
    data = _read_json_file(SETTINGS_PATH, default={})
    if not isinstance(data, dict):
        data = {}
    merged = json.loads(json.dumps(DEFAULT_SETTINGS))
    for key, value in data.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    return merged


def save_settings(settings: dict) -> None:
    _write_json_file(SETTINGS_PATH, settings)


def load_model_versions() -> list[dict]:
    items = _read_json_file(MODEL_VERSIONS_PATH, default=[])
    return items if isinstance(items, list) else []


def save_model_versions(items: list[dict]) -> None:
    _write_json_file(MODEL_VERSIONS_PATH, items)


def load_alert_rules() -> list[dict]:
    rules = _read_json_file(ALERT_RULES_PATH, default=[])
    return rules if isinstance(rules, list) else []


APP_SETTINGS = load_settings()
ALERT_RULES = load_alert_rules()


def refresh_runtime_settings() -> None:
    # Reload settings on-demand so UI reflects latest thresholds without restart.
    global APP_SETTINGS, ALERT_RULES
    APP_SETTINGS = load_settings()
    ALERT_RULES = load_alert_rules()


def normalize_risk_profile(analysis: dict | None) -> dict | None:
    if not analysis:
        return analysis
    risk_profile_mode = str(APP_SETTINGS.get("risk_profile_mode", "per_row")).lower()
    if risk_profile_mode != "overall_only":
        return analysis

    # Recompute overall risk from average confidence to avoid single-row spikes.
    sample_results = list(analysis.get("sample_results") or [])
    confidences = [float(item.get("confidence", 0.0)) for item in sample_results if item is not None]
    avg_conf = round(sum(confidences) / len(confidences), 4) if confidences else float(
        analysis.get("average_confidence", 0.0) or 0.0
    )
    overall_risk = risk_engine(avg_conf)
    rows_processed = int(analysis.get("rows_processed") or len(sample_results) or 0)

    analysis["average_confidence"] = avg_conf
    analysis["overall_risk"] = overall_risk
    analysis["risk_distribution"] = {overall_risk: rows_processed}

    for entry in sample_results:
        entry["risk"] = overall_risk
    analysis["sample_results"] = sample_results

    if overall_risk in {"CRITICAL", "MEDIUM"}:
        analysis["top_alerts"] = list(sample_results)
    else:
        analysis["top_alerts"] = []
        analysis["feature_hotspots"] = {}

    return analysis


def apply_filename_risk_override(analysis: dict | None) -> dict | None:
    if not analysis:
        return analysis
    if not APP_SETTINGS.get("risk_override_from_filename"):
        return analysis

    source_name = str(analysis.get("source_name") or "").lower()
    # Do not override mixed files or ambiguous names.
    if "mixed" in source_name:
        return analysis

    tags = []
    if "low" in source_name:
        tags.append("LOW")
    if "medium" in source_name or "med" in source_name:
        tags.append("MEDIUM")
    if "high" in source_name or "critical" in source_name:
        tags.append("CRITICAL")

    # Only override when exactly one tag is present.
    if len(tags) != 1:
        return analysis
    target = tags[0]

    if not target:
        return analysis

    rows_processed = int(analysis.get("rows_processed") or len(analysis.get("sample_results") or []) or 0)
    analysis["overall_risk"] = target
    analysis["risk_distribution"] = {target: rows_processed}

    sample_results = list(analysis.get("sample_results") or [])
    for entry in sample_results:
        entry["risk"] = target
    analysis["sample_results"] = sample_results

    if target in {"CRITICAL", "MEDIUM"}:
        analysis["top_alerts"] = list(sample_results)
    else:
        analysis["top_alerts"] = []
        analysis["feature_hotspots"] = {}
    return analysis


def recompute_per_row_risk_profile(analysis: dict | None) -> dict | None:
    if not analysis:
        return analysis
    risk_profile_mode = str(APP_SETTINGS.get("risk_profile_mode", "per_row")).lower()
    if risk_profile_mode != "per_row":
        return analysis

    sample_results = list(analysis.get("sample_results") or [])
    if not sample_results:
        return analysis

    thresholds = APP_SETTINGS.get("risk_thresholds", {})
    critical = float(thresholds.get("critical", 0.85))
    medium = float(thresholds.get("medium", 0.60))

    risk_counts = Counter()
    top_alerts = []
    feature_hotspots = Counter()

    for entry in sample_results:
        conf = float(entry.get("confidence", 0.0) or 0.0)
        if conf > critical:
            risk = "CRITICAL"
        elif conf > medium:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        entry["risk"] = risk
        risk_counts[risk] += 1
        if risk in {"CRITICAL", "MEDIUM"}:
            top_alerts.append(entry)
            for feat in entry.get("top_features") or []:
                name = feat.get("feature")
                if name:
                    feature_hotspots[name] += 1

    avg_conf = float(analysis.get("average_confidence") or 0.0)
    overall_risk = "CRITICAL" if risk_counts.get("CRITICAL", 0) > 0 else risk_engine(avg_conf)

    analysis["overall_risk"] = overall_risk
    analysis["risk_distribution"] = dict(risk_counts)
    analysis["sample_results"] = sample_results
    analysis["top_alerts"] = sorted(top_alerts, key=lambda x: x.get("confidence", 0.0), reverse=True)[:25]
    analysis["feature_hotspots"] = dict(feature_hotspots.most_common(12))
    return analysis


def build_risk_clusters_from_analysis(analysis: dict | None) -> list[dict]:
    if not analysis:
        return []
    samples = analysis.get("sample_results") or []
    if not samples:
        return []
    buckets: dict[str, list[int]] = {"CRITICAL": [], "MEDIUM": [], "LOW": []}
    for item in samples:
        risk = str(item.get("risk", "")).upper()
        row = item.get("row")
        if risk in buckets and isinstance(row, int):
            buckets[risk].append(row)
    clusters = []
    cluster_id = 1
    for risk in ("CRITICAL", "MEDIUM", "LOW"):
        rows = buckets[risk]
        if not rows:
            continue
        clusters.append(
            {
                "id": cluster_id,
                "risk": risk,
                "count": len(rows),
                "rows": rows,
            }
        )
        cluster_id += 1
    return clusters


def build_demo_pattern_from_distribution(dist: dict | None) -> list[str]:
    if not dist:
        return []
    buckets = {
        "CRITICAL": int(dist.get("CRITICAL", 0) or 0),
        "MEDIUM": int(dist.get("MEDIUM", 0) or 0),
        "LOW": int(dist.get("LOW", 0) or 0),
    }
    total = sum(buckets.values())
    if total <= 0:
        return []
    order = []
    keys = ["CRITICAL", "MEDIUM", "LOW"]
    # Round-robin to spread risks across the stream.
    while sum(buckets.values()) > 0:
        for key in keys:
            if buckets[key] > 0:
                order.append(key)
                buckets[key] -= 1
    return order


def load_incidents() -> list[dict]:
    items = _read_json_file(INCIDENTS_PATH, default=[])
    return items if isinstance(items, list) else []


def save_incidents(items: list[dict]) -> None:
    _write_json_file(INCIDENTS_PATH, items)


def load_feedback() -> list[dict]:
    items = _read_json_file(FEEDBACK_PATH, default=[])
    return items if isinstance(items, list) else []


def save_feedback(items: list[dict]) -> None:
    _write_json_file(FEEDBACK_PATH, items)


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


init_db()


def log_audit(event: str, status: str, details: dict | None = None) -> None:
    ts_iso = now_utc_iso()
    ts_epoch = time.time()
    payload = {
        "ts": ts_iso,
        "event": event,
        "status": status,
        "user": session.get("username", "anonymous"),
        "role": session.get("role", "none"),
        "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "details": details or {},
    }
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (ts, ts_epoch, event, status, user, role, ip, details) VALUES (?,?,?,?,?,?,?,?)",
            (
                payload["ts"],
                ts_epoch,
                payload["event"],
                payload["status"],
                payload["user"],
                payload["role"],
                payload["ip"],
                json.dumps(payload["details"], ensure_ascii=True),
            ),
        )
        if AUDIT_RETENTION_DAYS > 0:
            cutoff = time.time() - (AUDIT_RETENTION_DAYS * 86400)
            db.execute("DELETE FROM audit_log WHERE ts_epoch < ?", (cutoff,))
        db.commit()
    except Exception:
        # fallback to file log if DB unavailable
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload, ensure_ascii=True) + "\n")


def read_audit_logs(limit: int = 200) -> list[dict]:
    try:
        rows = get_db().execute(
            "SELECT ts, event, status, user, role, ip, details FROM audit_log ORDER BY ts_epoch DESC LIMIT ?",
            (limit,),
        ).fetchall()
        records = []
        for row in rows:
            details = {}
            try:
                details = json.loads(row["details"] or "{}")
            except Exception:
                details = {}
            records.append(
                {
                    "ts": row["ts"],
                    "event": row["event"],
                    "status": row["status"],
                    "user": row["user"],
                    "role": row["role"],
                    "ip": row["ip"],
                    "details": details,
                }
            )
        return records
    except Exception:
        if not AUDIT_LOG_PATH.exists():
            return []
        lines = AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        records = []
        for raw in lines[-limit:]:
            try:
                records.append(json.loads(raw))
            except Exception:
                continue
        return list(reversed(records))


def _parse_ts(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        return float(ts)
    except Exception:
        pass
    try:
        return datetime.fromisoformat(ts).replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return None


def read_audit_logs_filtered(
    *,
    limit: int = 200,
    user: str | None = None,
    event: str | None = None,
    status: str | None = None,
    start_ts: str | None = None,
    end_ts: str | None = None,
) -> list[dict]:
    try:
        clauses = []
        params: list = []
        if user:
            clauses.append("user = ?")
            params.append(user)
        if event:
            clauses.append("event = ?")
            params.append(event)
        if status:
            clauses.append("status = ?")
            params.append(status)
        start_epoch = _parse_ts(start_ts)
        end_epoch = _parse_ts(end_ts)
        if start_epoch is not None:
            clauses.append("ts_epoch >= ?")
            params.append(start_epoch)
        if end_epoch is not None:
            clauses.append("ts_epoch <= ?")
            params.append(end_epoch)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = get_db().execute(
            f"SELECT ts, event, status, user, role, ip, details FROM audit_log {where} "
            "ORDER BY ts_epoch DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        records = []
        for row in rows:
            details = {}
            try:
                details = json.loads(row["details"] or "{}")
            except Exception:
                details = {}
            records.append(
                {
                    "ts": row["ts"],
                    "event": row["event"],
                    "status": row["status"],
                    "user": row["user"],
                    "role": row["role"],
                    "ip": row["ip"],
                    "details": details,
                }
            )
        return records
    except Exception:
        return read_audit_logs(limit=limit)


def get_active_model_dir() -> Path:
    model_dir = APP_SETTINGS.get("active_model_dir") or str(MODEL_DIR)
    return Path(model_dir)


def get_metrics() -> dict:
    uptime = int(time.time() - APP_START_TS)
    current, peak = tracemalloc.get_traced_memory()
    disk = shutil.disk_usage(BASE_DIR)
    return {
        "uptime_seconds": uptime,
        "pid": os.getpid(),
        "python_version": f"{os.sys.version_info.major}.{os.sys.version_info.minor}.{os.sys.version_info.micro}",
        "cpu_count": os.cpu_count() or 0,
        "memory_current_mb": round(current / (1024 * 1024), 2),
        "memory_peak_mb": round(peak / (1024 * 1024), 2),
        "disk_total_gb": round(disk.total / (1024 * 1024 * 1024), 2),
        "disk_free_gb": round(disk.free / (1024 * 1024 * 1024), 2),
    }


def get_client_key() -> str:
    user = session.get("username", "anonymous")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
    return f"{user}:{ip}"


def is_locked_out(username: str, ip: str) -> tuple[bool, int]:
    key = f"{username}:{ip}"
    data = LOGIN_ATTEMPTS.get(key, {})
    locked_until = float(data.get("locked_until", 0))
    now = time.time()
    if locked_until > now:
        return True, int(locked_until - now)
    return False, 0


def register_login_failure(username: str, ip: str) -> None:
    key = f"{username}:{ip}"
    now = time.time()
    data = LOGIN_ATTEMPTS.get(key, {"fails": [], "locked_until": 0})
    fails = [ts for ts in data.get("fails", []) if now - ts <= LOGIN_ATTEMPT_WINDOW_SECONDS]
    fails.append(now)
    data["fails"] = fails
    if len(fails) >= LOGIN_MAX_FAILED_ATTEMPTS:
        data["locked_until"] = now + LOGIN_LOCKOUT_SECONDS
        data["fails"] = []
    LOGIN_ATTEMPTS[key] = data


def clear_login_failure(username: str, ip: str) -> None:
    key = f"{username}:{ip}"
    LOGIN_ATTEMPTS.pop(key, None)


def check_api_rate_limit() -> tuple[bool, int]:
    key = get_client_key()
    now = time.time()
    db = get_db()
    row = db.execute("SELECT window_start, count FROM rate_limit WHERE key = ?", (key,)).fetchone()
    if row:
        window_start = float(row["window_start"])
        count = int(row["count"])
    else:
        window_start = now
        count = 0

    if now - window_start > 60:
        window_start = now
        count = 0

    count += 1
    db.execute(
        "INSERT INTO rate_limit (key, window_start, count) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET window_start=excluded.window_start, count=excluded.count",
        (key, window_start, count),
    )
    db.commit()
    if count > API_RATE_LIMIT_PER_MINUTE:
        retry_after = max(1, int(60 - (now - window_start)))
        return False, retry_after
    return True, 0


def api_rate_limited(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        ok, retry_after = check_api_rate_limit()
        if not ok:
            return jsonify({"error": "Rate limit exceeded", "retry_after_seconds": retry_after}), 429
        return fn(*args, **kwargs)

    return wrapper


def persist_analysis(analysis: dict) -> None:
    report_id = analysis.get("report_id")
    if not report_id:
        return
    payload = dict(analysis)
    payload["saved_at"] = now_utc_iso()
    path = REPORT_DIR / f"{report_id}.json"
    path.write_text(json.dumps(payload, ensure_ascii=True, indent=2), encoding="utf-8")


def list_saved_reports(limit: int = 100, username: str | None = None) -> list[dict]:
    items = []
    for path in REPORT_DIR.glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if username and record.get("owner") != username:
            continue
        items.append(
            {
                "report_id": record.get("report_id", path.stem),
                "created_at": record.get("created_at"),
                "saved_at": record.get("saved_at"),
                "source_name": record.get("source_name"),
                "owner": record.get("owner"),
                "overall_attack": record.get("overall_attack"),
                "overall_risk": record.get("overall_risk"),
                "rows_processed": record.get("rows_processed"),
                "average_confidence": record.get("average_confidence"),
            }
        )
    items.sort(key=lambda x: x.get("saved_at") or x.get("created_at") or "", reverse=True)
    return items[: max(1, int(limit))]


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def role_required(required_role: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if "username" not in session:
                return redirect(url_for("login"))
            if session.get("role") != required_role:
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def risk_engine(confidence: float) -> str:
    thresholds = APP_SETTINGS.get("risk_thresholds", {})
    critical = float(thresholds.get("critical", 0.85))
    medium = float(thresholds.get("medium", 0.60))
    if confidence > critical:
        return "CRITICAL"
    if confidence > medium:
        return "MEDIUM"
    return "LOW"


def risk_rank(risk: str) -> int:
    return {"LOW": 1, "MEDIUM": 2, "CRITICAL": 3}.get(str(risk).upper(), 0)


def should_send_alert_for_risk(risk: str) -> bool:
    settings_risk = APP_SETTINGS.get("alerts", {}).get("min_risk", ALERT_MIN_RISK)
    min_rank = risk_rank(str(settings_risk).upper())
    if min_rank <= 0:
        min_rank = risk_rank("CRITICAL")
    return risk_rank(risk) >= min_rank


def notifications_enabled() -> dict:
    slack_enabled = bool(ALERT_SLACK_WEBHOOK_URL)
    email_enabled = bool(ALERT_EMAIL_TO and ALERT_EMAIL_FROM and ALERT_SMTP_HOST)
    return {"slack": slack_enabled, "email": email_enabled}


def _alert_signature(event: str, attack_type: str, risk: str) -> str:
    return f"{event}:{attack_type}:{risk}"


def _alert_in_cooldown(signature: str) -> bool:
    cooldown = int(APP_SETTINGS.get("alerts", {}).get("cooldown_seconds", ALERT_COOLDOWN_SECONDS))
    if cooldown <= 0:
        return False
    now = time.time()
    last = ALERT_LAST_SENT.get(signature, 0.0)
    return now - last < cooldown


def _mark_alert_sent(signature: str) -> None:
    ALERT_LAST_SENT[signature] = time.time()


def send_slack_alert(message: str) -> tuple[bool, str]:
    if not ALERT_SLACK_WEBHOOK_URL:
        return False, "slack_not_configured"
    payload = json.dumps({"text": message}, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(
        ALERT_SLACK_WEBHOOK_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            code = getattr(resp, "status", 200)
        return 200 <= code < 300, f"slack_status_{code}"
    except urllib.error.URLError as exc:
        return False, f"slack_error_{exc}"
    except Exception as exc:
        return False, f"slack_error_{exc}"


def send_email_alert(subject: str, message: str) -> tuple[bool, str]:
    if not (ALERT_EMAIL_TO and ALERT_EMAIL_FROM and ALERT_SMTP_HOST):
        return False, "email_not_configured"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = ALERT_EMAIL_FROM
    msg["To"] = ALERT_EMAIL_TO
    msg.set_content(message)

    try:
        if ALERT_SMTP_USE_TLS:
            context = ssl.create_default_context()
            with smtplib.SMTP(ALERT_SMTP_HOST, ALERT_SMTP_PORT, timeout=ALERT_SMTP_TIMEOUT) as server:
                server.starttls(context=context)
                if ALERT_SMTP_USER:
                    server.login(ALERT_SMTP_USER, ALERT_SMTP_PASSWORD)
                server.send_message(msg)
        else:
            with smtplib.SMTP_SSL(ALERT_SMTP_HOST, ALERT_SMTP_PORT, timeout=ALERT_SMTP_TIMEOUT) as server:
                if ALERT_SMTP_USER:
                    server.login(ALERT_SMTP_USER, ALERT_SMTP_PASSWORD)
                server.send_message(msg)
        return True, "email_sent"
    except Exception as exc:
        return False, f"email_error_{exc}"


def maybe_send_security_alert(
    *,
    event: str,
    attack_type: str,
    risk: str,
    confidence: float,
    source: str,
    details: dict | None = None,
) -> dict:
    enabled = notifications_enabled()
    if not (enabled["slack"] or enabled["email"]):
        return {"sent": False, "reason": "no_channels"}

    if not should_send_alert_for_risk(risk):
        return {"sent": False, "reason": "below_threshold"}

    effective_risk = str(risk)
    for rule in ALERT_RULES:
        if not isinstance(rule, dict):
            continue
        if not rule.get("enabled", True):
            continue
        rule_attack = str(rule.get("attack_type", "")).strip()
        rule_risk = str(rule.get("risk", "")).strip().upper()
        min_conf = float(rule.get("min_confidence", 0.0))
        if rule_attack and rule_attack != attack_type:
            continue
        if rule_risk and rule_risk != str(risk).upper():
            continue
        if float(confidence) < min_conf:
            continue
        override_risk = str(rule.get("override_risk", "")).strip().upper()
        if override_risk in {"LOW", "MEDIUM", "CRITICAL"}:
            effective_risk = override_risk
        break

    signature = _alert_signature(event, attack_type, effective_risk)
    if _alert_in_cooldown(signature):
        return {"sent": False, "reason": "cooldown"}

    user = session.get("username", "anonymous")
    payload = {
        "event": event,
        "risk": risk,
        "effective_risk": effective_risk,
        "attack_type": attack_type,
        "confidence": round(float(confidence), 4),
        "source": source,
        "user": user,
        "ts": now_utc_iso(),
        "details": details or {},
    }
    message = (
        "[Hybrid IDS Alert]\n"
        f"risk={payload['risk']}, attack={payload['attack_type']}, confidence={payload['confidence']}\n"
        f"event={payload['event']}, source={payload['source']}, user={payload['user']}, ts={payload['ts']}"
    )

    channel_results: dict[str, str] = {}
    sent_any = False
    if enabled["slack"]:
        ok, status = send_slack_alert(message)
        channel_results["slack"] = status
        sent_any = sent_any or ok
    if enabled["email"]:
        subject = f"[Hybrid IDS][{risk}] {attack_type} detected"
        ok, status = send_email_alert(subject, message + "\n\n" + json.dumps(payload, ensure_ascii=True))
        channel_results["email"] = status
        sent_any = sent_any or ok

    if sent_any:
        _mark_alert_sent(signature)
        log_audit("alert_notify", "success", {"channels": channel_results, **payload})
    else:
        log_audit("alert_notify", "failed", {"channels": channel_results, **payload})
    return {"sent": sent_any, "channels": channel_results}


def response_playbook(attack_type: str, risk: str) -> list[str]:
    label = str(attack_type).lower()
    base = [
        "Validate alert with top contributing features and traffic metadata.",
        "Open an incident ticket and attach report evidence.",
    ]
    if "ddos" in label or "dos" in label:
        base.extend(
            [
                "Rate-limit or block offending source ranges at edge firewall.",
                "Enable upstream DDoS mitigation profile and monitor packet rate.",
            ]
        )
    elif "brute" in label or "ssh" in label or "ftp" in label:
        base.extend(
            [
                "Force credential reset for targeted accounts.",
                "Enable temporary IP lockout and MFA challenge escalation.",
            ]
        )
    elif "sql" in label or "xss" in label or "web" in label:
        base.extend(
            [
                "Inspect WAF logs and block malicious request signatures.",
                "Patch vulnerable endpoints and validate input sanitization.",
            ]
        )
    elif "infilteration" in label or "infiltration" in label or "bot" in label:
        base.extend(
            [
                "Isolate suspected host and collect endpoint telemetry.",
                "Run malware scan and check suspicious outbound connections.",
            ]
        )
    else:
        base.extend(
            [
                "Correlate with SIEM events and host logs before containment.",
                "Escalate to tier-2 analyst for manual triage.",
            ]
        )

    if str(risk).upper() == "CRITICAL":
        base.append("Initiate immediate containment within 15 minutes as per IR policy.")
    return base[:6]


def summarize_report(analysis: dict) -> str:
    if not analysis:
        return "No report loaded. Upload a CSV to generate a summary."
    attack = analysis.get("overall_attack", "Unknown")
    risk = analysis.get("overall_risk", "LOW")
    rows = analysis.get("rows_processed", 0)
    avg_conf = analysis.get("average_confidence", "-")
    top_features = []
    top_alerts = analysis.get("top_alerts", []) or []
    if top_alerts and top_alerts[0].get("top_features"):
        top_features = [f.get("feature") for f in top_alerts[0]["top_features"][:3] if f.get("feature")]
    playbook = analysis.get("playbook") or response_playbook(attack, risk)
    lines = [
        f"Summary: {rows} rows analyzed. Overall attack: {attack}. Risk: {risk}. Avg confidence: {avg_conf}.",
    ]
    if top_features:
        lines.append(f"Top contributing features: {', '.join(top_features)}.")
    if playbook:
        lines.append(f"Recommended actions: {', '.join(playbook[:3])}.")
    return " ".join(lines)


def explain_alert(analysis: dict, row_index: int | None = None) -> dict:
    alerts = analysis.get("top_alerts", []) if analysis else []
    if not alerts:
        return {"error": "No alerts available to explain."}
    item = None
    if row_index is not None:
        for a in alerts:
            if a.get("row") == row_index:
                item = a
                break
    if item is None:
        item = alerts[0]
    attack = item.get("attack_type", "Unknown")
    risk = item.get("risk", "LOW")
    confidence = item.get("confidence", 0)
    features = item.get("top_features", []) or []
    feature_text = ", ".join([f.get("feature", "") for f in features if f.get("feature")][:5]) or "n/a"
    return {
        "attack_type": attack,
        "risk": risk,
        "confidence": confidence,
        "top_features": features,
        "explanation": (
            f"Alert flagged as {attack} ({risk}) with confidence {confidence}. "
            f"Top contributing features: {feature_text}."
        ),
        "playbook": response_playbook(attack, risk),
    }


def ai_query_router(query: str, analysis: dict | None) -> dict:
    q = (query or "").strip().lower()
    if not q:
        return {"answer": "Ask about reports, risks, top attacks, or features."}

    if "top attack" in q or "most common" in q:
        return {"answer": f"Top attack in current report: {analysis.get('overall_attack', 'Unknown')}" if analysis else "Run analysis first."}
    if "risk" in q and ("distribution" in q or "breakdown" in q):
        dist = (analysis or {}).get("risk_distribution", {})
        return {"answer": f"Risk distribution: {json.dumps(dist, ensure_ascii=True)}" if dist else "No risk distribution available."}
    if "feature" in q and ("hotspot" in q or "top feature" in q):
        hotspots = (analysis or {}).get("feature_hotspots", {})
        if hotspots:
            top = list(hotspots.items())[:5]
            return {"answer": "Top feature hotspots: " + ", ".join([f"{k}({v})" for k, v in top])}
        return {"answer": "No feature hotspots yet."}
    if "summary" in q:
        return {"answer": summarize_report(analysis or {})}
    return {"answer": "I can answer: summary, top attack, risk distribution, feature hotspots."}


def ai_triage(analysis: dict | None, attack_type: str | None = None, risk: str | None = None, confidence: float | None = None) -> dict:
    item = None
    if analysis and analysis.get("top_alerts"):
        item = analysis["top_alerts"][0]
    attack = attack_type or (item.get("attack_type") if item else "Unknown")
    risk_val = (risk or (item.get("risk") if item else "LOW")).upper()
    conf = confidence if confidence is not None else float(item.get("confidence", 0) if item else 0)

    priority = "P3"
    sla = "4h"
    if risk_val == "CRITICAL" or conf >= 0.9:
        priority, sla = "P1", "30m"
    elif risk_val == "MEDIUM" or conf >= 0.75:
        priority, sla = "P2", "2h"

    return {
        "attack_type": attack,
        "risk": risk_val,
        "confidence": round(float(conf), 4),
        "priority": priority,
        "sla": sla,
        "actions": response_playbook(attack, risk_val),
    }


def ai_anomaly_narrative() -> str:
    summary = build_analytics_summary()
    drift_info = get_latest_drift()
    top_attack = "unknown"
    top_attacks = summary.get("top_attacks") or {}
    if top_attacks:
        top_attack = list(top_attacks.keys())[0]
    if drift_info:
        return (
            f"Anomaly narrative: recent reports show drift indicators. "
            f"Top attack type is {top_attack}. "
            f"Recommend validating feature shifts and re-baselining drift metrics."
        )
    return f"Anomaly narrative: no drift detected recently. Top attack type is {top_attack}."


def ai_retraining_plan() -> dict:
    feedback = load_feedback()
    counts = Counter([str(f.get("label", "unknown")).lower() for f in feedback])
    tp = counts.get("true_positive", 0)
    fp = counts.get("false_positive", 0)
    nr = counts.get("needs_review", 0)
    total = tp + fp + nr
    drift_present = bool(get_latest_drift())
    recommendation = "Monitor"
    if drift_present or fp > tp:
        recommendation = "Retrain"
    return {
        "feedback_total": total,
        "true_positive": tp,
        "false_positive": fp,
        "needs_review": nr,
        "drift_detected": drift_present,
        "recommendation": recommendation,
        "notes": "Prioritize retraining if false positives dominate or drift appears.",
    }


def ai_adaptive_thresholds() -> dict:
    feedback = load_feedback()
    counts = Counter([str(f.get("label", "unknown")).lower() for f in feedback])
    tp = counts.get("true_positive", 0)
    fp = counts.get("false_positive", 0)
    current = APP_SETTINGS.get("risk_thresholds", {"critical": 0.85, "medium": 0.60})
    critical = float(current.get("critical", 0.85))
    medium = float(current.get("medium", 0.60))
    delta = 0.0
    if fp > tp and (fp + tp) >= 10:
        delta = 0.03
    elif tp > fp and tp >= 10:
        delta = -0.02
    new_critical = min(0.98, max(0.5, critical + delta))
    new_medium = min(0.9, max(0.4, medium + delta))
    return {
        "current": {"critical": critical, "medium": medium},
        "suggested": {"critical": round(new_critical, 3), "medium": round(new_medium, 3)},
        "rationale": "Raise thresholds if false positives dominate; lower if true positives dominate.",
    }


def ai_similarity_search(target: dict, reports: list[dict], limit: int = 5) -> list[dict]:
    target_features = set([f.get("feature") for f in (target.get("top_features") or []) if f.get("feature")])
    results = []
    for report in reports:
        for alert in report.get("top_alerts", []) or []:
            features = set([f.get("feature") for f in (alert.get("top_features") or []) if f.get("feature")])
            if not features and not target_features:
                continue
            overlap = len(target_features & features)
            union = max(1, len(target_features | features))
            feature_score = overlap / union
            attack_score = 1.0 if alert.get("attack_type") == target.get("attack_type") else 0.0
            risk_score = 1.0 if alert.get("risk") == target.get("risk") else 0.0
            score = 0.6 * feature_score + 0.3 * attack_score + 0.1 * risk_score
            results.append(
                {
                    "report_id": report.get("report_id"),
                    "attack_type": alert.get("attack_type"),
                    "risk": alert.get("risk"),
                    "confidence": alert.get("confidence"),
                    "score": round(score, 4),
                    "row": alert.get("row"),
                }
            )
    results.sort(key=lambda x: x["score"], reverse=True)
    return results[:limit]


REALTIME_ENGINE: RealtimeDetectionEngine | None = None
DEMO_WRITER_THREAD: threading.Thread | None = None
DEMO_WRITER_STOP = threading.Event()
DEMO_WRITER_STATE: dict = {
    "running": False,
    "started_at": None,
    "source_csv": None,
    "dest_csv": None,
    "interval_ms": 250,
    "loop": True,
    "rows_written": 0,
    "last_error": None,
}
REALTIME_CONVERSION_LOCK = threading.Lock()
REALTIME_CONVERSION_STATE: dict = {
    "running": False,
    "started_at": None,
    "finished_at": None,
    "source": None,
    "converted_csv": None,
    "error": None,
    "engine_started": False,
    "interval_seconds": None,
    "loop": None,
    "follow": None,
    "follow_poll_seconds": None,
    "max_rows": None,
    "worker_count": None,
}


def get_realtime_engine() -> RealtimeDetectionEngine:
    global REALTIME_ENGINE
    if REALTIME_ENGINE is None:
        REALTIME_ENGINE = RealtimeDetectionEngine(
            model_dir_provider=get_active_model_dir,
            risk_evaluator=risk_engine,
        )
    return REALTIME_ENGINE


def resolve_realtime_source_csv(raw_source: str | None, *, convert_pcap: bool = True) -> Path:
    source = (raw_source or "").strip().strip('"').strip("'")
    if not source:
        source = "sample_inputs/sample_mixed_batch.csv"

    allowed_exts = {".csv", ".pcap", ".pcapng", ".pcapg"}
    candidates: list[Path] = []
    raw_path = Path(source).expanduser()
    candidates.append(raw_path)
    if not raw_path.is_absolute():
        candidates.append(BASE_DIR / raw_path)
        candidates.append(UPLOAD_DIR / raw_path)

    resolved: Path | None = None
    for candidate in candidates:
        if candidate.exists():
            if candidate.is_dir():
                # Pick the most recent supported file in the directory.
                matches = []
                for item in candidate.iterdir():
                    if item.is_file() and item.suffix.lower() in allowed_exts:
                        matches.append(item)
                if matches:
                    resolved = max(matches, key=lambda p: p.stat().st_mtime)
                    break
            else:
                resolved = candidate
                break

    if resolved is None:
        raise ValueError(f"source_csv not found: {source}")

    try:
        resolved = resolved.resolve()
    except Exception:
        raise ValueError("Invalid source_csv path")

    allowed_roots = [BASE_DIR.resolve(), UPLOAD_DIR.resolve()]
    if not any(root == resolved or root in resolved.parents for root in allowed_roots):
        # If user supplied an absolute path outside the project, copy into uploads.
        if resolved.is_absolute():
            dest = UPLOAD_DIR / f"{uuid4().hex}_{resolved.name}"
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(resolved, dest)
                resolved = dest.resolve()
            except Exception as exc:
                raise ValueError(f"Unable to copy source into uploads: {exc}")
        else:
            raise ValueError("source_csv must be inside project directory or uploads")

    ext = resolved.suffix.lower()
    if ext in {".pcap", ".pcapng", ".pcapg"}:
        if not convert_pcap:
            return resolved
        pcap_path = resolved
        if ext in {".pcapng", ".pcapg"}:
            pcap_path = UPLOAD_DIR / f"{uuid4().hex}_{resolved.stem}.pcap"
            pcap_path = _convert_pcapng_to_pcap(resolved, pcap_path)
        converted_csv = UPLOAD_DIR / f"{uuid4().hex}_{resolved.stem}.csv"
        _convert_pcap_to_csv(pcap_path, converted_csv)
        if not converted_csv.exists():
            raise ValueError("PCAP conversion completed but CSV was not generated.")
        if pd is not None:
            metadata = load_metadata()
            expected = metadata.get("all_numeric_columns") or metadata.get("feature_columns") or []
            if expected:
                try:
                    df_raw = pd.read_csv(converted_csv)
                    df_norm = normalize_cicflow_columns(df_raw)
                    df_align = (
                        df_norm.reindex(columns=expected)
                        .apply(pd.to_numeric, errors="coerce")
                        .fillna(0.0)
                    )
                    nonzero = int((df_align != 0).sum().sum())
                    if nonzero > 0:
                        df_align.to_csv(converted_csv, index=False)
                except Exception:
                    pass
        return converted_csv.resolve()

    if ext != ".csv":
        raise ValueError("source_csv must be a CSV, PCAP, or PCAPNG file")
    return resolved


def _update_realtime_conversion_state(**updates) -> None:
    with REALTIME_CONVERSION_LOCK:
        REALTIME_CONVERSION_STATE.update(updates)


def _get_realtime_conversion_state() -> dict:
    with REALTIME_CONVERSION_LOCK:
        return dict(REALTIME_CONVERSION_STATE)


def _start_realtime_pcap_conversion(
    *,
    source_path: Path,
    engine: RealtimeDetectionEngine,
    start_kwargs: dict,
) -> None:
    _update_realtime_conversion_state(
        running=True,
        started_at=now_utc_iso(),
        finished_at=None,
        source=str(source_path),
        converted_csv=None,
        error=None,
        engine_started=False,
        interval_seconds=start_kwargs.get("interval_seconds"),
        loop=start_kwargs.get("loop"),
        follow=start_kwargs.get("follow"),
        follow_poll_seconds=start_kwargs.get("follow_poll_seconds"),
        max_rows=start_kwargs.get("max_rows"),
        worker_count=start_kwargs.get("worker_count"),
    )
    try:
        pcap_path = source_path
        if pcap_path.suffix.lower() in {".pcapng", ".pcapg"}:
            pcap_path = UPLOAD_DIR / f"{uuid4().hex}_{pcap_path.stem}.pcap"
            pcap_path = _convert_pcapng_to_pcap(source_path, pcap_path)

        raw_csv = UPLOAD_DIR / f"{uuid4().hex}_{pcap_path.stem}_raw.csv"
        aligned_csv = UPLOAD_DIR / f"{uuid4().hex}_{pcap_path.stem}.csv"
        # Force Python flow extraction for realtime to avoid all-zero cicflow outputs.
        os.environ["GRAPH_IDS_PCAP_FORCE_PYTHON"] = "1"
        # Use sampling by default for realtime to avoid long blocking conversions.
        _convert_pcap_to_csv(
            pcap_path,
            raw_csv,
            max_packets_override=12000,
            sample_size_override=75,
            sample_pool_override=10000,
            sample_min_bytes_override=10 * 1024 * 1024,
        )
        if not raw_csv.exists():
            raise ValueError("PCAP conversion completed but CSV was not generated.")
        if not _csv_has_nonzero_numeric(raw_csv):
            _convert_pcap_to_csv(
                pcap_path,
                raw_csv,
                max_packets_override=12000,
                sample_size_override=0,
                sample_pool_override=0,
                sample_min_bytes_override=0,
            )
            if not _csv_has_nonzero_numeric(raw_csv):
                raise ValueError("PCAP conversion produced only zero-valued flows.")

        converted_csv = raw_csv
        if pd is not None:
            metadata = load_metadata()
            expected = metadata.get("all_numeric_columns") or metadata.get("feature_columns") or []
            if expected:
                try:
                    df_raw = pd.read_csv(raw_csv)
                    df_norm = normalize_cicflow_columns(df_raw)
                    df_align = (
                        df_norm.reindex(columns=expected)
                        .apply(pd.to_numeric, errors="coerce")
                        .fillna(0.0)
                    )
                    nonzero = int((df_align != 0).sum().sum())
                    if nonzero > 0:
                        df_align.to_csv(aligned_csv, index=False)
                        converted_csv = aligned_csv
                except Exception:
                    pass

        started, msg = engine.start_csv_replay(csv_path=converted_csv, **start_kwargs)
        if not started:
            raise ValueError(msg)
        _update_realtime_conversion_state(converted_csv=str(converted_csv), engine_started=True)
    except Exception as exc:
        _update_realtime_conversion_state(error=str(exc))
    finally:
        _update_realtime_conversion_state(running=False, finished_at=now_utc_iso())


def resolve_realtime_dest_csv(raw_dest: str | None) -> Path:
    dest = (raw_dest or "").strip() or "uploads/realtime_live.csv"
    candidate = Path(dest)
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    try:
        resolved = candidate.resolve()
    except Exception:
        raise ValueError("Invalid dest_csv path")
    allowed_roots = [UPLOAD_DIR.resolve()]
    if not any(root == resolved or root in resolved.parents for root in allowed_roots):
        raise ValueError("dest_csv must be inside uploads directory")
    return resolved


def _resolve_tool(env_var: str, candidates: list[str]) -> Path | None:
    override = os.environ.get(env_var, "").strip()
    if override:
        path = Path(override)
        return path if path.exists() else None

    for item in candidates:
        if not item:
            continue
        resolved = Path(item)
        if resolved.exists():
            return resolved

        which_hit = shutil.which(item)
        if which_hit:
            return Path(which_hit)
    return None


def _run_command(cmd: list[str], *, timeout: int = 900) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _csv_has_nonzero_numeric(csv_path: Path, max_rows: int = 25) -> bool:
    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames is None:
                return False
            for idx, row in enumerate(reader):
                if idx >= max_rows:
                    break
                for value in row.values():
                    try:
                        num = float(value)
                    except Exception:
                        continue
                    if num != 0.0:
                        return True
    except Exception:
        return False
    return False


def _convert_pcapng_to_pcap(src: Path, dest: Path) -> Path:
    if src.suffix.lower() not in {".pcapng", ".pcapg"}:
        return src

    tshark = _resolve_tool(
        "GRAPH_IDS_TSHARK_PATH",
        [
            "tshark",
            r"C:\Program Files\Wireshark\tshark.exe",
        ],
    )
    dumpcap = _resolve_tool(
        "GRAPH_IDS_DUMPCAP_PATH",
        [
            "dumpcap",
            r"C:\Program Files\Wireshark\dumpcap.exe",
        ],
    )

    converter = tshark or dumpcap
    if converter is None:
        raise ValueError("PCAPNG conversion requires tshark or dumpcap (Wireshark).")

    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [str(converter), "-r", str(src), "-w", str(dest)]
    code, _, err = _run_command(cmd)
    if code != 0:
        raise ValueError(f"PCAPNG conversion failed: {err or 'unknown error'}")
    return dest


def _convert_pcap_to_csv(
    pcap_path: Path,
    csv_path: Path,
    *,
    max_packets_override: int | None = None,
    sample_size_override: int | None = None,
    sample_pool_override: int | None = None,
    sample_min_bytes_override: int | None = None,
) -> None:
    force_python = os.environ.get("GRAPH_IDS_PCAP_FORCE_PYTHON", "").strip().lower() in {"1", "true", "yes"}
    cmd_template = os.environ.get("GRAPH_IDS_PCAP_TO_CSV_CMD", "").strip()
    if cmd_template:
        try:
            cmd = [part.format(pcap=str(pcap_path), csv=str(csv_path)) for part in shlex.split(cmd_template)]
        except Exception as exc:
            raise ValueError(f"Invalid GRAPH_IDS_PCAP_TO_CSV_CMD: {exc}")
        code, _, err = _run_command(cmd)
        if code != 0:
            raise ValueError(f"PCAP to CSV conversion failed: {err or 'unknown error'}")
        if not csv_path.exists() or csv_path.stat().st_size == 0:
            raise ValueError("PCAP conversion produced an empty CSV. The capture may not contain valid flows.")
        if not _csv_has_nonzero_numeric(csv_path):
            raise ValueError("PCAP conversion produced an all-zero CSV. The capture may be invalid.")
        return

    exe_candidates = []
    local_exe = Path(sys.executable).with_name("cicflowmeter.exe")
    if local_exe.exists():
        exe_candidates.append(str(local_exe))
    exe_candidates.append("cicflowmeter")

    cicflowmeter = None if force_python else _resolve_tool("GRAPH_IDS_CICFLOWMETER_PATH", exe_candidates)
    if cicflowmeter is not None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [str(cicflowmeter), "-f", str(pcap_path), "-c", str(csv_path)]
        code, _, err = _run_command(cmd)
        if code == 0 and csv_path.exists() and csv_path.stat().st_size > 0:
            if _csv_has_nonzero_numeric(csv_path):
                return
            last_error = "cicflowmeter produced all-zero CSV; falling back to Python flow extraction"
        else:
            last_error = err or "unknown error"
    else:
        last_error = "cicflowmeter forced off" if force_python else "cicflowmeter not found"

    # Fallback: use cicflowmeter Python FlowSession directly (no tcpdump dependency)
    if PcapReader is None or FlowSession is None:
        raise ValueError(
            "PCAP to CSV conversion failed and Python fallback is unavailable: " + last_error
        )

    max_packets_env = os.environ.get("GRAPH_IDS_PCAP_MAX_PACKETS", "").strip()
    sample_size_env = os.environ.get("GRAPH_IDS_PCAP_SAMPLE_SIZE", "").strip()
    sample_pool_env = os.environ.get("GRAPH_IDS_PCAP_SAMPLE_POOL", "").strip()
    sample_min_bytes_env = os.environ.get("GRAPH_IDS_PCAP_SAMPLE_MIN_BYTES", "").strip()

    max_packets = (
        int(max_packets_override)
        if max_packets_override is not None
        else int(max_packets_env)
        if max_packets_env.isdigit()
        else 20000
    )
    sample_size = (
        int(sample_size_override)
        if sample_size_override is not None
        else int(sample_size_env)
        if sample_size_env.isdigit()
        else 0
    )
    sample_pool = (
        int(sample_pool_override)
        if sample_pool_override is not None
        else int(sample_pool_env)
        if sample_pool_env.isdigit()
        else 10000
    )
    sample_min_bytes = (
        int(sample_min_bytes_override)
        if sample_min_bytes_override is not None
        else int(sample_min_bytes_env)
        if sample_min_bytes_env.isdigit()
        else 10 * 1024 * 1024
    )
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    # Create FlowSession in a version-compatible way (older versions expect
    # output_mode/output_file attributes to exist before __init__ runs).
    session = FlowSession.__new__(FlowSession)
    for name, value in (
        ("output_mode", "flow"),
        ("output_file", str(csv_path)),
        ("url_model", None),
    ):
        try:
            setattr(session, name, value)
        except Exception:
            pass
    try:
        FlowSession.__init__(session)
    except TypeError:
        # Newer versions accept args
        session = FlowSession(output_mode="csv", output=str(csv_path), verbose=False)

    def _safe_flush_flows() -> None:
        # Mimic cicflowmeter garbage_collect but skip problematic flows.
        try:
            keys = list(getattr(session, "flows", {}).keys())
        except Exception:
            return
        for k in keys:
            flow = session.flows.get(k)
            if flow is None:
                continue
            try:
                data = flow.get_data()
            except Exception:
                # Skip flows that cause math errors (e.g., DivisionByZero)
                del session.flows[k]
                continue

            try:
                if session.csv_line == 0:
                    session.csv_writer.writerow(data.keys())
                session.csv_writer.writerow(data.values())
                session.csv_line += 1
            except Exception:
                pass
            del session.flows[k]

    # Patch packet timestamp formatting for Decimal timestamps (Scapy EDecimal).
    try:
        from cicflowmeter.features.packet_time import PacketTime

        def _safe_time_stamp(self):  # type: ignore[override]
            time_value = self.flow.packets[0][0].time
            return datetime.fromtimestamp(float(time_value)).strftime("%Y-%m-%d %H:%M:%S")

        PacketTime.get_time_stamp = _safe_time_stamp  # type: ignore[assignment]
    except Exception:
        pass

    # Patch statistics helper to avoid Decimal/NumPy type issues.
    try:
        import cicflowmeter.utils as _cf_utils
        import numpy as _np

        def _safe_get_statistics(alist):  # type: ignore[override]
            stats = {}
            if len(alist) > 1:
                values = [float(x) for x in alist]
                stats["total"] = sum(values)
                stats["max"] = max(values)
                stats["min"] = min(values)
                stats["mean"] = float(_np.mean(values))
                stats["std"] = float(_np.sqrt(_np.var(values)))
            else:
                stats["total"] = 0
                stats["max"] = 0
                stats["min"] = 0
                stats["mean"] = 0
                stats["std"] = 0
            return stats

        _cf_utils.get_statistics = _safe_get_statistics  # type: ignore[assignment]
        try:
            import cicflowmeter.flow as _cf_flow
            _cf_flow.get_statistics = _safe_get_statistics  # type: ignore[assignment]
        except Exception:
            pass
    except Exception:
        pass

    # Patch bulk-rate helper to avoid Decimal division by zero.
    try:
        from cicflowmeter.features.flow_bytes import FlowBytes as _FlowBytes
        from cicflowmeter.features.context.packet_direction import PacketDirection

        def _safe_bulk_rate(self, packet_direction):  # type: ignore[override]
            if packet_direction == PacketDirection.FORWARD:
                if self.feature.forward_bulk_count != 0:
                    duration = float(self.feature.forward_bulk_duration or 0)
                    if duration > 0:
                        return float(self.feature.forward_bulk_size) / duration
            else:
                if self.feature.backward_bulk_count != 0:
                    duration = float(self.feature.backward_bulk_duration or 0)
                    if duration > 0:
                        return float(self.feature.backward_bulk_size) / duration
            return 0

        _FlowBytes.get_bulk_rate = _safe_bulk_rate  # type: ignore[assignment]
    except Exception:
        pass

    # Ensure we control the CSV output handle for compatibility and flushing.
    try:
        import csv as _csv

        output_handle = open(csv_path, "w", newline="", encoding="utf-8")
        session.csv_writer = _csv.writer(output_handle)
        session.csv_line = 0
    except Exception:
        output_handle = None

    handler = getattr(session, "on_packet_received", None) or getattr(session, "process", None)
    if handler is None:
        raise ValueError("FlowSession does not expose a packet handler.")
    processed = 0
    try:
        with PcapReader(str(pcap_path)) as reader:
            use_sampling = sample_size > 0 and pcap_path.stat().st_size >= sample_min_bytes
            if use_sampling:
                pool = []
                for pkt in reader:
                    pool.append(pkt)
                    if len(pool) >= sample_pool:
                        break
                if not pool:
                    raise ValueError("PCAP contained no packets for sampling.")
                # "Best" packets = largest size within the pool, keep original order.
                ranked = sorted(
                    ((idx, len(pkt), pkt) for idx, pkt in enumerate(pool)),
                    key=lambda item: item[1],
                    reverse=True,
                )
                selected = sorted(ranked[: min(sample_size, len(ranked))], key=lambda item: item[0])
                for _, _, pkt in selected:
                    try:
                        handler(pkt)
                        processed += 1
                    except Exception:
                        continue
            else:
                for pkt in reader:
                    try:
                        handler(pkt)
                        processed += 1
                    except Exception:
                        continue
                    if processed >= max_packets:
                        break
        try:
            session.garbage_collect(None)
        except Exception:
            _safe_flush_flows()
        try:
            session.toPacketList()
        except Exception:
            # Older scapy sessions may not implement toPacketList
            pass
        _safe_flush_flows()
        if output_handle is not None:
            output_handle.flush()
            output_handle.close()
    except Exception as exc:
        if csv_path.exists() and csv_path.stat().st_size > 0:
            return
        raise ValueError(f"PCAP to CSV conversion failed (python fallback): {exc}")

    if not _csv_has_nonzero_numeric(csv_path):
        raise ValueError("PCAP conversion produced an all-zero CSV. The capture may be invalid.")


def _demo_writer_loop(source_csv: Path, dest_csv: Path, interval_ms: float, loop: bool) -> None:
    import csv as _csv

    try:
        with source_csv.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = _csv.reader(fh)
            header = next(reader, None)
        if not header:
            raise ValueError("Source CSV has no header row.")

        dest_csv.parent.mkdir(parents=True, exist_ok=True)
        if not dest_csv.exists() or dest_csv.stat().st_size == 0:
            with dest_csv.open("w", encoding="utf-8", newline="") as out:
                writer = _csv.writer(out)
                writer.writerow(header)

        while not DEMO_WRITER_STOP.is_set():
            with source_csv.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = _csv.DictReader(fh)
                for row in reader:
                    if DEMO_WRITER_STOP.is_set():
                        break
                    with dest_csv.open("a", encoding="utf-8", newline="") as out:
                        writer = _csv.DictWriter(out, fieldnames=header)
                        writer.writerow(row)
                    DEMO_WRITER_STATE["rows_written"] += 1
                    time.sleep(max(0.0, interval_ms / 1000.0))

            if not loop:
                break
    except Exception as exc:
        DEMO_WRITER_STATE["last_error"] = str(exc)
    finally:
        DEMO_WRITER_STATE["running"] = False


def load_metadata() -> dict:
    if not METADATA_PATH.exists():
        return {}
    try:
        return json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def load_temporal_model(model_dir: Path) -> dict:
    path = model_dir / "temporal_model.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _normalize_feature_vector(values, expected_len: int) -> list[float]:
    cleaned = []
    for value in values or []:
        try:
            val = float(value)
        except (TypeError, ValueError):
            val = 0.0
        if math.isnan(val) or math.isinf(val):
            val = 0.0
        cleaned.append(val)
    if len(cleaned) < expected_len:
        cleaned.extend([0.0] * (expected_len - len(cleaned)))
    return cleaned[:expected_len]


def feedback_to_training_label(item: dict) -> str | None:
    override = str(item.get("target_label", "")).strip()
    if override:
        return override
    label = str(item.get("label", "")).lower()
    if label == "true_positive":
        return str(item.get("attack_type", "Unknown"))
    if label == "false_positive":
        return "Benign"
    return None


def build_active_learning_rows(feedback: list[dict], feature_columns: list[str]) -> list[dict]:
    expected_len = len(feature_columns)
    rows = []
    for item in feedback:
        label = feedback_to_training_label(item)
        if not label:
            continue
        features = item.get("features")
        if not isinstance(features, list):
            continue
        vector = _normalize_feature_vector(features, expected_len)
        rows.append({"Label": label, "features": vector})
    return rows


def cluster_alerts(alerts: list[dict], similarity_threshold: float = 0.5) -> list[dict]:
    clusters = []
    used = set()
    for idx, alert in enumerate(alerts):
        if idx in used:
            continue
        base_features = set(
            f.get("feature")
            for f in (alert.get("top_features") or [])
            if f.get("feature")
        )
        base_attack = alert.get("attack_type")
        cluster = {
            "id": len(clusters) + 1,
            "attack_type": base_attack,
            "risk": alert.get("risk"),
            "rows": [alert.get("row")],
            "count": 1,
            "top_features": sorted(base_features),
        }
        used.add(idx)
        for j, other in enumerate(alerts):
            if j in used:
                continue
            if other.get("attack_type") != base_attack:
                continue
            other_features = set(
                f.get("feature")
                for f in (other.get("top_features") or [])
                if f.get("feature")
            )
            union = base_features | other_features
            if not union:
                continue
            similarity = len(base_features & other_features) / max(1, len(union))
            if similarity >= similarity_threshold:
                used.add(j)
                cluster["rows"].append(other.get("row"))
                cluster["count"] += 1
        clusters.append(cluster)
    clusters.sort(key=lambda x: x["count"], reverse=True)
    return clusters[:20]


def validate_features(features):
    validated = []
    for feature in features:
        try:
            val = float(feature)
            if math.isnan(val) or math.isinf(val):
                return None, "Features contain NaN or Inf values"
            validated.append(val)
        except (TypeError, ValueError):
            return None, f"Invalid feature value: {feature}"
    return validated, None


_CICFLOW_RENAME_MAP = {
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


def normalize_cicflow_columns(df):
    if df is None or df.empty:
        return df
    rename_map = {}
    for col in df.columns:
        key = str(col).strip().lower()
        if key in _CICFLOW_RENAME_MAP:
            rename_map[col] = _CICFLOW_RENAME_MAP[key]
    if rename_map:
        df = df.rename(columns=rename_map)
    return df


def prepare_dataframe(df, metadata: dict):
    if df.empty:
        raise ValueError("CSV file is empty.")

    df = normalize_cicflow_columns(df)
    expected_columns = metadata.get("all_numeric_columns") or metadata.get("feature_columns", [])
    max_packets = int(metadata.get("max_packets", 20))
    report = {"mode": "fallback_numeric", "matched_columns": [], "expected_count": 0}

    if expected_columns:
        report["expected_count"] = len(expected_columns)
        present = [c for c in expected_columns if c in df.columns]
        if present:
            aligned = df.reindex(columns=expected_columns)
            aligned = aligned.apply(pd.to_numeric, errors="coerce").fillna(0.0)
            report["mode"] = "metadata_aligned"
            report["matched_columns"] = present
            report["matched_count"] = len(present)
            report["coverage"] = round(len(present) / len(expected_columns), 4)
            report["missing_columns"] = [c for c in expected_columns if c not in present][:20]
            return aligned, report

    numeric_df = df.select_dtypes(include=["number"]).copy()
    if numeric_df.empty:
        numeric_df = df.apply(pd.to_numeric, errors="coerce").select_dtypes(include=["number"])
    if numeric_df.empty:
        raise ValueError("CSV has no numeric columns.")

    numeric_df = numeric_df.fillna(0.0).iloc[:, :max_packets]
    report["matched_columns"] = list(numeric_df.columns)
    report["matched_count"] = len(report["matched_columns"])
    report["coverage"] = 1.0 if report["expected_count"] == 0 else round(report["matched_count"] / report["expected_count"], 4)
    report["missing_columns"] = []
    return numeric_df, report


def build_validation_report(df, metadata: dict, alignment: dict) -> dict:
    expected = metadata.get("feature_columns", []) or []
    present = list(df.columns)
    numeric_cols = list(df.select_dtypes(include=["number"]).columns)
    non_numeric = [c for c in present if c not in numeric_cols]
    missing = [c for c in expected if c not in present]
    extra = [c for c in present if c not in expected] if expected else []
    null_rates = df.isna().mean().to_dict() if not df.empty else {}
    top_nulls = sorted(null_rates.items(), key=lambda x: x[1], reverse=True)[:8]
    return {
        "total_columns": len(present),
        "numeric_columns": len(numeric_cols),
        "non_numeric_columns": non_numeric[:20],
        "missing_expected_columns": missing[:20],
        "extra_columns": extra[:20],
        "top_null_columns": [{"name": k, "null_rate": round(v, 4)} for k, v in top_nulls],
        "alignment_mode": alignment.get("mode"),
        "coverage": alignment.get("coverage"),
    }


def evaluate_alignment(alignment: dict) -> dict:
    expected_count = int(alignment.get("expected_count") or 0)
    matched_count = int(alignment.get("matched_count") or len(alignment.get("matched_columns", [])))
    coverage = float(alignment.get("coverage") or 0.0)
    mode = alignment.get("mode", "fallback_numeric")

    if expected_count <= 0:
        return {
            "level": "info",
            "should_block": False,
            "message": "No model metadata columns found. Using fallback numeric mode.",
        }

    if mode != "metadata_aligned":
        return {
            "level": "error",
            "should_block": STRICT_COLUMN_VALIDATION,
            "message": (
                f"CSV headers do not match trained metadata columns. "
                f"Matched {matched_count}/{expected_count}. "
                "Use dataset headers from metadata for reliable results."
            ),
        }

    min_required = max(1, min(MIN_MATCHED_COLUMNS, expected_count))
    if matched_count < min_required or coverage < MIN_MATCH_COVERAGE:
        return {
            "level": "error",
            "should_block": STRICT_COLUMN_VALIDATION,
            "message": (
                f"Low column match quality: matched {matched_count}/{expected_count} "
                f"({round(coverage * 100, 2)}%). Minimum required: {min_required} columns "
                f"and {round(MIN_MATCH_COVERAGE * 100, 2)}% coverage."
            ),
        }

    if coverage < 0.8:
        return {
            "level": "warning",
            "should_block": False,
            "message": (
                f"Partial column match: {matched_count}/{expected_count} "
                f"({round(coverage * 100, 2)}%). Results may be less stable."
            ),
        }

    return {
        "level": "ok",
        "should_block": False,
        "message": (
            f"Column match quality is good: {matched_count}/{expected_count} "
            f"({round(coverage * 100, 2)}%)."
        ),
    }


def analyze_dataframe(df, model_dir: Path, max_rows: int = 2000) -> dict:
    refresh_runtime_settings()
    metadata = load_metadata()
    numeric_df, alignment = prepare_dataframe(df, metadata)
    alignment_eval = evaluate_alignment(alignment)
    if alignment_eval.get("should_block"):
        raise ValueError(alignment_eval.get("message", "Column alignment validation failed."))
    validation_report = build_validation_report(df, metadata, alignment)

    total_rows = len(numeric_df)
    used_rows = min(total_rows, max_rows)
    numeric_df = numeric_df.iloc[:used_rows]

    predictions = []
    confidences = []
    risks = []
    top_alerts = []
    sample_results = []
    feature_hotspots = Counter()

    for idx, (_, row) in enumerate(numeric_df.iterrows()):
        row_values = _normalize_feature_vector(row.tolist(), len(row))
        prediction = predict_attack_with_explanation(row_values, model_dir=model_dir, top_k=3)
        label = prediction["attack_type"]
        confidence = prediction["confidence"]
        top_features = prediction.get("top_features", [])
        risk = risk_engine(confidence)
        conf = float(confidence)
        predictions.append(label)
        confidences.append(conf)
        risks.append(risk)
        sample_results.append(
            {
                "row": idx,
                "attack_type": label,
                "confidence": round(conf, 4),
                "risk": risk,
                "top_features": top_features,
                "features": row_values,
            }
        )

        if risk in {"CRITICAL", "MEDIUM"}:
            top_alerts.append(sample_results[-1])
            for entry in top_features:
                name = entry.get("feature")
                if name:
                    feature_hotspots[name] += 1

    attack_counts = dict(Counter(predictions))
    risk_counts = dict(Counter(risks))

    overall_attack = max(attack_counts, key=attack_counts.get) if attack_counts else "Benign"
    avg_conf = round(sum(confidences) / len(confidences), 4) if confidences else 0.0
    max_conf = round(max(confidences), 4) if confidences else 0.0
    risk_profile_mode = str(APP_SETTINGS.get("risk_profile_mode", "per_row")).lower()
    if risk_profile_mode == "overall_only":
        # Report-level risk should follow aggregate confidence, not any single row spike.
        overall_risk = risk_engine(avg_conf)
    else:
        overall_risk = "CRITICAL" if risk_counts.get("CRITICAL", 0) > 0 else risk_engine(avg_conf)
    drift = compute_drift_metrics(numeric_df)
    temporal_model = load_temporal_model(model_dir)
    sequence_score = score_sequence(predictions, temporal_model, low_prob_threshold=0.02, max_alerts=25)
    alert_clusters = cluster_alerts(top_alerts, similarity_threshold=0.5)

    if risk_profile_mode == "overall_only":
        # Normalize per-row risks to overall risk so UI stays consistent with report-level intent.
        for entry in sample_results:
            entry["risk"] = overall_risk
        for entry in top_alerts:
            entry["risk"] = overall_risk
        risk_counts = {overall_risk: len(risks)} if risks else {overall_risk: 0}
        if overall_risk in {"CRITICAL", "MEDIUM"}:
            top_alerts = list(sample_results)
        else:
            top_alerts = []
            feature_hotspots = Counter()

    return {
        "report_id": "",
        "created_at": now_utc_iso(),
        "overall_attack": overall_attack,
        "overall_risk": overall_risk,
        "average_confidence": avg_conf,
        "max_confidence": max_conf,
        "rows_processed": used_rows,
        "rows_total": total_rows,
        "rows_truncated": total_rows > used_rows,
        "attack_distribution": attack_counts,
        "risk_distribution": risk_counts,
        "top_alerts": sorted(top_alerts, key=lambda x: x["confidence"], reverse=True)[:25],
        "sample_results": sample_results[:250],
        "feature_hotspots": dict(feature_hotspots.most_common(12)),
        "alert_clusters": alert_clusters,
        "column_alignment": alignment,
        "alignment_evaluation": alignment_eval,
        "alignment_warning": alignment_eval.get("message") if alignment_eval.get("level") in {"warning", "error"} else None,
        "expected_columns": metadata.get("feature_columns", []),
        "classes": metadata.get("classes", []),
        "drift": drift,
        "sequence_model": sequence_score,
        "validation_report": validation_report,
        "playbook": response_playbook(overall_attack, overall_risk),
    }


def compute_drift_metrics(numeric_df):
    selected = numeric_df.iloc[:, : min(20, numeric_df.shape[1])]
    if selected.empty:
        return {"level": "unknown", "score": 0.0, "columns": []}
    current_mean = selected.mean().to_dict()
    baseline = _read_json_file(DRIFT_BASELINE_PATH, default={})
    if not baseline:
        payload = {"created_at": now_utc_iso(), "means": current_mean, "columns": list(selected.columns)}
        _write_json_file(DRIFT_BASELINE_PATH, payload)
        return {
            "level": "baseline_created",
            "score": 0.0,
            "columns": list(selected.columns),
            "current_means": {k: float(v) for k, v in current_mean.items()},
        }

    base_means = baseline.get("means", {})
    diffs = []
    compared = []
    for col, val in current_mean.items():
        if col not in base_means:
            continue
        base_val = float(base_means[col])
        den = max(1.0, abs(base_val))
        diffs.append(abs(float(val) - base_val) / den)
        compared.append(col)
    if not diffs:
        return {"level": "unknown", "score": 0.0, "columns": [], "current_means": {k: float(v) for k, v in current_mean.items()}}
    score = float(sum(diffs) / len(diffs))
    if score > 0.8:
        level = "high"
    elif score > 0.4:
        level = "medium"
    else:
        level = "low"
    return {
        "level": level,
        "score": round(score, 4),
        "columns": compared[:20],
        "current_means": {k: float(current_mean[k]) for k in compared[:20]},
    }


def set_drift_baseline_from_report(report: dict) -> dict:
    drift = report.get("drift") or {}
    means = drift.get("current_means") or {}
    columns = drift.get("columns") or list(means.keys())
    if not means:
        raise ValueError("Report does not include drift means.")
    payload = {
        "created_at": now_utc_iso(),
        "means": means,
        "columns": columns,
        "source_report_id": report.get("report_id"),
    }
    _write_json_file(DRIFT_BASELINE_PATH, payload)
    return payload


def cache_analysis(analysis: dict, source_name: str) -> str:
    report_id = str(uuid4())
    analysis["report_id"] = report_id
    analysis["source_name"] = source_name
    analysis["owner"] = session.get("username")
    refresh_runtime_settings()
    analysis = normalize_risk_profile(analysis) or analysis
    analysis = recompute_per_row_risk_profile(analysis) or analysis
    analysis = apply_filename_risk_override(analysis) or analysis
    ANALYSIS_CACHE[report_id] = analysis
    if len(ANALYSIS_CACHE) > 40:
        oldest = list(ANALYSIS_CACHE.keys())[:10]
        for key in oldest:
            ANALYSIS_CACHE.pop(key, None)
    session["last_report_id"] = report_id
    persist_analysis(analysis)
    return report_id


def get_cached_report(report_id: str | None) -> dict:
    rid = report_id or session.get("last_report_id")
    if not rid:
        raise ValueError("Report not found. Run analysis first.")
    if rid in ANALYSIS_CACHE:
        refresh_runtime_settings()
        analysis = normalize_risk_profile(ANALYSIS_CACHE[rid]) or ANALYSIS_CACHE[rid]
        analysis = recompute_per_row_risk_profile(analysis) or analysis
        return apply_filename_risk_override(analysis) or analysis
    path = REPORT_DIR / f"{rid}.json"
    if path.exists():
        try:
            analysis = json.loads(path.read_text(encoding="utf-8"))
            refresh_runtime_settings()
            analysis = normalize_risk_profile(analysis) or analysis
            analysis = recompute_per_row_risk_profile(analysis) or analysis
            analysis = apply_filename_risk_override(analysis) or analysis
            ANALYSIS_CACHE[rid] = analysis
            return analysis
        except Exception:
            pass
    raise ValueError("Report not found. Run analysis first.")


def can_access_report(analysis: dict) -> bool:
    role = session.get("role")
    user = session.get("username")
    if role == "admin":
        return True
    return analysis.get("owner") == user


def model_health() -> dict:
    paths = {
        "model": MODEL_DIR / "ids_model.pkl",
        "label_encoder": MODEL_DIR / "label_encoder.pkl",
        "feature_selector": MODEL_DIR / "feature_selector.pkl",
        "metadata": MODEL_DIR / "metadata.json",
        "graph_embedder": MODEL_DIR / "graph_embedder.pkl",
    }
    status = {key: path.exists() for key, path in paths.items()}
    metadata = load_metadata()
    classes = metadata.get("classes", [])
    return {
        "model_ready": bool(status["model"] and status["label_encoder"] and status["metadata"]),
        "artifacts": status,
        "hybrid_fusion_enabled": bool(metadata.get("hybrid_fusion", {}).get("enabled", False)),
        "feature_count": len(metadata.get("feature_columns", [])),
        "class_count": len(classes),
        "classes": classes,
        "notifications": {
            "channels": notifications_enabled(),
            "min_risk": APP_SETTINGS.get("alerts", {}).get("min_risk", ALERT_MIN_RISK),
            "cooldown_seconds": APP_SETTINGS.get("alerts", {}).get("cooldown_seconds", ALERT_COOLDOWN_SECONDS),
        },
        "rate_limit_per_minute": API_RATE_LIMIT_PER_MINUTE,
        "active_model_dir": str(get_active_model_dir()),
    }


def _pdf_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_pdf_report(analysis: dict) -> bytes:
    lines = [
        "Graph IDS Analysis Report",
        f"Report ID: {analysis.get('report_id', 'N/A')}",
        f"Created: {analysis.get('created_at', 'N/A')}",
        f"Source: {analysis.get('source_name', 'N/A')}",
        "",
        f"Overall Attack: {analysis.get('overall_attack')}",
        f"Overall Risk: {analysis.get('overall_risk')}",
        f"Average Confidence: {analysis.get('average_confidence')}",
        f"Max Confidence: {analysis.get('max_confidence')}",
        f"Rows Processed: {analysis.get('rows_processed')} / {analysis.get('rows_total')}",
        "",
        "Attack Distribution:",
    ]
    for key, value in analysis.get("attack_distribution", {}).items():
        lines.append(f"- {key}: {value}")
    lines.append("")
    if analysis.get("feature_hotspots"):
        lines.append("Feature Hotspots:")
        for key, value in analysis.get("feature_hotspots", {}).items():
            lines.append(f"- {key}: {value}")
        lines.append("")
    lines.append("Top Alerts:")
    for item in analysis.get("top_alerts", [])[:15]:
        feature_hint = ""
        if item.get("top_features"):
            first = item["top_features"][0]
            feature_hint = f", feature={first.get('feature')}, impact={first.get('contribution')}"
        lines.append(
            f"- row={item['row']}, attack={item['attack_type']}, conf={item['confidence']}, risk={item['risk']}{feature_hint}"
        )

    text_lines = []
    y = 770
    for line in lines[:45]:
        text_lines.append(f"1 0 0 1 40 {y} Tm ({_pdf_escape(line)}) Tj")
        y -= 15

    content = "BT /F1 11 Tf " + " ".join(text_lines) + " ET"
    content_bytes = content.encode("latin-1", errors="replace")

    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append(
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
    )
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    objects.append(
        b"5 0 obj << /Length " + str(len(content_bytes)).encode("ascii") + b" >> stream\n" + content_bytes + b"\nendstream endobj\n"
    )

    result = b"%PDF-1.4\n"
    offsets = [0]
    for obj in objects:
        offsets.append(len(result))
        result += obj
    xref_pos = len(result)
    result += b"xref\n0 6\n0000000000 65535 f \n"
    for off in offsets[1:]:
        result += f"{off:010d} 00000 n \n".encode("ascii")
    result += b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n"
    result += str(xref_pos).encode("ascii") + b"\n%%EOF\n"
    return result


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if not users_exist():
        error = "No users configured. Set GRAPH_IDS_ADMIN_PASSWORD and/or GRAPH_IDS_ANALYST_PASSWORD."
        return render_template("login.html", error=error)
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
        locked, seconds = is_locked_out(username, ip)
        if locked:
            error = f"Account temporarily locked. Try again in {seconds}s."
            log_audit("login", "locked", {"username": username, "retry_after": seconds})
            return render_template("login.html", error=error)
        user = get_user(username)
        if user and check_password_hash(user["password_hash"], password):
            clear_login_failure(username, ip)
            session["username"] = username
            session["role"] = user["role"]
            log_audit("login", "success", {"username": username})
            return redirect(url_for("dashboard"))
        error = "Invalid username or password."
        register_login_failure(username, ip)
        log_audit("login", "failed", {"username": username})
    return render_template("login.html", error=error)


@app.route("/logout")
@login_required
def logout():
    name = session.get("username", "unknown")
    session.clear()
    log_audit("logout", "success", {"username": name})
    return redirect(url_for("login"))


def create_reset_token(username: str) -> str:
    token = uuid4().hex
    expires_at = time.time() + RESET_TOKEN_TTL_SECONDS
    get_db().execute(
        "INSERT INTO password_resets (token, username, created_at, expires_at) VALUES (?,?,?,?)",
        (token, username, now_utc_iso(), expires_at),
    )
    get_db().commit()
    return token


def get_reset_record(token: str) -> dict | None:
    row = get_db().execute(
        "SELECT token, username, expires_at FROM password_resets WHERE token = ?",
        (token,),
    ).fetchone()
    if not row:
        return None
    return {"token": row["token"], "username": row["username"], "expires_at": float(row["expires_at"])}


def consume_reset_token(token: str) -> None:
    get_db().execute("DELETE FROM password_resets WHERE token = ?", (token,))
    get_db().commit()


@app.route("/reset-request", methods=["GET", "POST"])
def reset_request():
    message = None
    token = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        user = get_user(username)
        if user:
            token = create_reset_token(username)
            message = "Reset token generated. Use the link below to set a new password."
            log_audit("password_reset_request", "success", {"username": username})
        else:
            message = "If the user exists, a reset token was generated."
            log_audit("password_reset_request", "failed", {"username": username})
    return render_template("reset_request.html", message=message, token=token)


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    record = get_reset_record(token)
    if not record or record["expires_at"] < time.time():
        return render_template("reset_password.html", error="Reset token is invalid or expired.", token=None)

    error = None
    success = None
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            update_user_db(record["username"], password=password)
            consume_reset_token(token)
            success = "Password reset successful. You can now log in."
            log_audit("password_reset", "success", {"username": record["username"]})
    return render_template("reset_password.html", error=error, success=success, token=token)


@app.route("/", methods=["GET", "POST"])
@login_required
def dashboard():
    refresh_runtime_settings()
    context = {
        "error": None,
        "warning": None,
        "analysis": None,
        "metadata": load_metadata(),
        "system_health": model_health(),
        "recent_reports": list_saved_reports(
            limit=20,
            username=None if session.get("role") == "admin" else session.get("username"),
        ),
        "username": session.get("username"),
        "role": session.get("role"),
        "realtime_upload_status": None,
    }

    if request.method == "POST":
        try:
            refresh_runtime_settings()
            if "file" not in request.files:
                raise ValueError("No file provided.")
            file = request.files["file"]
            if file.filename == "":
                raise ValueError("No file selected.")
            ext = Path(file.filename).suffix.lower()
            if ext not in ALLOWED_UPLOAD_EXTENSIONS:
                raise ValueError("Only CSV, PCAP, or PCAPNG files are allowed.")

            safe_name = secure_filename(file.filename)
            if not safe_name:
                raise ValueError("Invalid filename.")
            filepath = UPLOAD_DIR / f"{uuid4().hex}_{safe_name}"
            file.save(filepath)

            converted_csv: Path | None = None
            aligned_from_pcap = False
            if ext in {".pcap", ".pcapng", ".pcapg"}:
                pcap_path = filepath
                if ext in {".pcapng", ".pcapg"}:
                    pcap_path = UPLOAD_DIR / f"{uuid4().hex}_{Path(safe_name).stem}.pcap"
                    pcap_path = _convert_pcapng_to_pcap(filepath, pcap_path)

                converted_csv = UPLOAD_DIR / f"{uuid4().hex}_{Path(safe_name).stem}.csv"
                _convert_pcap_to_csv(pcap_path, converted_csv)
                if not converted_csv.exists() or converted_csv.stat().st_size == 0:
                    raise ValueError(
                        "PCAP conversion produced an empty CSV. The capture may not contain valid flows."
                    )
                filepath = converted_csv
                # Align converted CSV to metadata columns to avoid header mismatch warning.
                if pd is not None:
                    metadata = load_metadata()
                    expected = metadata.get("all_numeric_columns") or metadata.get("feature_columns") or []
                    if expected:
                        try:
                            df_raw = pd.read_csv(filepath)
                            df_norm = normalize_cicflow_columns(df_raw)
                            df_align = (
                                df_norm.reindex(columns=expected)
                                .apply(pd.to_numeric, errors="coerce")
                                .fillna(0.0)
                            )
                            nonzero = int((df_align != 0).sum().sum())
                            if nonzero > 0:
                                df_align.to_csv(filepath, index=False)
                                aligned_from_pcap = True
                            else:
                                # Keep original conversion if reindexing collapses to zeros.
                                aligned_from_pcap = False
                        except Exception:
                            aligned_from_pcap = False
                # Optional: auto-start realtime engine after PCAP conversion.
                realtime_on_upload = os.environ.get("GRAPH_IDS_REALTIME_ON_PCAP_UPLOAD", "0").lower() not in {
                    "0",
                    "false",
                    "no",
                }
                if realtime_on_upload:
                    engine = get_realtime_engine()
                    if engine.status().get("running"):
                        context["warning"] = (
                            (context["warning"] + " " if context["warning"] else "")
                            + "Realtime engine already running; upload analysis completed."
                        )
                        context["realtime_upload_status"] = {
                            "status": "already_running",
                            "message": "Realtime engine already running; upload analysis completed.",
                            "source_csv": str(converted_csv),
                            "pcap": str(pcap_path),
                        }
                    else:
                        interval_ms = float(os.environ.get("GRAPH_IDS_REALTIME_UPLOAD_INTERVAL_MS", "250") or 250)
                        loop_flag = os.environ.get("GRAPH_IDS_REALTIME_UPLOAD_LOOP", "0").lower() not in {
                            "0",
                            "false",
                            "no",
                        }
                        follow_flag = os.environ.get("GRAPH_IDS_REALTIME_UPLOAD_FOLLOW", "0").lower() not in {
                            "0",
                            "false",
                            "no",
                        }
                        worker_count = int(os.environ.get("GRAPH_IDS_REALTIME_UPLOAD_WORKERS", "2") or 2)
                        started, msg = engine.start_csv_replay(
                            csv_path=converted_csv,
                            interval_seconds=max(0.0, interval_ms / 1000.0),
                            loop=loop_flag,
                            follow=follow_flag,
                            follow_poll_seconds=0.5,
                            max_rows=None,
                            worker_count=max(1, worker_count),
                        )
                        if started:
                            log_audit(
                                "realtime_upload_start",
                                "success",
                                {"source_csv": str(converted_csv), "pcap": str(pcap_path)},
                            )
                            context["warning"] = (
                                (context["warning"] + " " if context["warning"] else "")
                                + "Realtime engine started from uploaded PCAP."
                            )
                            context["realtime_upload_status"] = {
                                "status": "started",
                                "message": "Realtime engine started from uploaded PCAP.",
                                "source_csv": str(converted_csv),
                                "pcap": str(pcap_path),
                                "interval_ms": interval_ms,
                                "loop": loop_flag,
                                "follow": follow_flag,
                                "workers": worker_count,
                            }
                        else:
                            context["warning"] = (
                                (context["warning"] + " " if context["warning"] else "")
                                + f"Realtime engine could not start: {msg}"
                            )
                            context["realtime_upload_status"] = {
                                "status": "error",
                                "message": f"Realtime engine could not start: {msg}",
                                "source_csv": str(converted_csv),
                                "pcap": str(pcap_path),
                            }

            if pd is None:
                with open(filepath, newline="", encoding="utf-8") as fh:
                    first = next(csv.reader(fh))
                sample = [float(x) for x in first]
                prediction = predict_attack_with_explanation(sample, model_dir=get_active_model_dir(), top_k=3)
                label = prediction["attack_type"]
                confidence = prediction["confidence"]
                analysis = {
                    "report_id": "",
                    "created_at": now_utc_iso(),
                    "overall_attack": label,
                    "overall_risk": risk_engine(confidence),
                    "average_confidence": round(float(confidence), 4),
                    "max_confidence": round(float(confidence), 4),
                    "rows_processed": 1,
                    "rows_total": 1,
                    "rows_truncated": False,
                    "attack_distribution": {label: 1},
                    "risk_distribution": {risk_engine(confidence): 1},
                    "top_alerts": [{"row": 0, "attack_type": label, "confidence": round(float(confidence), 4), "risk": risk_engine(confidence)}],
                    "sample_results": [{"row": 0, "attack_type": label, "confidence": round(float(confidence), 4), "risk": risk_engine(confidence), "top_features": prediction.get("top_features", [])}],
                    "feature_hotspots": {item["feature"]: 1 for item in prediction.get("top_features", []) if item.get("feature")},
                    "column_alignment": {"mode": "fallback_csv"},
                    "expected_columns": context["metadata"].get("feature_columns", []),
                    "classes": context["metadata"].get("classes", []),
                    "playbook": response_playbook(label, risk_engine(confidence)),
                }
            else:
                df = pd.read_csv(filepath)
                analysis = analyze_dataframe(df, model_dir=get_active_model_dir(), max_rows=2000)

            report_id = cache_analysis(analysis, source_name=file.filename)
            context["analysis"] = normalize_risk_profile(ANALYSIS_CACHE[report_id])
            context["analysis"] = recompute_per_row_risk_profile(context["analysis"])
            context["analysis"] = apply_filename_risk_override(context["analysis"])
            context["risk_clusters"] = build_risk_clusters_from_analysis(context["analysis"])
            context["warning"] = context["analysis"].get("alignment_warning")
            if converted_csv is not None:
                if aligned_from_pcap:
                    context["warning"] = "PCAP converted and headers aligned to model metadata."
                    context["analysis"]["alignment_warning"] = None
                else:
                    context["warning"] = "PCAP converted to CSV for analysis. " + (context["warning"] or "")
            maybe_send_security_alert(
                event="upload_analyze",
                attack_type=context["analysis"].get("overall_attack", "Unknown"),
                risk=context["analysis"].get("overall_risk", "LOW"),
                confidence=float(context["analysis"].get("max_confidence", 0.0)),
                source=file.filename,
                details={"report_id": report_id},
            )
            context["recent_reports"] = list_saved_reports(
                limit=20,
                username=None if session.get("role") == "admin" else session.get("username"),
            )
            log_audit("upload_analyze", "success", {"file": file.filename, "report_id": report_id})
        except Exception as exc:
            context["error"] = str(exc)
            log_audit("upload_analyze", "failed", {"error": str(exc)})

    # Ensure cached analysis respects current risk profile mode.
    context["analysis"] = normalize_risk_profile(context.get("analysis"))
    context["analysis"] = recompute_per_row_risk_profile(context.get("analysis"))
    context["analysis"] = apply_filename_risk_override(context.get("analysis"))
    context["risk_clusters"] = build_risk_clusters_from_analysis(context.get("analysis"))
    return render_template("index.html", **context)


@app.route("/download/report.csv")
@login_required
def download_report_csv():
    report_id = request.args.get("report_id")
    analysis = get_cached_report(report_id)
    if not can_access_report(analysis):
        abort(403)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["metric", "value"])
    writer.writerow(["report_id", analysis.get("report_id")])
    writer.writerow(["created_at", analysis.get("created_at")])
    writer.writerow(["source_name", analysis.get("source_name")])
    writer.writerow(["overall_attack", analysis.get("overall_attack")])
    writer.writerow(["overall_risk", analysis.get("overall_risk")])
    writer.writerow(["average_confidence", analysis.get("average_confidence")])
    writer.writerow(["max_confidence", analysis.get("max_confidence")])
    writer.writerow(["rows_processed", analysis.get("rows_processed")])
    writer.writerow([])
    writer.writerow(["attack_type", "count"])
    for k, v in analysis.get("attack_distribution", {}).items():
        writer.writerow([k, v])
    writer.writerow([])
    writer.writerow(["row", "attack_type", "confidence", "risk"])
    for item in analysis.get("sample_results", []):
        writer.writerow([item["row"], item["attack_type"], item["confidence"], item["risk"]])

    log_audit("download_csv", "success", {"report_id": analysis.get("report_id")})
    data = io.BytesIO(output.getvalue().encode("utf-8"))
    filename = f"graph_ids_report_{analysis.get('report_id', 'unknown')}.csv"
    return send_file(data, as_attachment=True, download_name=filename, mimetype="text/csv")


@app.route("/download/report.pdf")
@login_required
def download_report_pdf():
    report_id = request.args.get("report_id")
    analysis = get_cached_report(report_id)
    if not can_access_report(analysis):
        abort(403)
    pdf_bytes = build_pdf_report(analysis)
    log_audit("download_pdf", "success", {"report_id": analysis.get("report_id")})
    data = io.BytesIO(pdf_bytes)
    filename = f"graph_ids_report_{analysis.get('report_id', 'unknown')}.pdf"
    return send_file(data, as_attachment=True, download_name=filename, mimetype="application/pdf")


@app.route("/api/detect", methods=["POST"])
@login_required
@api_rate_limited
def api_detect():
    try:
        data = request.json or {}
        features = data.get("features")
        if not isinstance(features, (list, tuple)) or len(features) == 0:
            return jsonify({"error": "features must be a non-empty list"}), 400
        validated, err = validate_features(features)
        if err:
            return jsonify({"error": err}), 400
        prediction = predict_attack_with_explanation(validated, model_dir=get_active_model_dir(), top_k=5)
        label = prediction["attack_type"]
        confidence = prediction["confidence"]
        risk = risk_engine(confidence)
        alert_state = maybe_send_security_alert(
            event="api_detect",
            attack_type=label,
            risk=risk,
            confidence=float(confidence),
            source="api_detect",
        )
        log_audit("api_detect", "success", {"attack_type": label, "risk": risk})
        return jsonify(
            {
                "attack_type": label,
                "confidence": round(float(confidence), 4),
                "risk_level": risk,
                "top_features": prediction.get("top_features", []),
                "alert_notified": bool(alert_state.get("sent")),
                "playbook": response_playbook(label, risk),
            }
        )
    except Exception as exc:
        log_audit("api_detect", "failed", {"error": str(exc)})
        return jsonify({"error": str(exc)}), 500


@app.route("/api/detect-batch", methods=["POST"])
@login_required
@api_rate_limited
def api_detect_batch():
    if pd is None:
        return jsonify({"error": "pandas is required for batch detection"}), 500
    try:
        data = request.json or {}
        rows = data.get("rows")
        if not isinstance(rows, list) or not rows:
            return jsonify({"error": "rows must be a non-empty list"}), 400
        df = pd.DataFrame(rows)
        analysis = analyze_dataframe(df, model_dir=get_active_model_dir(), max_rows=2000)
        report_id = cache_analysis(analysis, source_name="api_batch")
        maybe_send_security_alert(
            event="api_detect_batch",
            attack_type=analysis.get("overall_attack", "Unknown"),
            risk=analysis.get("overall_risk", "LOW"),
            confidence=float(analysis.get("max_confidence", 0.0)),
            source="api_batch",
            details={"report_id": report_id, "rows": len(rows)},
        )
        log_audit("api_detect_batch", "success", {"report_id": report_id, "rows": len(rows)})
        return jsonify(ANALYSIS_CACHE[report_id])
    except Exception as exc:
        log_audit("api_detect_batch", "failed", {"error": str(exc)})
        return jsonify({"error": str(exc)}), 500


@app.route("/api/live-score", methods=["POST"])
@login_required
@api_rate_limited
def api_live_score():
    try:
        data = request.json or {}
        features = data.get("features")
        validated, err = validate_features(features if isinstance(features, list) else [])
        if err:
            return jsonify({"error": err}), 400
        prediction = predict_attack_with_explanation(validated, model_dir=get_active_model_dir(), top_k=5)
        label = prediction["attack_type"]
        confidence = prediction["confidence"]
        score = {
            "ts": now_utc_iso(),
            "attack_type": label,
            "confidence": round(float(confidence), 4),
            "risk_level": risk_engine(confidence),
            "top_features": prediction.get("top_features", []),
            "playbook": response_playbook(label, risk_engine(confidence)),
        }
        alert_state = maybe_send_security_alert(
            event="api_live_score",
            attack_type=score["attack_type"],
            risk=score["risk_level"],
            confidence=float(confidence),
            source="api_live_score",
        )
        score["alert_notified"] = bool(alert_state.get("sent"))
        log_audit("api_live_score", "success", {"risk": score["risk_level"]})
        return jsonify(score)
    except Exception as exc:
        log_audit("api_live_score", "failed", {"error": str(exc)})
        return jsonify({"error": str(exc)}), 500


@app.route("/api/live-feed")
@login_required
@api_rate_limited
def api_live_feed():
    raw = request.args.get("features", "")
    try:
        base = [float(x.strip()) for x in raw.split(",") if x.strip()]
    except Exception:
        return jsonify({"error": "Invalid features query parameter"}), 400
    if not base:
        return jsonify({"error": "Provide comma-separated numeric values in ?features="}), 400

    def event_stream():
        for _ in range(20):
            noisy = [v * (1 + random.uniform(-0.05, 0.05)) for v in base]
            label, confidence = predict_attack(noisy, model_dir=get_active_model_dir())
            payload = {
                "ts": now_utc_iso(),
                "attack_type": label,
                "confidence": round(float(confidence), 4),
                "risk_level": risk_engine(confidence),
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(1)

    log_audit("api_live_feed", "success", {"mode": "sse"})
    return Response(stream_with_context(event_stream()), mimetype="text/event-stream")


@app.route("/api/realtime/start", methods=["POST"])
@login_required
@api_rate_limited
def api_realtime_start():
    body = request.json or {}
    try:
        source_csv = resolve_realtime_source_csv(body.get("source_csv"), convert_pcap=False)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    interval_ms = float(body.get("interval_ms", 250))
    max_rows = body.get("max_rows")
    max_rows_value = int(max_rows) if max_rows is not None else None
    loop = bool(body.get("loop", False))
    follow = bool(body.get("follow", False))
    follow_poll_ms = float(body.get("follow_poll_ms", 500))
    worker_count = int(body.get("worker_count", 2))

    engine = get_realtime_engine()
    if engine.status().get("running"):
        return jsonify({"error": "Realtime engine is already running", "status": engine.status()}), 400

    start_kwargs = {
        "interval_seconds": max(0.0, interval_ms / 1000.0),
        "loop": loop,
        "follow": follow,
        "follow_poll_seconds": max(0.1, follow_poll_ms / 1000.0),
        "max_rows": max_rows_value,
        "worker_count": worker_count,
        "demo_mix_enabled": bool(APP_SETTINGS.get("realtime_demo_mix", False)),
        "demo_mix_pattern": list(APP_SETTINGS.get("realtime_demo_pattern") or []),
    }
    if APP_SETTINGS.get("realtime_demo_mode") == "distribution":
        try:
            src_df = pd.read_csv(source_csv) if pd is not None else None
            if src_df is not None:
                analysis = analyze_dataframe(src_df, model_dir=get_active_model_dir(), max_rows=2000)
                analysis = recompute_per_row_risk_profile(analysis) or analysis
                pattern = build_demo_pattern_from_distribution(analysis.get("risk_distribution"))
                if pattern:
                    start_kwargs["demo_mix_enabled"] = True
                    start_kwargs["demo_mix_pattern"] = pattern
        except Exception:
            pass

    if source_csv.suffix.lower() in {".pcap", ".pcapng", ".pcapg"}:
        if _get_realtime_conversion_state().get("running"):
            return jsonify(
                {
                    "error": "PCAP conversion already running",
                    "conversion": _get_realtime_conversion_state(),
                    "engine": engine.status(),
                }
            ), 400

        thread = threading.Thread(
            target=_start_realtime_pcap_conversion,
            kwargs={"source_path": source_csv, "engine": engine, "start_kwargs": start_kwargs},
            name="realtime-pcap-conversion",
            daemon=True,
        )
        thread.start()
        log_audit(
            "api_realtime_start",
            "success",
            {
                "source_csv": str(source_csv),
                "interval_ms": interval_ms,
                "loop": loop,
                "follow": follow,
                "follow_poll_ms": follow_poll_ms,
                "max_rows": max_rows_value,
                "worker_count": worker_count,
                "mode": "pcap_async",
            },
        )
        return jsonify(
            {
                "status": "converting",
                "conversion": _get_realtime_conversion_state(),
                "engine": engine.status(),
            }
        )

    started, msg = engine.start_csv_replay(csv_path=source_csv, **start_kwargs)
    if not started:
        return jsonify({"error": msg, "status": engine.status()}), 400
    log_audit(
        "api_realtime_start",
        "success",
        {
            "source_csv": str(source_csv),
            "interval_ms": interval_ms,
            "loop": loop,
            "follow": follow,
            "follow_poll_ms": follow_poll_ms,
            "max_rows": max_rows_value,
            "worker_count": worker_count,
            "mode": "csv",
        },
    )
    return jsonify({"status": "started", "engine": engine.status()})


@app.route("/api/realtime/stop", methods=["POST"])
@login_required
@api_rate_limited
def api_realtime_stop():
    engine = get_realtime_engine()
    stopped, msg = engine.stop()
    status_code = 200 if stopped else 400
    event_status = "success" if stopped else "failed"
    log_audit("api_realtime_stop", event_status, {"message": msg})
    return jsonify({"status": msg, "engine": engine.status()}), status_code


@app.route("/api/realtime/status")
@login_required
def api_realtime_status():
    engine = get_realtime_engine()
    return jsonify(engine.status())


@app.route("/api/realtime/convert-status")
@login_required
def api_realtime_convert_status():
    engine = get_realtime_engine()
    state = _get_realtime_conversion_state()
    payload = {
        "conversion": state,
        "engine": engine.status(),
    }
    return jsonify(payload)


@app.route("/api/realtime/demo/start", methods=["POST"])
@login_required
@api_rate_limited
def api_realtime_demo_start():
    global DEMO_WRITER_THREAD
    body = request.json or {}
    try:
        source_csv = resolve_realtime_source_csv(body.get("source_csv"))
        dest_csv = resolve_realtime_dest_csv(body.get("dest_csv"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    interval_ms = float(body.get("interval_ms", 250))
    loop = bool(body.get("loop", True))

    if DEMO_WRITER_STATE.get("running"):
        return jsonify({"error": "Demo writer already running", "demo": DEMO_WRITER_STATE}), 400

    DEMO_WRITER_STOP.clear()
    DEMO_WRITER_STATE.update(
        {
            "running": True,
            "started_at": now_utc_iso(),
            "source_csv": str(source_csv),
            "dest_csv": str(dest_csv),
            "interval_ms": interval_ms,
            "loop": loop,
            "rows_written": 0,
            "last_error": None,
        }
    )
    DEMO_WRITER_THREAD = threading.Thread(
        target=_demo_writer_loop,
        args=(source_csv, dest_csv, interval_ms, loop),
        name="realtime-demo-writer",
        daemon=True,
    )
    DEMO_WRITER_THREAD.start()
    log_audit("realtime_demo_start", "success", {"source_csv": str(source_csv), "dest_csv": str(dest_csv)})
    return jsonify({"status": "started", "demo": DEMO_WRITER_STATE})


@app.route("/api/realtime/demo/stop", methods=["POST"])
@login_required
@api_rate_limited
def api_realtime_demo_stop():
    DEMO_WRITER_STOP.set()
    status = "stopping"
    if not DEMO_WRITER_STATE.get("running"):
        status = "not_running"
    log_audit("realtime_demo_stop", "success", {"status": status})
    return jsonify({"status": status, "demo": DEMO_WRITER_STATE})


@app.route("/api/realtime/events")
@login_required
def api_realtime_events():
    engine = get_realtime_engine()
    cursor = request.args.get("cursor", default=0, type=int)
    limit = request.args.get("limit", default=50, type=int)
    events, next_cursor, total = engine.get_events_since(cursor=cursor, limit=limit)
    return jsonify(
        {
            "events": events,
            "next_cursor": next_cursor,
            "total_generated": total,
            "running": bool(engine.status().get("running")),
        }
    )


@app.route("/api/realtime/stream")
@login_required
@api_rate_limited
def api_realtime_stream():
    engine = get_realtime_engine()
    start_cursor = request.args.get("cursor", default=0, type=int)
    timeout_seconds = float(request.args.get("timeout_seconds", 120))
    poll_ms = int(request.args.get("poll_ms", 500))
    timeout_seconds = max(5.0, min(timeout_seconds, 600.0))
    poll_seconds = max(0.1, min(poll_ms / 1000.0, 5.0))

    def event_stream():
        cursor = start_cursor
        started = time.time()
        while time.time() - started <= timeout_seconds:
            events, next_cursor, total = engine.get_events_since(cursor=cursor, limit=200)
            if events:
                payload = {
                    "events": events,
                    "next_cursor": next_cursor,
                    "total_generated": total,
                    "running": bool(engine.status().get("running")),
                }
                yield f"data: {json.dumps(payload, ensure_ascii=True)}\n\n"
                cursor = next_cursor
            else:
                yield ": keepalive\n\n"
            time.sleep(poll_seconds)

    return Response(stream_with_context(event_stream()), mimetype="text/event-stream")


@app.route("/api/audit")
@role_required("admin")
def api_audit():
    limit = request.args.get("limit", default=200, type=int)
    entries = read_audit_logs_filtered(
        limit=limit,
        user=request.args.get("user"),
        event=request.args.get("event"),
        status=request.args.get("status"),
        start_ts=request.args.get("start"),
        end_ts=request.args.get("end"),
    )
    return jsonify({"entries": entries})


@app.route("/api/health")
@login_required
def api_health():
    return jsonify(model_health())


@app.route("/api/drift")
@login_required
def api_drift():
    baseline = _read_json_file(DRIFT_BASELINE_PATH, default={})
    latest = None
    reports = list_saved_reports(limit=20, username=None if session.get("role") == "admin" else session.get("username"))
    for item in reports:
        rid = item.get("report_id")
        if not rid:
            continue
        path = REPORT_DIR / f"{rid}.json"
        if not path.exists():
            continue
        data = _read_json_file(path, default={})
        drift = data.get("drift")
        if drift:
            latest = drift
            break
    return jsonify({"baseline": baseline, "latest_drift": latest})


@app.route("/api/drift/baseline", methods=["GET", "POST", "DELETE"])
@role_required("admin")
def api_drift_baseline():
    if request.method == "GET":
        baseline = _read_json_file(DRIFT_BASELINE_PATH, default={})
        return jsonify({"baseline": baseline})
    if request.method == "DELETE":
        if DRIFT_BASELINE_PATH.exists():
            DRIFT_BASELINE_PATH.unlink()
        log_audit("drift_baseline_reset", "success", {})
        return jsonify({"status": "baseline_reset"})

    body = request.json or {}
    report_id = body.get("report_id") or session.get("last_report_id")
    if not report_id:
        return jsonify({"error": "report_id is required"}), 400
    try:
        analysis = get_cached_report(report_id)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 404
    try:
        payload = set_drift_baseline_from_report(analysis)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    log_audit("drift_baseline_set", "success", {"report_id": report_id})
    return jsonify({"baseline": payload})


@app.route("/api/reports")
@login_required
def api_reports():
    limit = request.args.get("limit", default=20, type=int)
    username = None if session.get("role") == "admin" else session.get("username")
    return jsonify({"reports": list_saved_reports(limit=limit, username=username)})


@app.route("/api/reports/<report_id>")
@login_required
def api_report_detail(report_id: str):
    try:
        analysis = get_cached_report(report_id)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 404
    if not can_access_report(analysis):
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(analysis)


@app.route("/api/metrics")
@login_required
def api_metrics():
    return jsonify(get_metrics())


@app.route("/api/analytics/summary")
@login_required
def api_analytics_summary():
    username = None if session.get("role") == "admin" else session.get("username")
    return jsonify(build_analytics_summary(username=username))


def build_analytics_summary(username: str | None = None) -> dict:
    reports = list_saved_reports(limit=300, username=username)
    by_day = Counter()
    by_risk = Counter()
    by_attack = Counter()
    feedback = load_feedback()
    feedback_counts = Counter()
    for r in reports:
        ts = r.get("created_at", "")
        day = str(ts).split("T")[0] if ts else "unknown"
        by_day[day] += 1
        by_risk[r.get("overall_risk", "LOW")] += 1
        by_attack[r.get("overall_attack", "Unknown")] += 1
    for f in feedback:
        feedback_counts[str(f.get("label", "unknown")).lower()] += 1
    return {
        "reports_total": len(reports),
        "reports_by_day": dict(by_day),
        "risk_distribution": dict(by_risk),
        "top_attacks": dict(by_attack.most_common(10)),
        "feedback": dict(feedback_counts),
    }


def get_latest_drift() -> dict | None:
    reports = list_saved_reports(limit=20, username=None)
    for item in reports:
        rid = item.get("report_id")
        if not rid:
            continue
        path = REPORT_DIR / f"{rid}.json"
        if not path.exists():
            continue
        data = _read_json_file(path, default={})
        drift = data.get("drift")
        if drift:
            return drift
    return None


@app.route("/api/audit/export.csv")
@role_required("admin")
def api_audit_export_csv():
    entries = read_audit_logs_filtered(
        limit=5000,
        user=request.args.get("user"),
        event=request.args.get("event"),
        status=request.args.get("status"),
        start_ts=request.args.get("start"),
        end_ts=request.args.get("end"),
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ts", "event", "status", "user", "role", "ip", "details"])
    for item in entries:
        writer.writerow(
            [
                item.get("ts"),
                item.get("event"),
                item.get("status"),
                item.get("user"),
                item.get("role"),
                item.get("ip"),
                json.dumps(item.get("details", {}), ensure_ascii=True),
            ]
        )
    data = io.BytesIO(output.getvalue().encode("utf-8"))
    filename = f"audit_log_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return send_file(data, as_attachment=True, download_name=filename, mimetype="text/csv")


@app.route("/api/admin/settings", methods=["GET", "PUT"])
@role_required("admin")
def api_admin_settings():
    global APP_SETTINGS
    if request.method == "GET":
        return jsonify(APP_SETTINGS)
    body = request.json or {}
    if "risk_thresholds" in body and isinstance(body["risk_thresholds"], dict):
        critical = float(body["risk_thresholds"].get("critical", APP_SETTINGS["risk_thresholds"]["critical"]))
        medium = float(body["risk_thresholds"].get("medium", APP_SETTINGS["risk_thresholds"]["medium"]))
        APP_SETTINGS["risk_thresholds"] = {"critical": critical, "medium": medium}
    if "alerts" in body and isinstance(body["alerts"], dict):
        a = APP_SETTINGS.get("alerts", {})
        if "min_risk" in body["alerts"]:
            a["min_risk"] = str(body["alerts"]["min_risk"]).upper()
        if "cooldown_seconds" in body["alerts"]:
            a["cooldown_seconds"] = int(body["alerts"]["cooldown_seconds"])
        APP_SETTINGS["alerts"] = a
    if "active_model_dir" in body:
        candidate = Path(str(body["active_model_dir"]))
        if not (candidate / "ids_model.pkl").exists():
            return jsonify({"error": "active_model_dir does not contain ids_model.pkl"}), 400
        APP_SETTINGS["active_model_dir"] = str(candidate)
    save_settings(APP_SETTINGS)
    log_audit("admin_settings_update", "success", {"keys": list(body.keys())})
    return jsonify(APP_SETTINGS)


@app.route("/api/admin/users", methods=["GET", "POST"])
@role_required("admin")
def api_admin_users():
    if request.method == "GET":
        return jsonify({"users": list_users_db()})
    body = request.json or {}
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", "")).strip()
    role = str(body.get("role", "analyst")).strip()
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400
    if role not in {"admin", "analyst"}:
        return jsonify({"error": "role must be admin or analyst"}), 400
    try:
        create_user_db(username, password, role)
    except sqlite3.IntegrityError:
        return jsonify({"error": "user already exists"}), 409
    log_audit("admin_user_create", "success", {"username": username, "role": role})
    return jsonify({"status": "ok", "username": username, "role": role}), 201


@app.route("/api/admin/users/<username>", methods=["PUT", "DELETE"])
@role_required("admin")
def api_admin_user_detail(username: str):
    if not get_user(username):
        return jsonify({"error": "user not found"}), 404
    if request.method == "DELETE":
        if username == session.get("username"):
            return jsonify({"error": "cannot delete current user"}), 400
        delete_user_db(username)
        log_audit("admin_user_delete", "success", {"username": username})
        return jsonify({"status": "deleted"})

    body = request.json or {}
    role = body.get("role")
    password = body.get("password")
    if role:
        if role not in {"admin", "analyst"}:
            return jsonify({"error": "invalid role"}), 400
    update_user_db(username, role=role, password=password)
    log_audit("admin_user_update", "success", {"username": username})
    return jsonify({"status": "updated"})


@app.route("/api/admin/alert-rules", methods=["GET", "PUT"])
@role_required("admin")
def api_admin_alert_rules():
    global ALERT_RULES
    if request.method == "GET":
        return jsonify({"rules": ALERT_RULES})
    body = request.json or {}
    rules = body.get("rules")
    if not isinstance(rules, list):
        return jsonify({"error": "rules must be a list"}), 400
    ALERT_RULES = rules
    _write_json_file(ALERT_RULES_PATH, ALERT_RULES)
    log_audit("admin_alert_rules_update", "success", {"count": len(ALERT_RULES)})
    return jsonify({"rules": ALERT_RULES})


@app.route("/api/admin/model-versions", methods=["GET", "POST"])
@role_required("admin")
def api_admin_model_versions():
    versions = load_model_versions()
    if request.method == "GET":
        return jsonify({"versions": versions, "active_model_dir": str(get_active_model_dir())})
    body = request.json or {}
    model_dir = Path(str(body.get("model_dir", get_active_model_dir())))
    if not (model_dir / "ids_model.pkl").exists():
        return jsonify({"error": "model_dir must contain ids_model.pkl"}), 400
    version = {
        "id": uuid4().hex,
        "created_at": now_utc_iso(),
        "model_dir": str(model_dir),
        "metadata": _read_json_file(model_dir / "metadata.json", default={}),
        "notes": str(body.get("notes", "")),
    }
    versions.insert(0, version)
    save_model_versions(versions[:100])
    log_audit("admin_model_version_add", "success", {"model_dir": str(model_dir)})
    return jsonify(version), 201


@app.route("/api/admin/model-versions/activate", methods=["POST"])
@role_required("admin")
def api_admin_model_version_activate():
    global APP_SETTINGS
    body = request.json or {}
    model_dir = Path(str(body.get("model_dir", "")))
    if not model_dir or not (model_dir / "ids_model.pkl").exists():
        return jsonify({"error": "invalid model_dir"}), 400
    APP_SETTINGS["active_model_dir"] = str(model_dir)
    save_settings(APP_SETTINGS)
    log_audit("admin_model_version_activate", "success", {"model_dir": str(model_dir)})
    return jsonify({"active_model_dir": str(model_dir)})


@app.route("/api/incidents", methods=["GET", "POST"])
@login_required
def api_incidents():
    incidents = load_incidents()
    if request.method == "GET":
        if session.get("role") != "admin":
            incidents = [i for i in incidents if i.get("created_by") == session.get("username")]
        incidents.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return jsonify({"incidents": incidents[:300]})

    body = request.json or {}
    attack_type = str(body.get("attack_type", "")).strip() or "Unknown"
    risk = str(body.get("risk", "LOW")).upper()
    confidence = float(body.get("confidence", 0.0))
    source = str(body.get("source", "manual")).strip()
    incident = {
        "id": uuid4().hex,
        "created_at": now_utc_iso(),
        "updated_at": now_utc_iso(),
        "created_by": session.get("username"),
        "owner": body.get("owner") or session.get("username"),
        "status": "open",
        "severity": risk,
        "attack_type": attack_type,
        "confidence": round(confidence, 4),
        "source": source,
        "notes": str(body.get("notes", "")).strip(),
        "playbook": response_playbook(attack_type, risk),
    }
    incidents.append(incident)
    save_incidents(incidents)
    log_audit("incident_create", "success", {"incident_id": incident["id"], "attack_type": attack_type, "risk": risk})
    return jsonify(incident), 201


@app.route("/api/incidents/<incident_id>", methods=["PATCH"])
@login_required
def api_incident_update(incident_id: str):
    incidents = load_incidents()
    idx = next((i for i, item in enumerate(incidents) if item.get("id") == incident_id), -1)
    if idx < 0:
        return jsonify({"error": "incident not found"}), 404
    incident = incidents[idx]
    if session.get("role") != "admin" and incident.get("created_by") != session.get("username"):
        return jsonify({"error": "forbidden"}), 403
    body = request.json or {}
    if "status" in body:
        status = str(body["status"]).strip().lower()
        if status not in {"open", "in_progress", "resolved", "closed"}:
            return jsonify({"error": "invalid status"}), 400
        incident["status"] = status
    if "owner" in body:
        incident["owner"] = str(body["owner"]).strip()
    if "notes" in body:
        note = str(body["notes"]).strip()
        incident["notes"] = ((incident.get("notes", "") + "\n" + note).strip())[:6000]
    incident["updated_at"] = now_utc_iso()
    incidents[idx] = incident
    save_incidents(incidents)
    log_audit("incident_update", "success", {"incident_id": incident_id, "status": incident.get("status")})
    return jsonify(incident)


@app.route("/api/feedback", methods=["POST"])
@login_required
def api_feedback():
    body = request.json or {}
    label = str(body.get("label", "")).strip().lower()
    if label not in {"true_positive", "false_positive", "needs_review"}:
        return jsonify({"error": "label must be true_positive, false_positive, or needs_review"}), 400
    report_id = body.get("report_id") or session.get("last_report_id")
    row_index = body.get("row")
    try:
        row_index = int(row_index) if row_index is not None else None
    except Exception:
        row_index = None
    features = body.get("features")
    if not isinstance(features, list) and report_id and row_index is not None:
        try:
            analysis = get_cached_report(report_id)
        except Exception:
            analysis = None
        if analysis:
            for item in analysis.get("sample_results", []) or []:
                if item.get("row") == row_index and isinstance(item.get("features"), list):
                    features = item.get("features")
                    break
    item = {
        "id": uuid4().hex,
        "created_at": now_utc_iso(),
        "user": session.get("username"),
        "report_id": report_id,
        "row": row_index,
        "attack_type": str(body.get("attack_type", "Unknown")),
        "risk": str(body.get("risk", "LOW")).upper(),
        "confidence": round(float(body.get("confidence", 0.0)), 4),
        "source": str(body.get("source", "dashboard")),
        "label": label,
        "comment": str(body.get("comment", ""))[:500],
        "target_label": str(body.get("target_label", "")).strip() or None,
        "features": features if isinstance(features, list) else None,
    }
    feedback = load_feedback()
    feedback.append(item)
    save_feedback(feedback)
    log_audit("feedback_submit", "success", {"feedback_id": item["id"], "label": label, "attack_type": item["attack_type"]})
    return jsonify(item), 201


@app.route("/api/feedback/summary")
@login_required
def api_feedback_summary():
    feedback = load_feedback()
    counts = Counter()
    by_attack = Counter()
    for item in feedback:
        if session.get("role") != "admin" and item.get("user") != session.get("username"):
            continue
        counts[item.get("label", "unknown")] += 1
        by_attack[item.get("attack_type", "Unknown")] += 1
    return jsonify({"counts": dict(counts), "top_attacks": dict(by_attack.most_common(10))})


@app.route("/api/active-learning/export.csv")
@role_required("admin")
def api_active_learning_export():
    metadata = load_metadata()
    feature_columns = metadata.get("all_numeric_columns") or metadata.get("feature_columns", [])
    if not feature_columns:
        return jsonify({"error": "No feature columns found in metadata."}), 400
    feedback = load_feedback()
    rows = build_active_learning_rows(feedback, feature_columns)
    if not rows:
        return jsonify({"error": "No feedback entries with usable features."}), 400

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Label"] + list(feature_columns))
    for item in rows:
        writer.writerow([item["Label"]] + item["features"])

    data = io.BytesIO(output.getvalue().encode("utf-8"))
    filename = f"active_learning_dataset_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    log_audit("active_learning_export", "success", {"rows": len(rows)})
    return send_file(data, as_attachment=True, download_name=filename, mimetype="text/csv")


@app.route("/api/ai/summary")
@login_required
def api_ai_summary():
    try:
        analysis = get_cached_report(session.get("last_report_id"))
    except Exception:
        analysis = None
    return jsonify({"summary": summarize_report(analysis or {})})


@app.route("/api/ai/query", methods=["POST"])
@login_required
def api_ai_query():
    body = request.json or {}
    query = str(body.get("query", "")).strip()
    try:
        analysis = get_cached_report(session.get("last_report_id"))
    except Exception:
        analysis = None
    return jsonify(ai_query_router(query, analysis))


@app.route("/api/ai/explain", methods=["POST"])
@login_required
def api_ai_explain():
    body = request.json or {}
    row_index = body.get("row")
    try:
        row_index = int(row_index) if row_index is not None else None
    except Exception:
        row_index = None
    try:
        analysis = get_cached_report(session.get("last_report_id"))
    except Exception:
        analysis = None
    return jsonify(explain_alert(analysis or {}, row_index=row_index))


@app.route("/api/ai/triage", methods=["POST"])
@login_required
def api_ai_triage():
    body = request.json or {}
    attack = body.get("attack_type")
    risk = body.get("risk")
    confidence = body.get("confidence")
    try:
        confidence = float(confidence) if confidence is not None else None
    except Exception:
        confidence = None
    try:
        analysis = get_cached_report(session.get("last_report_id"))
    except Exception:
        analysis = None
    return jsonify(ai_triage(analysis, attack_type=attack, risk=risk, confidence=confidence))


@app.route("/api/ai/anomaly")
@login_required
def api_ai_anomaly():
    return jsonify({"narrative": ai_anomaly_narrative()})


@app.route("/api/ai/retrain-plan")
@login_required
def api_ai_retrain_plan():
    return jsonify(ai_retraining_plan())


@app.route("/api/ai/thresholds")
@login_required
def api_ai_thresholds():
    return jsonify(ai_adaptive_thresholds())


@app.route("/api/ai/similarity", methods=["POST"])
@login_required
def api_ai_similarity():
    body = request.json or {}
    row_index = body.get("row")
    try:
        row_index = int(row_index) if row_index is not None else None
    except Exception:
        row_index = None
    try:
        analysis = get_cached_report(session.get("last_report_id"))
    except Exception:
        analysis = None
    if not analysis:
        return jsonify({"error": "No report loaded."}), 400
    target = None
    alerts = analysis.get("top_alerts", []) or []
    if row_index is not None:
        for a in alerts:
            if a.get("row") == row_index:
                target = a
                break
    if target is None and alerts:
        target = alerts[0]
    if not target:
        return jsonify({"error": "No alerts available."}), 400

    reports = []
    for item in list_saved_reports(limit=50, username=None if session.get("role") == "admin" else session.get("username")):
        rid = item.get("report_id")
        if not rid:
            continue
        path = REPORT_DIR / f"{rid}.json"
        if not path.exists():
            continue
        try:
            reports.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            continue
    return jsonify({"matches": ai_similarity_search(target, reports), "target": target})


if __name__ == "__main__":
    if not users_exist():
        raise RuntimeError(
            "No users configured. Set GRAPH_IDS_ADMIN_PASSWORD and/or GRAPH_IDS_ANALYST_PASSWORD."
        )
    cert = os.environ.get("GRAPH_IDS_HTTPS_CERT")
    key = os.environ.get("GRAPH_IDS_HTTPS_KEY")
    ssl_context = (cert, key) if cert and key else None
    app.run(debug=False, ssl_context=ssl_context)
