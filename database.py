"""
CyberSentinel - SQLite Database Layer
Problem Statement: FOR04 - Cybercrime Log Anomaly Detector (HACKDAY 2.0)

Uses parameterized SQL queries exclusively to prevent SQL injection.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "cybersentinel.db"

ALLOWED_SORT_COLUMNS: dict[str, str] = {
    "timestamp": "timestamp",
    "username": "username",
    "ip_address": "ip_address",
    "location": "location",
    "status": "status",
    "risk_score": "risk_score",
    "severity": "risk_score",
    "source": "source",
    "id": "id",
}


def get_db_path() -> Path:
    env_path = os.environ.get("CYBERSENTINEL_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create tables and indexes if they do not exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_uid TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                location TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('success', 'failed')),
                device TEXT NOT NULL,
                is_anomaly_label INTEGER CHECK(is_anomaly_label IN (0, 1) OR is_anomaly_label IS NULL),
                source TEXT NOT NULL DEFAULT 'synthetic',
                attack_scenario TEXT,
                risk_score INTEGER NOT NULL DEFAULT 0,
                severity TEXT NOT NULL DEFAULT 'Low',
                is_predicted_anomaly INTEGER NOT NULL DEFAULT 0,
                detection_reasons TEXT NOT NULL DEFAULT '[]',
                score_breakdown TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_username ON login_events(username)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON login_events(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON login_events(severity)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_risk ON login_events(risk_score)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_label ON login_events(is_anomaly_label)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON login_events(ip_address)")


def _serialize_row(row: sqlite3.Row) -> dict[str, Any]:
    reasons: list[str]
    breakdown: list[dict[str, Any]]
    try:
        reasons = json.loads(row["detection_reasons"]) if row["detection_reasons"] else []
    except (ValueError, TypeError):
        reasons = []
    try:
        breakdown = json.loads(row["score_breakdown"]) if row["score_breakdown"] else []
    except (ValueError, TypeError):
        breakdown = []

    return {
        "id": row["id"],
        "event_uid": row["event_uid"],
        "username": row["username"],
        "ip_address": row["ip_address"],
        "location": row["location"],
        "timestamp": row["timestamp"],
        "status": row["status"],
        "device": row["device"],
        "is_anomaly_label": row["is_anomaly_label"],
        "source": row["source"],
        "attack_scenario": row["attack_scenario"],
        "risk_score": row["risk_score"],
        "severity": row["severity"],
        "is_predicted_anomaly": bool(row["is_predicted_anomaly"]),
        "detection_reasons": reasons,
        "detection_reason_summary": reasons[0] if reasons else "No suspicious indicators detected",
        "score_breakdown": breakdown,
        "created_at": row["created_at"],
    }


def check_health() -> tuple[bool, int]:
    try:
        with get_connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM login_events").fetchone()
            return True, int(row["cnt"]) if row else 0
    except sqlite3.Error:
        return False, 0


def reset_db() -> int:
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM login_events").fetchone()
        deleted = int(row["cnt"]) if row else 0
        conn.execute("DELETE FROM login_events")
        conn.execute("DELETE FROM sqlite_sequence WHERE name='login_events'")
        return deleted


def insert_events(events: list[dict[str, Any]]) -> int:
    """Batch-insert raw login events with parameterized SQL."""
    if not events:
        return 0
    now_iso = datetime.now(timezone.utc).isoformat()
    params = [
        (
            ev["event_uid"],
            ev["username"],
            ev["ip_address"],
            ev["location"],
            ev["timestamp"],
            ev["status"],
            ev["device"],
            ev.get("is_anomaly_label"),
            ev.get("source", "synthetic"),
            ev.get("attack_scenario"),
            int(ev.get("risk_score", 0)),
            ev.get("severity", "Low"),
            1 if ev.get("is_predicted_anomaly") else 0,
            json.dumps(ev.get("detection_reasons", [])),
            json.dumps(ev.get("score_breakdown", [])),
            now_iso,
        )
        for ev in events
    ]
    with get_connection() as conn:
        conn.executemany(
            """
            INSERT INTO login_events (
                event_uid, username, ip_address, location, timestamp,
                status, device, is_anomaly_label, source, attack_scenario,
                risk_score, severity, is_predicted_anomaly, detection_reasons,
                score_breakdown, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            params,
        )
    return len(params)


def get_all_events_for_scoring() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, event_uid, username, ip_address, location, timestamp,
                   status, device, is_anomaly_label, source, attack_scenario
            FROM login_events
            ORDER BY timestamp ASC, id ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def update_event_scores(scored_updates: list[tuple[int, str, int, str, str, int]]) -> None:
    """Batch-update risk scores. Tuple order: (risk_score, severity, is_predicted_anomaly, reasons_json, breakdown_json, id)."""
    if not scored_updates:
        return
    with get_connection() as conn:
        conn.executemany(
            """
            UPDATE login_events
            SET risk_score = ?,
                severity = ?,
                is_predicted_anomaly = ?,
                detection_reasons = ?,
                score_breakdown = ?
            WHERE id = ?
            """,
            scored_updates,
        )


def query_events(
    *,
    search: str = "",
    severity: str = "",
    status: str = "",
    source: str = "",
    anomalies_only: bool = False,
    label_state: str = "",
    sort_by: str = "timestamp",
    sort_dir: str = "desc",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    conditions: list[str] = []
    params: list[Any] = []

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        conditions.append(
            "(username LIKE ? OR ip_address LIKE ? OR location LIKE ? OR device LIKE ? OR detection_reasons LIKE ? OR event_uid LIKE ?)"
        )
        params.extend([pattern, pattern, pattern, pattern, pattern, pattern])

    if severity and severity.lower() != "all":
        conditions.append("LOWER(severity) = LOWER(?)")
        params.append(severity.strip())

    if status and status.lower() != "all":
        conditions.append("LOWER(status) = LOWER(?)")
        params.append(status.strip())

    if source and source.lower() != "all":
        conditions.append("LOWER(source) = LOWER(?)")
        params.append(source.strip())

    if anomalies_only:
        conditions.append("is_predicted_anomaly = 1")

    if label_state == "labeled":
        conditions.append("is_anomaly_label IS NOT NULL")
    elif label_state == "unlabeled":
        conditions.append("is_anomaly_label IS NULL")
    elif label_state == "known_anomaly":
        conditions.append("is_anomaly_label = 1")
    elif label_state == "known_normal":
        conditions.append("is_anomaly_label = 0")

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sort_column = ALLOWED_SORT_COLUMNS.get(sort_by.lower(), "timestamp")
    direction = "ASC" if sort_dir.lower() == "asc" else "DESC"
    safe_limit = max(1, min(int(limit), 1000))
    safe_offset = max(0, int(offset))

    with get_connection() as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM login_events").fetchone()
        total_all = int(total_row["cnt"]) if total_row else 0

        filtered_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM login_events {where_clause}",
            params,
        ).fetchone()
        filtered_count = int(filtered_row["cnt"]) if filtered_row else 0

        rows = conn.execute(
            f"""
            SELECT * FROM login_events
            {where_clause}
            ORDER BY {sort_column} {direction}, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, safe_limit, safe_offset],
        ).fetchall()

        return {
            "events": [_serialize_row(r) for r in rows],
            "total": total_all,
            "filtered": filtered_count,
            "limit": safe_limit,
            "offset": safe_offset,
        }


def get_event_detail(event_id: int) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM login_events WHERE id = ?", (event_id,)).fetchone()
        if not row:
            return None
        event = _serialize_row(row)

        # User context: location counts & recent events
        loc_rows = conn.execute(
            """
            SELECT location, COUNT(*) AS count,
                   SUM(CASE WHEN is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS anomaly_count,
                   MIN(timestamp) AS first_seen,
                   MAX(timestamp) AS last_seen
            FROM login_events
            WHERE username = ?
            GROUP BY location
            ORDER BY count DESC
            """,
            (event["username"],),
        ).fetchall()

        device_rows = conn.execute(
            """
            SELECT device, COUNT(*) AS count
            FROM login_events
            WHERE username = ?
            GROUP BY device
            ORDER BY count DESC
            """,
            (event["username"],),
        ).fetchall()

        recent_rows = conn.execute(
            """
            SELECT id, event_uid, timestamp, location, ip_address, status, risk_score, severity, is_predicted_anomaly
            FROM login_events
            WHERE username = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT 8
            """,
            (event["username"],),
        ).fetchall()

        event["user_context"] = {
            "locations": [dict(r) for r in loc_rows],
            "devices": [dict(r) for r in device_rows],
            "recent_events": [dict(r) for r in recent_rows],
        }
        return event


def get_overview_stats(threshold: int) -> dict[str, Any]:
    with get_connection() as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS detected_anomalies,
                SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_events,
                SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_events,
                SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium_events,
                SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low_events,
                COUNT(DISTINCT username) AS unique_users,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_logins,
                SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS successful_logins,
                SUM(CASE WHEN is_anomaly_label IS NULL THEN 1 ELSE 0 END) AS unlabeled_events,
                AVG(risk_score) AS avg_risk_score
            FROM login_events
            """
        ).fetchone()

        total_events = int(summary["total_events"] or 0)
        detected_anomalies = int(summary["detected_anomalies"] or 0)
        critical_events = int(summary["critical_events"] or 0)
        unique_users = int(summary["unique_users"] or 0)
        failed_logins = int(summary["failed_logins"] or 0)
        successful_logins = int(summary["successful_logins"] or 0)
        unlabeled_events = int(summary["unlabeled_events"] or 0)
        avg_risk = round(float(summary["avg_risk_score"] or 0.0), 1)
        anomaly_rate = round((detected_anomalies / total_events) * 100, 1) if total_events else 0.0

        # Risk score histogram (5 buckets)
        hist_row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN risk_score BETWEEN 0 AND 19 THEN 1 ELSE 0 END) AS b0,
                SUM(CASE WHEN risk_score BETWEEN 20 AND 39 THEN 1 ELSE 0 END) AS b1,
                SUM(CASE WHEN risk_score BETWEEN 40 AND 59 THEN 1 ELSE 0 END) AS b2,
                SUM(CASE WHEN risk_score BETWEEN 60 AND 79 THEN 1 ELSE 0 END) AS b3,
                SUM(CASE WHEN risk_score BETWEEN 80 AND 100 THEN 1 ELSE 0 END) AS b4
            FROM login_events
            """
        ).fetchone()

        risk_histogram = [
            {"range": "0–19", "count": int(hist_row["b0"] or 0)},
            {"range": "20–39", "count": int(hist_row["b1"] or 0)},
            {"range": "40–59", "count": int(hist_row["b2"] or 0)},
            {"range": "60–79", "count": int(hist_row["b3"] or 0)},
            {"range": "80–100", "count": int(hist_row["b4"] or 0)},
        ]

        # Timeline grouped by date+hour bucket (adapt to data span)
        span_row = conn.execute(
            """
            SELECT COUNT(DISTINCT substr(timestamp, 1, 10)) AS num_days,
                   COUNT(DISTINCT substr(timestamp, 1, 13)) AS num_hours
            FROM login_events
            """
        ).fetchone()
        num_days = int(span_row["num_days"] or 0)
        num_hours = int(span_row["num_hours"] or 0)

        if num_hours <= 36 and num_hours > 0:
            bucket_expr = "substr(timestamp, 1, 13)"
            label_mode = "hour"
        elif num_days <= 10 and num_days > 0:
            # 6-hour buckets give a crisp multi-point wave across a 3–7 day demo window
            bucket_expr = (
                "substr(timestamp, 1, 10) || ' ' || "
                "printf('%02d', (CAST(substr(timestamp, 12, 2) AS INTEGER) / 6) * 6)"
            )
            label_mode = "6h"
        elif num_days <= 45 and num_days > 0:
            bucket_expr = "substr(timestamp, 1, 10)"
            label_mode = "day"
        else:
            bucket_expr = "substr(timestamp, 1, 7)"
            label_mode = "month"

        timeline_rows = conn.execute(
            f"""
            SELECT
                {bucket_expr} AS bucket,
                COUNT(*) AS total,
                SUM(CASE WHEN is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS anomalies,
                SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed
            FROM login_events
            GROUP BY bucket
            ORDER BY bucket ASC
            LIMIT 28
            """
        ).fetchall()

        timeline = []
        for r in timeline_rows:
            raw_b = r["bucket"] or ""
            if label_mode == "hour" and len(raw_b) >= 13:
                label = f"{raw_b[5:10]} {raw_b[11:13]}:00"
            elif label_mode == "6h" and len(raw_b) >= 13:
                label = f"{raw_b[5:10]} {raw_b[11:13]}h"
            elif label_mode == "day" and len(raw_b) >= 10:
                label = raw_b[5:10]
            else:
                label = raw_b
            timeline.append(
                {
                    "bucket": raw_b,
                    "label": label,
                    "total": int(r["total"] or 0),
                    "anomalies": int(r["anomalies"] or 0),
                    "failed": int(r["failed"] or 0),
                }
            )

        # Top suspicious locations
        loc_rows = conn.execute(
            """
            SELECT location, COUNT(*) AS count
            FROM login_events
            WHERE is_predicted_anomaly = 1
            GROUP BY location
            ORDER BY count DESC
            LIMIT 6
            """
        ).fetchall()

        # Recent suspicious feed
        feed_rows = conn.execute(
            """
            SELECT * FROM login_events
            WHERE is_predicted_anomaly = 1
            ORDER BY risk_score DESC, timestamp DESC
            LIMIT 12
            """
        ).fetchall()

        # Source counts
        src_rows = conn.execute(
            """
            SELECT source, COUNT(*) AS count
            FROM login_events
            GROUP BY source
            """
        ).fetchall()
        sources = {"synthetic": 0, "csv_upload": 0}
        for sr in src_rows:
            sources[sr["source"]] = int(sr["count"])

        # Top triggered rules across all events
        breakdown_rows = conn.execute(
            "SELECT score_breakdown FROM login_events WHERE risk_score > 0"
        ).fetchall()
        rule_counts: dict[str, int] = {}
        for br in breakdown_rows:
            try:
                items = json.loads(br["score_breakdown"] or "[]")
            except (ValueError, TypeError):
                items = []
            for item in items:
                label = item.get("label") or item.get("rule") or "Other"
                rule_counts[label] = rule_counts.get(label, 0) + 1
        top_rules = [
            {"label": label, "count": count}
            for label, count in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:7]
        ]

        return {
            "total_events": total_events,
            "detected_anomalies": detected_anomalies,
            "critical_events": critical_events,
            "unique_users": unique_users,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "unlabeled_events": unlabeled_events,
            "avg_risk_score": avg_risk,
            "anomaly_rate": anomaly_rate,
            "threshold": threshold,
            "severity_distribution": {
                "Low": int(summary["low_events"] or 0),
                "Medium": int(summary["medium_events"] or 0),
                "High": int(summary["high_events"] or 0),
                "Critical": critical_events,
            },
            "risk_histogram": risk_histogram,
            "status_breakdown": {
                "success": successful_logins,
                "failed": failed_logins,
            },
            "timeline": timeline,
            "top_locations": [dict(r) for r in loc_rows],
            "recent_suspicious": [_serialize_row(r) for r in feed_rows],
            "sources": sources,
            "rule_triggers": top_rules,
        }


def get_evaluation_metrics(threshold: int) -> dict[str, Any]:
    """
    Compute confusion matrix and evaluation metrics strictly on events with known
    ground-truth labels (is_anomaly_label IN (0, 1)). Events with NULL labels are
    explicitly excluded and counted separately.
    """
    with get_connection() as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN is_anomaly_label IS NULL THEN 1 ELSE 0 END) AS excluded_unlabeled
            FROM login_events
            """
        ).fetchone()

        matrix = conn.execute(
            """
            SELECT
                SUM(CASE WHEN is_anomaly_label = 1 AND is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS tp,
                SUM(CASE WHEN is_anomaly_label = 0 AND is_predicted_anomaly = 0 THEN 1 ELSE 0 END) AS tn,
                SUM(CASE WHEN is_anomaly_label = 0 AND is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS fp,
                SUM(CASE WHEN is_anomaly_label = 1 AND is_predicted_anomaly = 0 THEN 1 ELSE 0 END) AS fn
            FROM login_events
            WHERE is_anomaly_label IS NOT NULL
            """
        ).fetchone()

        scenario_rows = conn.execute(
            """
            SELECT
                COALESCE(attack_scenario, 'untagged') AS scenario,
                COUNT(*) AS total,
                SUM(CASE WHEN is_predicted_anomaly = 1 THEN 1 ELSE 0 END) AS flagged,
                AVG(risk_score) AS avg_score
            FROM login_events
            WHERE is_anomaly_label = 1
            GROUP BY scenario
            ORDER BY total DESC
            """
        ).fetchall()

        fp_examples_rows = conn.execute(
            """
            SELECT id, event_uid, username, location, ip_address, timestamp, risk_score, severity, detection_reasons
            FROM login_events
            WHERE is_anomaly_label = 0 AND is_predicted_anomaly = 1
            ORDER BY risk_score DESC
            LIMIT 5
            """
        ).fetchall()

        fn_examples_rows = conn.execute(
            """
            SELECT id, event_uid, username, location, ip_address, timestamp, risk_score, severity, detection_reasons, attack_scenario
            FROM login_events
            WHERE is_anomaly_label = 1 AND is_predicted_anomaly = 0
            ORDER BY risk_score ASC
            LIMIT 5
            """
        ).fetchall()

    tp = int(matrix["tp"] or 0)
    tn = int(matrix["tn"] or 0)
    fp = int(matrix["fp"] or 0)
    fn = int(matrix["fn"] or 0)
    evaluated = tp + tn + fp + fn
    total_events = int(totals["total_events"] or 0)
    excluded_unlabeled = int(totals["excluded_unlabeled"] or 0)

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    accuracy = ((tp + tn) / evaluated) if evaluated > 0 else 0.0
    f1 = ((2 * precision * recall) / (precision + recall)) if (precision + recall) > 0 else 0.0

    def _fmt_examples(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
        result = []
        for r in rows:
            try:
                reasons = json.loads(r["detection_reasons"] or "[]")
            except (ValueError, TypeError):
                reasons = []
            d = {
                "id": r["id"],
                "event_uid": r["event_uid"],
                "username": r["username"],
                "location": r["location"],
                "ip_address": r["ip_address"],
                "timestamp": r["timestamp"],
                "risk_score": r["risk_score"],
                "severity": r["severity"],
                "detection_reason_summary": reasons[0] if reasons else "—",
            }
            if "attack_scenario" in r.keys():
                d["attack_scenario"] = r["attack_scenario"]
            result.append(d)
        return result

    return {
        "total_events": total_events,
        "evaluated_count": evaluated,
        "excluded_unlabeled_count": excluded_unlabeled,
        "threshold": threshold,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "f1_score": round(f1, 4),
        "precision_pct": round(precision * 100, 1),
        "recall_pct": round(recall * 100, 1),
        "false_positive_rate_pct": round(fpr * 100, 1),
        "accuracy_pct": round(accuracy * 100, 1),
        "f1_score_pct": round(f1 * 100, 1),
        "scenario_breakdown": [
            {
                "scenario": r["scenario"],
                "total": int(r["total"]),
                "flagged": int(r["flagged"] or 0),
                "detection_rate_pct": round((int(r["flagged"] or 0) / int(r["total"])) * 100, 1) if r["total"] else 0.0,
                "avg_score": round(float(r["avg_score"] or 0.0), 1),
            }
            for r in scenario_rows
        ],
        "false_positive_examples": _fmt_examples(fp_examples_rows),
        "false_negative_examples": _fmt_examples(fn_examples_rows),
        "methodology_note": (
            "Metrics compare deterministic rule-based risk scoring (threshold >= "
            f"{threshold}) against known ground-truth labels (0 = normal, 1 = suspicious). "
            "Events without a known ground-truth label are strictly excluded from evaluation. "
            "No trained machine-learning model is claimed or used."
        ),
    }