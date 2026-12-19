"""
CyberSentinel - Explainable Anomaly Scoring Engine
Problem Statement: FOR04 - Cybercrime Log Anomaly Detector (HACKDAY 2.0)

IMPORTANT TRANSPARENCY NOTES:
- This is a deterministic, explainable rule-based scoring engine (0–100).
  It does NOT use or claim trained machine-learning models.
- Location change detection compares login location strings and timestamps per account
  to detect unfamiliar locations and rapid location changes. It does NOT claim
  impossible travel using real geographic coordinates or haversine distances.
- Suspicious IP watchlist entries use reserved documentation/simulated ranges for demo use.
"""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

ANOMALY_THRESHOLD = 40

# Simulated threat-intelligence IP prefixes for hackathon demonstration.
# RFC 5737 TEST-NET-2 / TEST-NET-3 and selected synthetic demo CIDR blocks.
SIMULATED_THREAT_NETWORKS = [
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("185.220.101.0/24"),
    ipaddress.ip_network("45.155.205.0/24"),
    ipaddress.ip_network("91.214.124.0/24"),
    ipaddress.ip_network("194.26.29.0/24"),
]

OFF_HOURS_START = 0  # 00:00 UTC
OFF_HOURS_END = 5    # 04:59 UTC (exclusive of 05:00)

BRUTE_FORCE_WINDOW = timedelta(minutes=15)
CONSECUTIVE_WINDOW = timedelta(minutes=30)
RAPID_LOCATION_SHORT = timedelta(minutes=15)
RAPID_LOCATION_MEDIUM = timedelta(minutes=60)
IP_SPRAY_WINDOW = timedelta(minutes=30)


def parse_timestamp(ts_str: str) -> datetime:
    """Parse an ISO-8601 or common log timestamp into a timezone-aware UTC datetime."""
    raw = (ts_str or "").strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d-%m-%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    raise ValueError(f"Unrecognized timestamp format: '{ts_str}'")


def normalize_timestamp(ts_str: str) -> str:
    return parse_timestamp(ts_str).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_severity(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def is_simulated_threat_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in SIMULATED_THREAT_NETWORKS)


def _norm_key(value: str) -> str:
    return (value or "").strip().lower()


def score_events(events: list[dict[str, Any]], threshold: int = ANOMALY_THRESHOLD) -> list[dict[str, Any]]:
    """
    Score all login events chronologically using explainable per-account and per-IP rules.
    Returns a list of dicts containing scoring metadata paired with each event's `id`.
    """
    # Ensure chronological ordering (UTC timestamp, then DB id)
    parsed_events: list[tuple[datetime, dict[str, Any]]] = []
    for ev in events:
        try:
            dt = parse_timestamp(ev["timestamp"])
        except ValueError:
            dt = datetime(1970, 1, 1, tzinfo=timezone.utc)
        parsed_events.append((dt, ev))

    parsed_events.sort(key=lambda item: (item[0], item[1].get("id", 0)))

    # Per-user state
    user_event_count: dict[str, int] = defaultdict(int)
    user_location_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    user_device_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    user_last_event: dict[str, tuple[datetime, str, str]] = {}  # (dt, location, status)
    user_recent_failures: dict[str, deque[datetime]] = defaultdict(deque)
    user_consecutive_failures: dict[str, int] = defaultdict(int)
    user_last_failure_dt: dict[str, datetime] = {}

    # Per-IP state
    ip_recent_failures: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)

    scored_results: list[dict[str, Any]] = []

    for dt, ev in parsed_events:
        username = _norm_key(ev["username"])
        location_raw = (ev["location"] or "").strip()
        location_key = _norm_key(location_raw)
        device_raw = (ev["device"] or "").strip()
        device_key = _norm_key(device_raw)
        ip_raw = (ev["ip_address"] or "").strip()
        status = _norm_key(ev["status"])

        score = 0
        breakdown: list[dict[str, Any]] = []
        reasons: list[str] = []

        def add_rule(rule: str, label: str, points: int, detail: str) -> None:
            nonlocal score
            score += points
            breakdown.append(
                {
                    "rule": rule,
                    "label": label,
                    "points": points,
                    "detail": detail,
                }
            )
            reasons.append(detail)

        # Prune rolling windows
        user_fail_q = user_recent_failures[username]
        while user_fail_q and (dt - user_fail_q[0]) > BRUTE_FORCE_WINDOW:
            user_fail_q.popleft()

        ip_fail_q = ip_recent_failures[ip_raw]
        while ip_fail_q and (dt - ip_fail_q[0][0]) > IP_SPRAY_WINDOW:
            ip_fail_q.popleft()

        # Record current failure in rolling windows before counting burst
        if status == "failed":
            user_fail_q.append(dt)
            ip_fail_q.append((dt, username))

        # ------------------------------------------------------------------
        # Rule 1: Multiple Failed Login Attempts (15-min rolling window)
        # ------------------------------------------------------------------
        recent_user_fails = len(user_fail_q)
        if status == "failed" and recent_user_fails >= 5:
            add_rule(
                "multiple_failed_attempts",
                "Multiple Failed Attempts",
                28,
                f"Multiple failed login attempts ({recent_user_fails} failures for account within 15 min)",
            )
        elif status == "failed" and recent_user_fails >= 3:
            add_rule(
                "multiple_failed_attempts",
                "Multiple Failed Attempts",
                18,
                f"Repeated failed login attempts ({recent_user_fails} failures for account within 15 min)",
            )

        # ------------------------------------------------------------------
        # Rule 2: Repeated / Consecutive Login Failures & Post-Failure Success
        # ------------------------------------------------------------------
        prev_consec = user_consecutive_failures[username]
        last_fail_dt = user_last_failure_dt.get(username)
        if status == "failed":
            new_consec = (
                prev_consec + 1
                if (last_fail_dt and (dt - last_fail_dt) <= CONSECUTIVE_WINDOW)
                else 1
            )
            user_consecutive_failures[username] = new_consec
            user_last_failure_dt[username] = dt
            if new_consec >= 4:
                add_rule(
                    "repeated_failures",
                    "Repeated Login Failures",
                    16,
                    f"Sustained consecutive login failures (streak of {new_consec} within 30 min)",
                )
        else:
            if (
                prev_consec >= 3
                and last_fail_dt
                and (dt - last_fail_dt) <= CONSECUTIVE_WINDOW
            ):
                add_rule(
                    "repeated_failures",
                    "Success After Failures",
                    24,
                    f"Successful login immediately after {prev_consec} consecutive failed attempts",
                )
            user_consecutive_failures[username] = 0

        # ------------------------------------------------------------------
        # Rule 3: Unfamiliar Location (account history tracking)
        # ------------------------------------------------------------------
        prior_events = user_event_count[username]
        prior_loc_seen = user_location_counts[username].get(location_key, 0)
        if prior_events >= 1 and prior_loc_seen == 0:
            add_rule(
                "unfamiliar_location",
                "Unfamiliar Location",
                22,
                f"Unfamiliar location: '{location_raw}' has not appeared in prior login history for this account",
            )

        # ------------------------------------------------------------------
        # Rule 4: Rapid Location Change (timestamp delta only, no coordinates)
        # ------------------------------------------------------------------
        prev_info = user_last_event.get(username)
        if prev_info is not None:
            prev_dt, prev_loc_raw, _prev_status = prev_info
            if _norm_key(prev_loc_raw) != location_key:
                delta = dt - prev_dt
                minutes = max(0, int(round(delta.total_seconds() / 60)))
                if delta <= RAPID_LOCATION_SHORT:
                    add_rule(
                        "rapid_location_change",
                        "Rapid Location Change",
                        28,
                        f"Rapid location change: '{prev_loc_raw}' → '{location_raw}' in {minutes} min (time-delta check only; no geographic distance calculated)",
                    )
                elif delta <= RAPID_LOCATION_MEDIUM:
                    add_rule(
                        "rapid_location_change",
                        "Rapid Location Change",
                        16,
                        f"Rapid location change: '{prev_loc_raw}' → '{location_raw}' in {minutes} min (time-delta check only; no geographic distance calculated)",
                    )

        # ------------------------------------------------------------------
        # Rule 5: Unfamiliar Device
        # ------------------------------------------------------------------
        prior_dev_seen = user_device_counts[username].get(device_key, 0)
        if prior_events >= 1 and prior_dev_seen == 0:
            add_rule(
                "unfamiliar_device",
                "Unfamiliar Device",
                18,
                f"Unfamiliar device: '{device_raw}' not previously recorded for this account",
            )

        # ------------------------------------------------------------------
        # Rule 6: Unusual Login Hours (00:00–04:59 UTC)
        # ------------------------------------------------------------------
        if OFF_HOURS_START <= dt.hour < OFF_HOURS_END:
            add_rule(
                "unusual_hours",
                "Unusual Login Hour",
                14,
                f"Login attempt during unusual off-hours window ({dt.strftime('%H:%M')} UTC; monitored window 00:00–04:59 UTC)",
            )

        # ------------------------------------------------------------------
        # Rule 7: Suspicious IP Activity (watchlist + multi-account / velocity)
        # ------------------------------------------------------------------
        if is_simulated_threat_ip(ip_raw):
            add_rule(
                "suspicious_ip_watchlist",
                "Suspicious IP Activity",
                26,
                f"Suspicious IP indicator: {ip_raw} matches simulated threat-intelligence demonstration list",
            )

        ip_distinct_users = len({u for _t, u in ip_fail_q})
        ip_fails_15m = sum(1 for t, _u in ip_fail_q if (dt - t) <= BRUTE_FORCE_WINDOW)
        if ip_distinct_users >= 3:
            add_rule(
                "suspicious_ip_spray",
                "Suspicious IP Activity",
                26,
                f"Multi-account failure pattern: IP {ip_raw} failed against {ip_distinct_users} distinct accounts within 30 min",
            )
        elif ip_fails_15m >= 5:
            add_rule(
                "suspicious_ip_velocity",
                "Suspicious IP Activity",
                16,
                f"High-velocity IP failure activity: {ip_fails_15m} failed attempts from {ip_raw} within 15 min",
            )

        # Finalize capped score & severity
        final_score = min(100, max(0, score))
        severity = classify_severity(final_score)
        is_predicted = final_score >= threshold

        if not reasons:
            reasons = ["Matches account baseline — no suspicious indicators triggered"]

        scored_results.append(
            {
                "id": ev["id"],
                "risk_score": final_score,
                "severity": severity,
                "is_predicted_anomaly": is_predicted,
                "detection_reasons": reasons,
                "score_breakdown": breakdown,
            }
        )

        # Update user history AFTER scoring so first unseen events are evaluated fairly.
        # Only count successful logins as building long-term location/device trust,
        # OR always record the user's very first event to seed the baseline.
        user_event_count[username] += 1
        if status == "success" or prior_events == 0:
            user_location_counts[username][location_key] += 1
            user_device_counts[username][device_key] += 1
        user_last_event[username] = (dt, location_raw, status)

    return scored_results


def build_db_update_tuples(scored_results: list[dict[str, Any]]) -> list[tuple[int, str, int, str, str, int]]:
    return [
        (
            item["risk_score"],
            item["severity"],
            1 if item["is_predicted_anomaly"] else 0,
            json.dumps(item["detection_reasons"]),
            json.dumps(item["score_breakdown"]),
            item["id"],
        )
        for item in scored_results
    ]