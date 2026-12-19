"""
CyberSentinel - Synthetic Login Log Generator
Problem Statement: FOR04 - Cybercrime Log Anomaly Detector (HACKDAY 2.0)

Generates realistic synthetic login events (normal baselines, multi-stage attacks,
benign edge cases that naturally test false positives, and optional unlabeled rows).
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

USER_PROFILES: list[dict[str, Any]] = [
    {
        "username": "aarav.sharma",
        "home_location": "Bengaluru, IN",
        "alt_location": "Hyderabad, IN",
        "ip_prefix": "103.21.58",
        "devices": ["Chrome 131 / Windows 11", "Safari 18 / iPhone 16"],
    },
    {
        "username": "priya.nair",
        "home_location": "Mumbai, IN",
        "alt_location": None,
        "ip_prefix": "49.36.128",
        "devices": ["Safari 18 / macOS Sequoia", "Chrome 131 / Android 15"],
    },
    {
        "username": "rohan.verma",
        "home_location": "New Delhi, IN",
        "alt_location": "Gurugram, IN",
        "ip_prefix": "122.161.50",
        "devices": ["Edge 131 / Windows 11"],
    },
    {
        "username": "ananya.patel",
        "home_location": "Pune, IN",
        "alt_location": None,
        "ip_prefix": "117.195.44",
        "devices": ["Chrome 131 / Ubuntu 24.04", "Firefox 132 / Ubuntu 24.04"],
    },
    {
        "username": "vikram.singh",
        "home_location": "Chennai, IN",
        "alt_location": None,
        "ip_prefix": "106.51.72",
        "devices": ["Edge 131 / Windows 11"],
    },
    {
        "username": "meera.iyer",
        "home_location": "Kochi, IN",
        "alt_location": "Bengaluru, IN",
        "ip_prefix": "115.99.24",
        "devices": ["Safari 18 / macOS Sequoia"],
    },
    {
        "username": "kabir.mehta",
        "home_location": "Ahmedabad, IN",
        "alt_location": None,
        "ip_prefix": "152.58.11",
        "devices": ["Chrome 131 / Windows 11"],
    },
    {
        "username": "sneha.reddy",
        "home_location": "Hyderabad, IN",
        "alt_location": None,
        "ip_prefix": "183.82.97",
        "devices": ["Chrome 131 / macOS Sequoia"],
    },
    {
        "username": "arjun.kapoor",
        "home_location": "Jaipur, IN",
        "alt_location": "New Delhi, IN",
        "ip_prefix": "14.139.210",
        "devices": ["Firefox 132 / Windows 11"],
    },
    {
        "username": "divya.joshi",
        "home_location": "Kolkata, IN",
        "alt_location": None,
        "ip_prefix": "110.227.18",
        "devices": ["Chrome 131 / Windows 11", "Safari 18 / iPadOS 18"],
    },
]

FOREIGN_LOCATIONS = [
    "Moscow, RU",
    "Bucharest, RO",
    "Lagos, NG",
    "Frankfurt, DE",
    "Amsterdam, NL",
    "Sao Paulo, BR",
    "Warsaw, PL",
    "Sofia, BG",
]

SUSPICIOUS_DEVICES = [
    "Tor Browser / Linux",
    "Unknown Headless Chrome / Linux",
    "curl/8.6.0",
    "Python-urllib/3.12",
    "Firefox 132 / Unknown Linux",
    "Opera 114 / Windows 10",
]

THREAT_IP_PREFIXES = [
    "198.51.100",
    "203.0.113",
    "185.220.101",
    "45.155.205",
    "91.214.124",
    "194.26.29",
]


def _make_uid(rng: random.Random) -> str:
    return f"EVT-{uuid.UUID(int=rng.getrandbits(128)).hex[:8].upper()}"


def _make_ip(prefix: str, rng: random.Random) -> str:
    return f"{prefix}.{rng.randint(2, 250)}"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_synthetic_logs(
    count: int = 240,
    *,
    include_unlabeled: bool = True,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """
    Generate `count` realistic synthetic login records spread across the last ~72 hours.
    Every user gets initial baseline logins early in the timeline so account history
    tracking behaves realistically.
    """
    count = max(40, min(int(count), 2000))
    rng = random.Random(seed)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    window_start = now - timedelta(hours=72)

    events: list[dict[str, Any]] = []

    # Step 1: Seed 2–3 baseline normal events per user in the first 12 hours
    baseline_budget = min(len(USER_PROFILES) * 3, int(count * 0.25))
    for i in range(baseline_budget):
        profile = USER_PROFILES[i % len(USER_PROFILES)]
        day_offset_hours = rng.uniform(0.5, 14.0)
        ts = window_start + timedelta(hours=day_offset_hours)
        # Ensure normal business/daytime UTC hour (06:00 - 21:59)
        if ts.hour < 6:
            ts = ts.replace(hour=rng.randint(7, 19))
        events.append(
            {
                "event_uid": _make_uid(rng),
                "username": profile["username"],
                "ip_address": _make_ip(profile["ip_prefix"], rng),
                "location": profile["home_location"],
                "timestamp": _iso(ts),
                "status": "success",
                "device": profile["devices"][0],
                "is_anomaly_label": 0,
                "source": "synthetic",
                "attack_scenario": "normal",
            }
        )

    remaining = count - len(events)
    target_anomalies = max(8, int(remaining * 0.20))
    target_unlabeled = max(0, int(remaining * 0.06)) if include_unlabeled else 0
    anomaly_events: list[dict[str, Any]] = []

    # Step 2: Generate realistic attack scenarios
    # Scenario A: Brute force bursts (5-7 failed attempts + optional compromise success)
    num_brute_force = max(1, target_anomalies // 14)
    for _ in range(num_brute_force):
        if len(anomaly_events) >= target_anomalies:
            break
        profile = rng.choice(USER_PROFILES)
        start_ts = window_start + timedelta(hours=rng.uniform(16, 68))
        attacker_ip = _make_ip(rng.choice(THREAT_IP_PREFIXES), rng)
        attacker_loc = rng.choice(FOREIGN_LOCATIONS)
        attacker_dev = rng.choice(SUSPICIOUS_DEVICES)
        burst_size = rng.randint(5, 7)
        for j in range(burst_size):
            if len(anomaly_events) >= target_anomalies:
                break
            ts = start_ts + timedelta(minutes=j * rng.randint(1, 2), seconds=rng.randint(5, 50))
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": attacker_ip,
                    "location": attacker_loc,
                    "timestamp": _iso(ts),
                    "status": "failed",
                    "device": attacker_dev,
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "brute_force",
                }
            )
        # Possible post-brute-force compromise success
        if len(anomaly_events) < target_anomalies and rng.random() < 0.7:
            ts = start_ts + timedelta(minutes=burst_size * 2 + 1)
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": attacker_ip,
                    "location": attacker_loc,
                    "timestamp": _iso(ts),
                    "status": "success",
                    "device": attacker_dev,
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "brute_force",
                }
            )

    # Scenario B: Credential stuffing / password spray from single threat IP
    if len(anomaly_events) < target_anomalies:
        spray_start = window_start + timedelta(hours=rng.uniform(18, 66))
        spray_ip = _make_ip(rng.choice(THREAT_IP_PREFIXES), rng)
        spray_loc = rng.choice(FOREIGN_LOCATIONS)
        spray_dev = rng.choice(SUSPICIOUS_DEVICES)
        targets = rng.sample(USER_PROFILES, k=min(5, len(USER_PROFILES)))
        for idx, profile in enumerate(targets):
            if len(anomaly_events) >= target_anomalies:
                break
            ts = spray_start + timedelta(minutes=idx * 2 + rng.randint(0, 1))
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": spray_ip,
                    "location": spray_loc,
                    "timestamp": _iso(ts),
                    "status": "failed",
                    "device": spray_dev,
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "credential_stuffing",
                }
            )

    # Scenario C: Rapid location change pairs (normal + sudden far location 6–14 min later)
    num_rapid = max(2, (target_anomalies - len(anomaly_events)) // 5)
    for _ in range(num_rapid):
        if len(anomaly_events) + 1 >= target_anomalies:
            break
        profile = rng.choice(USER_PROFILES)
        t1 = window_start + timedelta(hours=rng.uniform(16, 68))
        if t1.hour < 6:
            t1 = t1.replace(hour=rng.randint(8, 20))
        events.append(
            {
                "event_uid": _make_uid(rng),
                "username": profile["username"],
                "ip_address": _make_ip(profile["ip_prefix"], rng),
                "location": profile["home_location"],
                "timestamp": _iso(t1),
                "status": "success",
                "device": profile["devices"][0],
                "is_anomaly_label": 0,
                "source": "synthetic",
                "attack_scenario": "normal",
            }
        )
        t2 = t1 + timedelta(minutes=rng.randint(4, 14))
        anomaly_events.append(
            {
                "event_uid": _make_uid(rng),
                "username": profile["username"],
                "ip_address": _make_ip(rng.choice(THREAT_IP_PREFIXES), rng),
                "location": rng.choice(FOREIGN_LOCATIONS),
                "timestamp": _iso(t2),
                "status": "success",
                "device": rng.choice(SUSPICIOUS_DEVICES),
                "is_anomaly_label": 1,
                "source": "synthetic",
                "attack_scenario": "rapid_location_change",
            }
        )

    # Scenario D: Remaining anomalies — unfamiliar location+device, off-hours access, and subtle edge cases
    while len(anomaly_events) < target_anomalies:
        profile = rng.choice(USER_PROFILES)
        roll = rng.random()
        base_day = window_start + timedelta(hours=rng.uniform(16, 70))

        if roll < 0.45:
            # Unfamiliar location + device (clearly suspicious)
            ts = base_day
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": _make_ip(rng.choice(THREAT_IP_PREFIXES), rng),
                    "location": rng.choice(FOREIGN_LOCATIONS),
                    "timestamp": _iso(ts),
                    "status": "success" if rng.random() < 0.6 else "failed",
                    "device": rng.choice(SUSPICIOUS_DEVICES),
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "unfamiliar_location",
                }
            )
        elif roll < 0.80:
            # Off-hours suspicious login (01:00–04:45 UTC + unfamiliar device)
            ts = base_day.replace(hour=rng.randint(1, 4), minute=rng.randint(0, 55))
            if ts > now:
                ts -= timedelta(days=1)
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": _make_ip(rng.choice(THREAT_IP_PREFIXES), rng),
                    "location": rng.choice(FOREIGN_LOCATIONS),
                    "timestamp": _iso(ts),
                    "status": "success",
                    "device": rng.choice(SUSPICIOUS_DEVICES),
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "off_hours_access",
                }
            )
        else:
            # Subtle single-indicator anomaly (creates realistic FN/recall trade-off!)
            ts = base_day.replace(hour=rng.randint(1, 4), minute=rng.randint(0, 55))
            if ts > now:
                ts -= timedelta(days=1)
            anomaly_events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": _make_ip(profile["ip_prefix"], rng),
                    "location": profile["home_location"],
                    "timestamp": _iso(ts),
                    "status": "failed",
                    "device": rng.choice(SUSPICIOUS_DEVICES),
                    "is_anomaly_label": 1,
                    "source": "synthetic",
                    "attack_scenario": "subtle_off_hours_probe",
                }
            )

    events.extend(anomaly_events)

    # Step 3: Fill remaining budget with normal traffic (including rare realistic FP edge cases)
    normal_needed = max(0, count - len(events) - target_unlabeled)
    for i in range(normal_needed):
        profile = rng.choice(USER_PROFILES)
        ts = window_start + timedelta(hours=rng.uniform(12, 71.5))
        # Mostly normal daytime/evening UTC hours
        is_rare_benign_fp = (i % 55 == 12)  # occasional legitimate business travel + new device
        if not is_rare_benign_fp and ts.hour < 6:
            ts = ts.replace(hour=rng.randint(7, 21))

        if is_rare_benign_fp:
            location = "Singapore, SG"
            device = "Safari 18 / MacBook Air M3"
            ip_addr = _make_ip("118.200.14", rng)
            status = "success"
        else:
            location = profile["home_location"]
            device = rng.choice(profile["devices"])
            ip_addr = _make_ip(profile["ip_prefix"], rng)
            status = "failed" if rng.random() < 0.06 else "success"

        events.append(
            {
                "event_uid": _make_uid(rng),
                "username": profile["username"],
                "ip_address": ip_addr,
                "location": location,
                "timestamp": _iso(ts),
                "status": status,
                "device": device,
                "is_anomaly_label": 0,
                "source": "synthetic",
                "attack_scenario": "normal",
            }
        )

    # Step 4: Optional unlabeled rows (explicitly excluded from false-positive evaluation)
    for j in range(target_unlabeled):
        profile = rng.choice(USER_PROFILES)
        ts = window_start + timedelta(hours=rng.uniform(24, 71.5))
        if j % 3 == 0:
            # Unlabeled suspicious-looking event pending analyst review
            events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": _make_ip(rng.choice(THREAT_IP_PREFIXES), rng),
                    "location": rng.choice(FOREIGN_LOCATIONS),
                    "timestamp": _iso(ts),
                    "status": "failed",
                    "device": rng.choice(SUSPICIOUS_DEVICES),
                    "is_anomaly_label": None,
                    "source": "synthetic",
                    "attack_scenario": "unlabeled_pending_review",
                }
            )
        else:
            if ts.hour < 6:
                ts = ts.replace(hour=rng.randint(8, 20))
            events.append(
                {
                    "event_uid": _make_uid(rng),
                    "username": profile["username"],
                    "ip_address": _make_ip(profile["ip_prefix"], rng),
                    "location": profile["home_location"],
                    "timestamp": _iso(ts),
                    "status": "success",
                    "device": rng.choice(profile["devices"]),
                    "is_anomaly_label": None,
                    "source": "synthetic",
                    "attack_scenario": "unlabeled_pending_review",
                }
            )

    events.sort(key=lambda ev: ev["timestamp"])
    return events