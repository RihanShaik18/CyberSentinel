"""
CyberSentinel - Intelligent Login Anomaly Detection System
FastAPI Backend Server
Problem Statement: FOR04 - Cybercrime Log Anomaly Detector (HACKDAY 2.0)
"""

from __future__ import annotations

import csv
import io
import ipaddress
import uuid
from contextlib import asynccontextmanager
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import database
import detector
import generator

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
SAMPLE_CSV_PATH = BASE_DIR / "sample_logs.csv"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

HEADER_ALIASES: dict[str, str] = {
    "username": "username",
    "user": "username",
    "user_name": "username",
    "account": "username",
    "ip_address": "ip_address",
    "ip": "ip_address",
    "ipaddress": "ip_address",
    "source_ip": "ip_address",
    "location": "location",
    "loc": "location",
    "city": "location",
    "geo": "location",
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "event_time": "timestamp",
    "login_time": "timestamp",
    "status": "status",
    "login_status": "status",
    "result": "status",
    "outcome": "status",
    "device": "device",
    "device_info": "device",
    "user_agent": "device",
    "browser": "device",
    "is_anomaly_label": "is_anomaly_label",
    "is_anomaly": "is_anomaly_label",
    "label": "is_anomaly_label",
    "ground_truth": "is_anomaly_label",
    "anomaly": "is_anomaly_label",
    "attack_scenario": "attack_scenario",
    "scenario": "attack_scenario",
}

REQUIRED_FIELDS = {"username", "ip_address", "location", "timestamp", "status", "device"}


def _rescore_all_events() -> int:
    """Re-run the explainable scoring engine across every event in chronological order."""
    all_events = database.get_all_events_for_scoring()
    if not all_events:
        return 0
    scored = detector.score_events(all_events, threshold=detector.ANOMALY_THRESHOLD)
    updates = detector.build_db_update_tuples(scored)
    database.update_event_scores(updates)
    return len(scored)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    database.init_db()
    # Auto-seed initial synthetic demo dataset on first run if database is empty
    _ok, count = database.check_health()
    if count == 0:
        demo_events = generator.generate_synthetic_logs(count=220, include_unlabeled=True)
        database.insert_events(demo_events)
        _rescore_all_events()
    yield


app = FastAPI(
    title="CyberSentinel API",
    description="Intelligent Login Anomaly Detection System (FOR04 – HACKDAY 2.0)",
    version="1.0.0",
    lifespan=lifespan,
)


class GenerateRequest(BaseModel):
    count: int = Field(default=240, ge=40, le=2000)
    mode: str = Field(default="replace", pattern="^(replace|append)$")
    include_unlabeled: bool = Field(default=True)


def _normalize_header(raw_header: str) -> str:
    cleaned = (raw_header or "").strip().lower().replace("-", "_").replace(" ", "_")
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    return HEADER_ALIASES.get(cleaned, cleaned)


def _normalize_status(raw_status: str) -> str | None:
    s = (raw_status or "").strip().lower()
    if s in {"success", "succeeded", "ok", "passed", "pass", "login_success", "allow", "allowed", "200"}:
        return "success"
    if s in {"failed", "fail", "failure", "denied", "blocked", "error", "invalid", "login_failed", "401", "403"}:
        return "failed"
    return None


def _normalize_label(raw_label: str) -> tuple[bool, int | None]:
    """Return (is_valid, parsed_label). Empty string => valid None (excluded from evaluation)."""
    val = (raw_label or "").strip().lower()
    if val == "" or val in {"null", "none", "unknown", "na", "n/a", "?"}:
        return True, None
    if val in {"1", "true", "yes", "anomaly", "suspicious", "malicious", "attack"}:
        return True, 1
    if val in {"0", "false", "no", "normal", "benign", "clean", "legitimate"}:
        return True, 0
    return False, None


async def _extract_uploaded_csv(request: Request) -> tuple[str, bytes, str]:
    """
    Safely extract (filename, raw_bytes, mode) from multipart/form-data OR raw text/csv
    without requiring python-multipart as a hard runtime dependency.
    """
    content_type = request.headers.get("content-type", "")
    body = await request.body()

    if not body:
        raise HTTPException(status_code=400, detail="Upload body is empty. Please select a valid CSV file.")
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 10 MB upload limit.")

    mode = request.query_params.get("mode", "append").strip().lower()
    if mode not in {"append", "replace"}:
        mode = "append"

    if "multipart/form-data" in content_type.lower():
        if "boundary=" not in content_type.lower():
            raise HTTPException(status_code=400, detail="Malformed multipart upload: missing boundary header.")
        message_bytes = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
        msg = BytesParser(policy=policy.default).parsebytes(message_bytes)
        filename = ""
        file_bytes: bytes | None = None

        for part in msg.iter_parts():
            field_name = part.get_param("name", header="content-disposition")
            part_filename = part.get_filename()
            if field_name == "mode":
                raw_mode = (part.get_payload(decode=True) or b"").decode("utf-8", errors="ignore").strip().lower()
                if raw_mode in {"append", "replace"}:
                    mode = raw_mode
            elif field_name == "file" or part_filename:
                filename = part_filename or "uploaded.csv"
                payload = part.get_payload(decode=True)
                if payload is not None:
                    file_bytes = payload

        if file_bytes is None:
            raise HTTPException(status_code=400, detail="No CSV file field found in upload request (expected field name 'file').")
        return filename, file_bytes, mode

    # Fallback: raw CSV body
    if "text/csv" in content_type.lower() or "text/plain" in content_type.lower():
        return "uploaded.csv", body, mode

    raise HTTPException(
        status_code=400,
        detail="Unsupported content type. Upload a .csv file via multipart/form-data (field 'file').",
    )


def _parse_csv_events(filename: str, raw_bytes: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    safe_name = Path(filename).name or "uploaded.csv"
    if not safe_name.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file type '{safe_name}'. Only .csv files are accepted.",
        )
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="The uploaded CSV file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="CSV file exceeds the 10 MB size limit.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="CSV file must be UTF-8 encoded text.",
        )

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file is missing a header row.")

    header_map: dict[str, str] = {}
    for orig in reader.fieldnames:
        if orig is None:
            continue
        header_map[orig] = _normalize_header(orig)

    present_fields = set(header_map.values())
    missing = sorted(REQUIRED_FIELDS - present_fields)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=(
                f"CSV is missing required column(s): {', '.join(missing)}. "
                f"Required columns: username, ip_address, location, timestamp, status, device. "
                f"Optional: is_anomaly_label (0/1 or blank)."
            ),
        )

    parsed_events: list[dict[str, Any]] = []
    warnings: list[str] = []

    for line_num, raw_row in enumerate(reader, start=2):
        # Skip completely empty trailing lines
        if not raw_row or all((v is None or str(v).strip() == "") for v in raw_row.values()):
            continue

        row: dict[str, str] = {}
        for orig_key, value in raw_row.items():
            if orig_key is None:
                continue
            mapped = header_map.get(orig_key, orig_key)
            if mapped not in row or row[mapped] == "":
                row[mapped] = (value or "").strip()

        row_errors: list[str] = []
        username = row.get("username", "")
        ip_raw = row.get("ip_address", "")
        location = row.get("location", "")
        ts_raw = row.get("timestamp", "")
        status_raw = row.get("status", "")
        device = row.get("device", "")
        label_raw = row.get("is_anomaly_label", "")
        scenario_raw = row.get("attack_scenario", "")

        if not username:
            row_errors.append("missing username")
        elif len(username) > 120:
            row_errors.append("username too long (>120 chars)")

        if not ip_raw:
            row_errors.append("missing ip_address")
        else:
            try:
                ipaddress.ip_address(ip_raw)
            except ValueError:
                row_errors.append(f"invalid IP '{ip_raw}'")

        if not location:
            row_errors.append("missing location")
        elif len(location) > 120:
            row_errors.append("location too long (>120 chars)")

        ts_norm = ""
        if not ts_raw:
            row_errors.append("missing timestamp")
        else:
            try:
                ts_norm = detector.normalize_timestamp(ts_raw)
            except ValueError:
                row_errors.append(f"invalid timestamp '{ts_raw}'")

        status_norm = _normalize_status(status_raw)
        if not status_norm:
            row_errors.append(f"invalid status '{status_raw}' (use success/failed)")

        if not device:
            row_errors.append("missing device")
        elif len(device) > 200:
            row_errors.append("device too long (>200 chars)")

        label_ok, label_val = _normalize_label(label_raw)
        if not label_ok:
            row_errors.append(f"invalid label '{label_raw}' (use 0, 1, or blank)")

        if row_errors:
            if len(warnings) < 25:
                warnings.append(f"Row {line_num}: {', '.join(row_errors)}")
            continue

        parsed_events.append(
            {
                "event_uid": f"CSV-{uuid.uuid4().hex[:8].upper()}",
                "username": username,
                "ip_address": ip_raw,
                "location": location,
                "timestamp": ts_norm,
                "status": status_norm,
                "device": device,
                "is_anomaly_label": label_val,
                "source": "csv_upload",
                "attack_scenario": scenario_raw or ("csv_labeled_anomaly" if label_val == 1 else "normal" if label_val == 0 else None),
            }
        )

    if not parsed_events:
        detail_msg = "No valid login records could be imported from the CSV."
        if warnings:
            detail_msg += f" First issues: {' | '.join(warnings[:5])}"
        raise HTTPException(status_code=400, detail=detail_msg)

    return parsed_events, warnings


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------

@app.get("/api/health")
def api_health() -> dict[str, Any]:
    db_ok, event_count = database.check_health()
    return {
        "status": "online" if db_ok else "degraded",
        "service": "CyberSentinel",
        "subtitle": "Intelligent Login Anomaly Detection System",
        "problem_statement": "FOR04 – Cybercrime Log Anomaly Detector",
        "event": "HACKDAY 2.0",
        "engine": "Deterministic Explainable Rule-Based Scoring Engine",
        "ml_claimed": False,
        "version": "1.0.0",
        "anomaly_threshold": detector.ANOMALY_THRESHOLD,
        "database_connected": db_ok,
        "event_count": event_count,
    }


@app.get("/api/overview")
def api_overview() -> dict[str, Any]:
    return database.get_overview_stats(threshold=detector.ANOMALY_THRESHOLD)


@app.get("/api/events")
def api_events(
    search: str = Query(default=""),
    severity: str = Query(default="all"),
    status: str = Query(default="all"),
    source: str = Query(default="all"),
    anomalies_only: bool = Query(default=False),
    label_state: str = Query(default="all"),
    sort_by: str = Query(default="timestamp"),
    sort_dir: str = Query(default="desc"),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    data = database.query_events(
        search=search,
        severity=severity,
        status=status,
        source=source,
        anomalies_only=anomalies_only,
        label_state=label_state,
        sort_by=sort_by,
        sort_dir=sort_dir,
        limit=limit,
        offset=offset,
    )
    data["threshold"] = detector.ANOMALY_THRESHOLD
    return data


@app.get("/api/events/{event_id}")
def api_event_detail(event_id: int) -> dict[str, Any]:
    detail = database.get_event_detail(event_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Login event #{event_id} not found.")
    detail["threshold"] = detector.ANOMALY_THRESHOLD
    return detail


@app.get("/api/evaluation")
def api_evaluation() -> dict[str, Any]:
    return database.get_evaluation_metrics(threshold=detector.ANOMALY_THRESHOLD)


@app.post("/api/generate")
def api_generate(payload: GenerateRequest | None = None) -> dict[str, Any]:
    req = payload or GenerateRequest()
    if req.mode == "replace":
        database.reset_db()

    events = generator.generate_synthetic_logs(
        count=req.count,
        include_unlabeled=req.include_unlabeled,
    )
    inserted = database.insert_events(events)
    rescored = _rescore_all_events()
    overview = database.get_overview_stats(threshold=detector.ANOMALY_THRESHOLD)
    return {
        "message": f"Generated {inserted} synthetic login events ({req.mode} mode) and scored {rescored} total records.",
        "inserted": inserted,
        "mode": req.mode,
        "total_events": overview["total_events"],
        "detected_anomalies": overview["detected_anomalies"],
        "critical_events": overview["critical_events"],
        "unlabeled_events": overview["unlabeled_events"],
    }


@app.post("/api/upload")
async def api_upload(request: Request) -> dict[str, Any]:
    filename, raw_bytes, mode = await _extract_uploaded_csv(request)
    events, warnings = _parse_csv_events(filename, raw_bytes)

    if mode == "replace":
        database.reset_db()

    inserted = database.insert_events(events)
    rescored = _rescore_all_events()
    overview = database.get_overview_stats(threshold=detector.ANOMALY_THRESHOLD)

    return {
        "message": f"Uploaded '{Path(filename).name}': imported {inserted} valid login record(s)"
        + (f", skipped {len(warnings)} invalid row(s)." if warnings else "."),
        "filename": Path(filename).name,
        "mode": mode,
        "inserted": inserted,
        "skipped": len(warnings),
        "warnings": warnings,
        "rescored_total": rescored,
        "total_events": overview["total_events"],
        "detected_anomalies": overview["detected_anomalies"],
    }


@app.delete("/api/reset")
def api_reset() -> dict[str, Any]:
    deleted = database.reset_db()
    return {
        "message": f"Cleared {deleted} login event(s) from the database.",
        "deleted": deleted,
        "total_events": 0,
    }


@app.get("/api/sample-csv")
def api_sample_csv():
    if not SAMPLE_CSV_PATH.exists():
        raise HTTPException(status_code=404, detail="Sample CSV dataset not found.")
    return FileResponse(
        path=str(SAMPLE_CSV_PATH),
        media_type="text/csv",
        filename="cybersentinel_sample_logs.csv",
    )


# Serve static assets
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse(
            status_code=503,
            content={"detail": "Frontend static/index.html is missing."},
        )
    return FileResponse(str(index_path))