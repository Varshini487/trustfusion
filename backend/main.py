import csv
import io
import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from agents import analyze_log_content, analyze_network_csv, analyze_prompt
from auth import create_access_token, get_current_user, get_optional_user
from database import get_conn, hash_password, init_db, utc_now_iso, verify_password
from fusion_engine import run_trust_weighted_fusion
from pdf_reports import generate_trustfusion_pdf
from sample_datasets import SAMPLE_DIR, ensure_sample_datasets
from trust_manager import (
    AGENT_META,
    get_all_agent_trust,
    record_agent_evaluation,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_sample_datasets()
    yield


app = FastAPI(
    title="TrustFusion API",
    description="Dynamic Trust-Weighted Evidence Fusion for Multi-Agent Cybersecurity Risk Assessment",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------
class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=150)
    password: str = Field(min_length=6, max_length=128)
    organization: str = Field(default="TrustFusion Research Lab", max_length=120)


class LoginRequest(BaseModel):
    email: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    email: str
    token: str
    new_password: str = Field(min_length=6, max_length=128)


class ProfileUpdateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    organization: str = Field(min_length=2, max_length=120)


class PromptAnalyzeRequest(BaseModel):
    prompt: str


class TrustEvalRequest(BaseModel):
    agent_id: str
    predicted_label: int = Field(ge=0, le=1)
    actual_label: int = Field(ge=0, le=1)
    confidence: float = Field(ge=0.0, le=1.0)
    note: str = ""


class TrustScenarioRequest(BaseModel):
    agent_id: str
    scenario: str = Field(description="degrade | recover | spike_fp")


class FusionInputItem(BaseModel):
    agent_id: str
    threat_probability: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.05, le=1.0, default=0.85)
    label: str = "Threat Signal"
    evidence: str = ""


class FusionRunRequest(BaseModel):
    agent_inputs: List[FusionInputItem]


class EscalationUpdateRequest(BaseModel):
    escalation_status: str


class SettingsUpdateRequest(BaseModel):
    values: Dict[str, str]


# ---------------------------------------------------------------------------
# Health & Root
# ---------------------------------------------------------------------------
@app.get("/")
def root():
    return {
        "name": "TrustFusion API",
        "status": "online",
        "version": "1.0.0",
        "docs": "/docs",
    }


@app.get("/api/health")
def health():
    conn = get_conn()
    try:
        scans_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        events_count = conn.execute("SELECT COUNT(*) FROM threat_events").fetchone()[0]
        return {
            "status": "healthy",
            "database": "sqlite-connected",
            "scans": scans_count,
            "events": events_count,
            "timestamp": utc_now_iso(),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Authentication & User Profile
# ---------------------------------------------------------------------------
@app.post("/api/auth/register")
def register(payload: RegisterRequest):
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    conn = get_conn()
    try:
        exists = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        pw_hash, salt = hash_password(payload.password)
        cur = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, salt, role, organization, created_at)
            VALUES (?, ?, ?, ?, 'SOC Analyst', ?, ?)
            """,
            (payload.name.strip(), email, pw_hash, salt, payload.organization.strip(), utc_now_iso()),
        )
        conn.commit()
        user_id = cur.lastrowid
        token = create_access_token(user_id, email, payload.name.strip(), "SOC Analyst")
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": user_id,
                "name": payload.name.strip(),
                "email": email,
                "role": "SOC Analyst",
                "organization": payload.organization.strip(),
                "created_at": utc_now_iso(),
            },
        }
    finally:
        conn.close()


@app.post("/api/auth/login")
def login(payload: LoginRequest):
    email = payload.email.strip().lower()
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT id, name, email, password_hash, salt, role, organization, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"], row["salt"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        token = create_access_token(row["id"], row["email"], row["name"], row["role"])
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": row["id"],
                "name": row["name"],
                "email": row["email"],
                "role": row["role"],
                "organization": row["organization"],
                "created_at": row["created_at"],
            },
        }
    finally:
        conn.close()


@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest):
    email = payload.email.strip().lower()
    conn = get_conn()
    try:
        row = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if not row:
            return {
                "message": "If an account exists for that email, a reset token has been generated.",
                "dev_reset_token": None,
            }
        token = secrets.token_hex(4).upper()
        expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            "INSERT INTO password_reset_tokens (token, user_id, expires_at, used) VALUES (?, ?, ?, 0)",
            (token, row["id"], expires),
        )
        conn.commit()
        return {
            "message": "Reset code generated for local demo verification (expires in 30 minutes).",
            "dev_reset_token": token,
        }
    finally:
        conn.close()


@app.post("/api/auth/reset-password")
def reset_password(payload: ResetPasswordRequest):
    email = payload.email.strip().lower()
    conn = get_conn()
    try:
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if not user:
            raise HTTPException(status_code=400, detail="Invalid email or reset token.")
        tok = conn.execute(
            "SELECT token, expires_at, used FROM password_reset_tokens WHERE token = ? AND user_id = ?",
            (payload.token.strip().upper(), user["id"]),
        ).fetchone()
        if not tok or tok["used"] == 1:
            raise HTTPException(status_code=400, detail="Invalid or already-used reset token.")
        pw_hash, salt = hash_password(payload.new_password)
        conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?", (pw_hash, salt, user["id"]))
        conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE token = ?", (tok["token"],))
        conn.commit()
        return {"message": "Password updated successfully. You may now sign in."}
    finally:
        conn.close()


@app.get("/api/auth/me")
def get_me(user: Dict[str, Any] = Depends(get_current_user)):
    return user


@app.put("/api/auth/me")
def update_me(payload: ProfileUpdateRequest, user: Dict[str, Any] = Depends(get_current_user)):
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE users SET name = ?, organization = ? WHERE id = ?",
            (payload.name.strip(), payload.organization.strip(), user["id"]),
        )
        conn.commit()
        updated = conn.execute(
            "SELECT id, name, email, role, organization, created_at FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        return dict(updated)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Dashboard Overview & SOC Telemetry
# ---------------------------------------------------------------------------
@app.get("/api/dashboard/overview")
def dashboard_overview(vector: Optional[str] = Query(default=None)):
    conn = get_conn()
    try:
        trust_agents = get_all_agent_trust(conn)
        avg_trust = round(sum(a["trust_percent"] for a in trust_agents) / max(1, len(trust_agents)), 1)

        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        live_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE is_demo = 0").fetchone()[0]

        events_query = "SELECT * FROM threat_events"
        params: list[Any] = []
        if vector and vector.lower() != "all":
            events_query += " WHERE LOWER(vector) = LOWER(?)"
            params.append(vector)
        events_query += " ORDER BY id DESC"
        events = [dict(r) for r in conn.execute(events_query, params).fetchall()]

        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        vector_counts: Dict[str, int] = {
            "Malware": 0,
            "Phishing": 0,
            "Exploits": 0,
            "Unauthorized Access": 0,
            "Other": 0,
        }
        all_events = [dict(r) for r in conn.execute("SELECT severity, vector, is_demo FROM threat_events").fetchall()]
        for e in all_events:
            if e["severity"] in sev_counts:
                sev_counts[e["severity"]] += 1
            v = e["vector"] if e["vector"] in vector_counts else "Other"
            vector_counts[v] += 1

        total_events = len(all_events)
        attack_vectors = [
            {
                "name": k,
                "count": v,
                "percent": round((v / max(1, total_events)) * 100.0, 1),
            }
            for k, v in vector_counts.items()
        ]
        attack_vectors.sort(key=lambda x: x["percent"], reverse=True)

        # Latest fusion run
        f_row = conn.execute("SELECT * FROM fusion_runs ORDER BY id DESC LIMIT 1").fetchone()
        latest_fusion = None
        if f_row:
            latest_fusion = dict(f_row)
            latest_fusion["details"] = json.loads(latest_fusion["explanation_json"])

        overall_risk = latest_fusion["fused_risk_score"] if latest_fusion else 58.0
        overall_sev = latest_fusion["severity"] if latest_fusion else "Medium"

        # Assets summary
        assets = [dict(r) for r in conn.execute("SELECT * FROM monitored_assets").fetchall()]
        asset_summary = {}
        for atype in ("endpoint", "cloud", "network"):
            subset = [a for a in assets if a["asset_type"] == atype]
            protected = sum(1 for a in subset if a["status"] == "protected")
            at_risk = sum(1 for a in subset if a["status"] == "at_risk")
            asset_summary[atype] = {
                "total": len(subset),
                "protected": protected,
                "at_risk": at_risk,
                "status": "Attention" if at_risk > 0 else "Protected",
            }

        # Deterministic risk trend points combining trust & fusion snapshots
        scans_hist = [
            dict(r)
            for r in conn.execute(
                "SELECT source_name, risk_score, anomalous_count, confidence, is_demo, created_at FROM scans ORDER BY id ASC LIMIT 20"
            ).fetchall()
        ]
        trend = []
        base_points = [38, 44, 41, 52, 49, 61, 57, 68, 63, 72]
        for i, val in enumerate(base_points):
            trend.append({"slot": f"T-{len(base_points)-i}", "risk": val, "threats": max(2, val // 8), "is_demo": True})
        for idx, s in enumerate(scans_hist[-6:]):
            trend.append(
                {
                    "slot": f"S{idx+1}",
                    "risk": round(float(s["risk_score"]), 1),
                    "threats": int(s["anomalous_count"]),
                    "is_demo": bool(s["is_demo"]),
                }
            )

        # Compliance framework status (strictly labeled as Demo Assessment — not verified certification)
        compliance = [
            {"id": "iso27001", "name": "ISO 27001", "status": "Demo Assessment", "score": 82, "verified": False},
            {"id": "soc2", "name": "SOC 2", "status": "Demo Assessment", "score": 78, "verified": False},
            {"id": "gdpr", "name": "GDPR", "status": "Demo Assessment", "score": 86, "verified": False},
            {"id": "hipaa", "name": "HIPAA", "status": "Demo Assessment", "score": 74, "verified": False},
        ]

        return {
            "has_live_data": live_scans > 0,
            "data_mode": "Mixed (Live + Demo Baseline)" if live_scans > 0 else "Demonstration Data",
            "kpis": {
                "total_scans": total_scans,
                "live_scans": live_scans,
                "detected_threats": total_events,
                "critical_alerts": sev_counts["Critical"],
                "avg_trust_score": avg_trust,
                "overall_risk_score": overall_risk,
                "overall_severity": overall_sev,
            },
            "severity_distribution": [
                {"name": "Critical", "value": sev_counts["Critical"], "color": "#ef4444"},
                {"name": "High", "value": sev_counts["High"], "color": "#f97316"},
                {"name": "Medium", "value": sev_counts["Medium"], "color": "#eab308"},
                {"name": "Low", "value": sev_counts["Low"], "color": "#22c55e"},
            ],
            "attack_vectors": attack_vectors,
            "recent_events": events[:20],
            "map_points": [
                {
                    "id": e["id"],
                    "title": e["title"],
                    "severity": e["severity"],
                    "vector": e["vector"],
                    "source": e["source"],
                    "region": e["region"],
                    "lat": e["lat"],
                    "lon": e["lon"],
                    "mitre_id": e["mitre_id"],
                    "is_demo": bool(e["is_demo"]),
                }
                for e in events
            ],
            "agents": [
                {
                    "agent_id": a["agent_id"],
                    "name": a["name"],
                    "short_name": a["short_name"],
                    "trust_percent": a["trust_percent"],
                    "accuracy": a["accuracy"],
                    "status": a["status"],
                    "trend": a["trend"],
                    "sample_count": a["sample_count"],
                }
                for a in trust_agents
            ],
            "assets": asset_summary,
            "risk_trend": trend,
            "latest_fusion": latest_fusion,
            "compliance": compliance,
            "timestamp": utc_now_iso(),
        }
    finally:
        conn.close()


@app.get("/api/assets")
def list_assets(asset_type: Optional[str] = Query(default=None)):
    conn = get_conn()
    try:
        if asset_type:
            rows = conn.execute(
                "SELECT * FROM monitored_assets WHERE LOWER(asset_type) = LOWER(?) ORDER BY risk_score DESC",
                (asset_type,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM monitored_assets ORDER BY risk_score DESC").fetchall()
        return {"assets": [dict(r) for r in rows], "is_demo": True}
    finally:
        conn.close()


@app.get("/api/threats")
def list_threats(severity: Optional[str] = None, search: Optional[str] = None):
    conn = get_conn()
    try:
        q = "SELECT * FROM threat_events WHERE 1=1"
        params: list[Any] = []
        if severity and severity.lower() != "all":
            q += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)
        if search:
            q += " AND (LOWER(title) LIKE ? OR LOWER(source) LIKE ? OR LOWER(mitre_id) LIKE ?)"
            like = f"%{search.lower()}%"
            params.extend([like, like, like])
        q += " ORDER BY id DESC"
        rows = [dict(r) for r in conn.execute(q, params).fetchall()]
        return {"threats": rows}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Agent 1: Network Detection Agent
# ---------------------------------------------------------------------------
def _persist_network_result(result: Dict[str, Any], is_demo: int, user_email: str) -> Dict[str, Any]:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO scans
            (agent_id, source_name, scan_type, total_records, anomalous_count,
             confidence, risk_score, severity, is_demo, summary_json, created_by, created_at)
            VALUES (?, ?, 'Network Flow CSV', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "network_agent",
                result["filename"],
                result["total_records"],
                result["anomalous_count"],
                round(result["avg_confidence"] / 100.0, 4),
                result["risk_score"],
                result["severity"],
                is_demo,
                json.dumps(
                    {
                        "class_distribution": result["class_distribution"],
                        "feature_importance": result["feature_importance"],
                        "threat_probability": result["threat_probability"],
                    }
                ),
                user_email,
                utc_now_iso(),
            ),
        )
        scan_id = cur.lastrowid
        # Add top 3 anomalies to threat feed
        for anom in result["top_anomalies"][:3]:
            vec = "Malware" if "Exfil" in anom["classification"] else "Unauthorized Access" if "Brute" in anom["classification"] else "Exploits"
            conn.execute(
                """
                INSERT INTO threat_events
                (scan_id, severity, title, vector, source, target, region, lat, lon, mitre_id, status, confidence, is_demo, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'North America', 37.77, -122.42, ?, 'Needs Review', ?, ?, ?)
                """,
                (
                    scan_id,
                    anom["severity"],
                    f"{anom['classification']} ({result['filename']})",
                    vec,
                    anom["src_ip"],
                    anom["dst_ip"],
                    "T1498" if "DDoS" in anom["classification"] else "T1046",
                    round(anom["confidence"] / 100.0, 2),
                    is_demo,
                    utc_now_iso(),
                ),
            )
        conn.commit()
        result["scan_id"] = scan_id
        result["is_demo"] = bool(is_demo)
        return result
    finally:
        conn.close()


@app.post("/api/agents/network/analyze")
async def analyze_network_upload(
    file: UploadFile = File(...),
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files are supported for Network Detection.")
    data = await file.read()
    try:
        result = analyze_network_csv(data, file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _persist_network_result(result, is_demo=0, user_email=user["email"] if user else "analyst-session")


@app.post("/api/agents/network/sample")
def analyze_network_sample(user: Optional[Dict[str, Any]] = Depends(get_optional_user)):
    ensure_sample_datasets()
    sample_file = SAMPLE_DIR / "sample_cicids2017_flows.csv"
    result = analyze_network_csv(sample_file.read_bytes(), sample_file.name)
    return _persist_network_result(result, is_demo=1, user_email=user["email"] if user else "demo-sample")


# ---------------------------------------------------------------------------
# Agent 2: Log Analysis Agent
# ---------------------------------------------------------------------------
def _persist_log_result(result: Dict[str, Any], is_demo: int, user_email: str) -> Dict[str, Any]:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO scans
            (agent_id, source_name, scan_type, total_records, anomalous_count,
             confidence, risk_score, severity, is_demo, summary_json, created_by, created_at)
            VALUES (?, ?, 'System Log File', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "log_agent",
                result["filename"],
                result["total_records"],
                result["anomalous_count"],
                round(result["avg_confidence"] / 100.0, 4),
                result["risk_score"],
                result["severity"],
                is_demo,
                json.dumps(
                    {
                        "pattern_distribution": result["pattern_distribution"],
                        "threat_probability": result["threat_probability"],
                    }
                ),
                user_email,
                utc_now_iso(),
            ),
        )
        scan_id = cur.lastrowid
        for ev in result["suspicious_events"][:3]:
            conn.execute(
                """
                INSERT INTO threat_events
                (scan_id, severity, title, vector, source, target, region, lat, lon, mitre_id, status, confidence, is_demo, created_at)
                VALUES (?, ?, ?, ?, ?, 'Log-Cluster-01', 'Europe', 50.1, 8.6, 'T1078', 'Needs Review', ?, ?, ?)
                """,
                (
                    scan_id,
                    ev["severity"],
                    f"{ev['pattern']} ({result['filename']})",
                    "Unauthorized Access" if "Auth" in ev["pattern"] or "Privilege" in ev["pattern"] else "Exploits",
                    ev["source_ip"],
                    round(ev["confidence"] / 100.0, 2),
                    is_demo,
                    utc_now_iso(),
                ),
            )
        conn.commit()
        result["scan_id"] = scan_id
        result["is_demo"] = bool(is_demo)
        return result
    finally:
        conn.close()


@app.post("/api/agents/logs/analyze")
async def analyze_logs_upload(
    file: UploadFile = File(...),
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
):
    allowed = (".log", ".txt", ".csv", ".json")
    if not file.filename or not file.filename.lower().endswith(allowed):
        raise HTTPException(status_code=400, detail="Upload a .log, .txt, .csv, or .json log file.")
    data = await file.read()
    try:
        text = data.decode("utf-8", errors="replace")
        result = analyze_log_content(text, file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _persist_log_result(result, is_demo=0, user_email=user["email"] if user else "analyst-session")


@app.post("/api/agents/logs/sample")
def analyze_logs_sample(user: Optional[Dict[str, Any]] = Depends(get_optional_user)):
    ensure_sample_datasets()
    sample_file = SAMPLE_DIR / "sample_security_logs.log"
    result = analyze_log_content(sample_file.read_text(encoding="utf-8"), sample_file.name)
    return _persist_log_result(result, is_demo=1, user_email=user["email"] if user else "demo-sample")


# ---------------------------------------------------------------------------
# Agent 3: Prompt Injection Detection Agent
# ---------------------------------------------------------------------------
@app.post("/api/agents/prompt/analyze")
def analyze_prompt_endpoint(
    payload: PromptAnalyzeRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
):
    try:
        result = analyze_prompt(payload.prompt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO scans
            (agent_id, source_name, scan_type, total_records, anomalous_count,
             confidence, risk_score, severity, is_demo, summary_json, created_by, created_at)
            VALUES ('prompt_agent', ?, 'Prompt Inspection', 1, ?, ?, ?, ?, 0, ?, ?, ?)
            """,
            (
                result["prompt_preview"][:40] + ("..." if len(result["prompt_preview"]) > 40 else ""),
                1 if result["classification"] != "Safe" else 0,
                round(result["confidence"] / 100.0, 4),
                result["risk_score"],
                result["severity"],
                json.dumps(
                    {
                        "classification": result["classification"],
                        "threat_probability": result["threat_probability"],
                        "signals": [s["category"] for s in result["triggered_signals"]],
                    }
                ),
                user["email"] if user else "analyst-session",
                utc_now_iso(),
            ),
        )
        scan_id = cur.lastrowid
        if result["classification"] != "Safe":
            conn.execute(
                """
                INSERT INTO threat_events
                (scan_id, severity, title, vector, source, target, region, lat, lon, mitre_id, status, confidence, is_demo, created_at)
                VALUES (?, ?, ?, 'Exploits', 'LLM-Prompt-Input', 'AI-Gateway', 'Asia', 35.6, 139.7, 'AML.T0051', 'Flagged', ?, 0, ?)
                """,
                (
                    scan_id,
                    result["severity"],
                    f"Prompt Injection ({result['classification']})",
                    round(result["confidence"] / 100.0, 2),
                    utc_now_iso(),
                ),
            )
        conn.commit()
        result["scan_id"] = scan_id
        result["is_demo"] = False
        return result
    finally:
        conn.close()


@app.get("/api/agents/prompt/samples")
def get_prompt_samples():
    ensure_sample_datasets()
    sample_file = SAMPLE_DIR / "sample_prompts.json"
    return {"samples": json.loads(sample_file.read_text(encoding="utf-8"))}


# ---------------------------------------------------------------------------
# Agent 4: Cyber Threat Intelligence (CTI) Agent
# ---------------------------------------------------------------------------
@app.get("/api/agents/cti/entries")
def list_cti_entries(
    query: Optional[str] = None,
    severity: Optional[str] = None,
    tactic: Optional[str] = None,
):
    conn = get_conn()
    try:
        sql = "SELECT * FROM cti_entries WHERE 1=1"
        params: list[Any] = []
        if query:
            like = f"%{query.lower()}%"
            sql += " AND (LOWER(cve_id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(keywords) LIKE ? OR LOWER(mitre_technique) LIKE ? OR LOWER(description) LIKE ?)"
            params.extend([like, like, like, like, like])
        if severity and severity.lower() != "all":
            sql += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)
        if tactic and tactic.lower() != "all":
            sql += " AND LOWER(mitre_tactic) = LOWER(?)"
            params.append(tactic)
        sql += " ORDER BY cvss_score DESC"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        tactics = [
            r[0]
            for r in conn.execute("SELECT DISTINCT mitre_tactic FROM cti_entries ORDER BY mitre_tactic").fetchall()
        ]
        return {
            "entries": rows,
            "tactics": tactics,
            "source_note": "Curated local MITRE ATT&CK & NVD CVSS snapshot (demo/offline-safe).",
        }
    finally:
        conn.close()


@app.post("/api/agents/cti/enrich")
def enrich_cti(payload: PromptAnalyzeRequest):
    query = payload.prompt.strip().lower()
    if not query:
        raise HTTPException(status_code=400, detail="Enter an indicator, attack type, CVE, or log snippet to enrich.")
    conn = get_conn()
    try:
        all_rows = [dict(r) for r in conn.execute("SELECT * FROM cti_entries").fetchall()]
        tokens = set(query.replace(",", " ").replace("-", " ").split())
        matches = []
        for row in all_rows:
            kw_set = set(row["keywords"].lower().replace(",", " ").split())
            text_blob = f"{row['cve_id']} {row['title']} {row['description']} {row['mitre_technique']} {row['mitre_tactic']}".lower()
            score = sum(2 for t in tokens if len(t) >= 2 and t in kw_set) + sum(
                1 for t in tokens if len(t) >= 3 and t in text_blob
            )
            if score > 0:
                matches.append({**row, "match_score": score})
        matches.sort(key=lambda x: (x["match_score"], x["cvss_score"]), reverse=True)
        return {
            "query": payload.prompt,
            "match_count": len(matches),
            "matches": matches[:6],
            "source": "Local MITRE ATT&CK & NVD Curated Snapshot",
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Dynamic Trust Manager (Core Research Contribution)
# ---------------------------------------------------------------------------
@app.get("/api/trust/agents")
def get_trust_overview():
    conn = get_conn()
    try:
        agents = get_all_agent_trust(conn)
        avg_trust = round(sum(a["trust_percent"] for a in agents) / max(1, len(agents)), 1)
        return {
            "formula": "T_i = 0.35·Accuracy_EW + 0.25·(1 - Brier) + 0.20·Consistency + 0.20·(1 - FPR)",
            "avg_trust_percent": avg_trust,
            "agents": agents,
        }
    finally:
        conn.close()


@app.post("/api/trust/evaluate")
def submit_trust_evaluation(payload: TrustEvalRequest):
    if payload.agent_id not in AGENT_META:
        raise HTTPException(status_code=400, detail=f"Unknown agent_id: {payload.agent_id}")
    conn = get_conn()
    try:
        updated = record_agent_evaluation(
            conn=conn,
            agent_id=payload.agent_id,
            predicted_label=payload.predicted_label,
            actual_label=payload.actual_label,
            confidence=payload.confidence,
            note=payload.note or "Manual ground-truth evaluation",
            created_at=utc_now_iso(),
            is_demo=0,
        )
        return {"agent_id": payload.agent_id, "updated_metrics": updated}
    finally:
        conn.close()


@app.post("/api/trust/scenario")
def run_trust_scenario(payload: TrustScenarioRequest):
    """
    Append realistic deterministic labeled evaluation outcomes to demonstrate
    Trust Degradation & Recovery curves from real SQLite evaluation math.
    """
    if payload.agent_id not in AGENT_META:
        raise HTTPException(status_code=400, detail="Unknown agent_id")
    scenarios = {
        "degrade": [
            (1, 0, 0.89, "Degradation scenario: high-conf false positive"),
            (0, 1, 0.84, "Degradation scenario: missed attack (FN)"),
            (1, 0, 0.91, "Degradation scenario: miscalibrated false alarm"),
        ],
        "spike_fp": [
            (1, 0, 0.78, "FP spike: benign burst flagged"),
            (1, 0, 0.82, "FP spike: maintenance traffic flagged"),
        ],
        "recover": [
            (1, 1, 0.91, "Recovery scenario: calibrated true positive"),
            (0, 0, 0.92, "Recovery scenario: calibrated true negative"),
            (1, 1, 0.94, "Recovery scenario: accurate high-conf alert"),
        ],
    }
    if payload.scenario not in scenarios:
        raise HTTPException(status_code=400, detail="Scenario must be degrade, spike_fp, or recover.")
    conn = get_conn()
    try:
        latest = None
        for pred, actual, conf, note in scenarios[payload.scenario]:
            latest = record_agent_evaluation(
                conn=conn,
                agent_id=payload.agent_id,
                predicted_label=pred,
                actual_label=actual,
                confidence=conf,
                note=note,
                created_at=utc_now_iso(),
                is_demo=0,
            )
        return {
            "agent_id": payload.agent_id,
            "scenario": payload.scenario,
            "events_added": len(scenarios[payload.scenario]),
            "updated_metrics": latest,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Evidence Fusion Engine & Risk Assessment
# ---------------------------------------------------------------------------
@app.get("/api/fusion/latest-inputs")
def get_latest_fusion_inputs():
    """Return latest scan output per agent to pre-populate Evidence Fusion."""
    conn = get_conn()
    try:
        trust_map = {a["agent_id"]: a["trust_percent"] for a in get_all_agent_trust(conn)}
        items = []
        for agent_id, meta in AGENT_META.items():
            row = conn.execute(
                "SELECT * FROM scans WHERE agent_id = ? ORDER BY id DESC LIMIT 1",
                (agent_id,),
            ).fetchone()
            if row:
                summ = json.loads(row["summary_json"])
                prob = float(summ.get("threat_probability", row["risk_score"] / 100.0))
                items.append(
                    {
                        "agent_id": agent_id,
                        "agent_name": meta["name"],
                        "trust_percent": trust_map.get(agent_id, 50.0),
                        "threat_probability": round(prob, 2),
                        "confidence": round(float(row["confidence"]), 2),
                        "label": summ.get("top_threat") or summ.get("classification") or row["severity"],
                        "evidence": f"From scan '{row['source_name']}' ({row['anomalous_count']}/{row['total_records']} flagged)",
                        "is_demo": bool(row["is_demo"]),
                    }
                )
            else:
                items.append(
                    {
                        "agent_id": agent_id,
                        "agent_name": meta["name"],
                        "trust_percent": trust_map.get(agent_id, 50.0),
                        "threat_probability": 0.45,
                        "confidence": 0.80,
                        "label": "No scan yet",
                        "evidence": "Default baseline awaiting agent scan",
                        "is_demo": True,
                    }
                )
        return {"inputs": items}
    finally:
        conn.close()


@app.post("/api/fusion/run")
def execute_fusion(
    payload: FusionRunRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
):
    conn = get_conn()
    try:
        trust_map = {a["agent_id"]: a["trust_score"] for a in get_all_agent_trust(conn)}
        result = run_trust_weighted_fusion(
            [item.model_dump() for item in payload.agent_inputs],
            trust_map,
        )
        cur = conn.execute(
            """
            INSERT INTO fusion_runs
            (inputs_json, weights_json, conflict_score, uncertainty, belief_threat,
             plausibility_threat, fused_risk_score, severity, verification_status,
             escalation_status, explanation_json, is_demo, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending Analyst Review', ?, 0, ?, ?)
            """,
            (
                json.dumps(result["agent_inputs"]),
                json.dumps(result["agent_contributions"]),
                result["conflict_score"],
                result["uncertainty"],
                result["belief_threat"],
                result["plausibility_threat"],
                result["fused_risk_score"],
                result["severity"],
                result["verification_status"],
                json.dumps(result),
                user["email"] if user else "analyst-session",
                utc_now_iso(),
            ),
        )
        conn.commit()
        result["id"] = cur.lastrowid
        result["escalation_status"] = "Pending Analyst Review"
        result["is_demo"] = False
        result["created_at"] = utc_now_iso()
        return result
    finally:
        conn.close()


@app.get("/api/fusion/history")
def list_fusion_history(limit: int = 15):
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM fusion_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d["explanation_json"])
            out.append(d)
        return {"runs": out}
    finally:
        conn.close()


@app.patch("/api/fusion/{run_id}/escalation")
def update_escalation(run_id: int, payload: EscalationUpdateRequest):
    allowed = {"Pending Analyst Review", "Investigating", "Escalated to IR", "Mitigated", "False Positive Closed"}
    if payload.escalation_status not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {sorted(allowed)}")
    conn = get_conn()
    try:
        cur = conn.execute(
            "UPDATE fusion_runs SET escalation_status = ? WHERE id = ?",
            (payload.escalation_status, run_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Fusion run not found.")
        return {"id": run_id, "escalation_status": payload.escalation_status}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Reports, Analytics & Export (CSV / PDF)
# ---------------------------------------------------------------------------
@app.get("/api/reports/summary")
def reports_summary():
    conn = get_conn()
    try:
        scans = [dict(r) for r in conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 50").fetchall()]
        for s in scans:
            s["summary"] = json.loads(s["summary_json"])
        threats = [dict(r) for r in conn.execute("SELECT * FROM threat_events ORDER BY id DESC LIMIT 50").fetchall()]
        trust = get_all_agent_trust(conn)
        fusion_rows = [dict(r) for r in conn.execute("SELECT * FROM fusion_runs ORDER BY id DESC LIMIT 20").fetchall()]
        for f in fusion_rows:
            f["details"] = json.loads(f["explanation_json"])
        return {
            "scans": scans,
            "threats": threats,
            "trust_agents": trust,
            "fusion_runs": fusion_rows,
        }
    finally:
        conn.close()


@app.get("/api/reports/export/csv")
def export_csv(report_type: str = Query(default="scans")):
    conn = get_conn()
    try:
        buf = io.StringIO()
        writer = csv.writer(buf)
        if report_type == "trust":
            writer.writerow(["Agent", "Trust %", "Accuracy %", "Calibration %", "Consistency %", "FPR %", "Brier Score", "Samples", "Status"])
            for a in get_all_agent_trust(conn):
                writer.writerow([a["name"], a["trust_percent"], a["accuracy"], a["calibration"], a["consistency"], a["fpr"], a["brier_score"], a["sample_count"], a["status"]])
        elif report_type == "threats":
            writer.writerow(["ID", "Timestamp", "Severity", "Title", "Vector", "Source", "Target", "MITRE", "Status", "Confidence", "Mode"])
            for r in conn.execute("SELECT * FROM threat_events ORDER BY id DESC").fetchall():
                writer.writerow([r["id"], r["created_at"], r["severity"], r["title"], r["vector"], r["source"], r["target"], r["mitre_id"], r["status"], r["confidence"], "Demo" if r["is_demo"] else "Live"])
        else:
            writer.writerow(["ID", "Timestamp", "Agent", "Source", "Type", "Records", "Anomalies", "Confidence", "Risk Score", "Severity", "Mode"])
            for r in conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall():
                writer.writerow([r["id"], r["created_at"], r["agent_id"], r["source_name"], r["scan_type"], r["total_records"], r["anomalous_count"], r["confidence"], r["risk_score"], r["severity"], "Demo" if r["is_demo"] else "Live"])

        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=trustfusion_{report_type}_report.csv"},
        )
    finally:
        conn.close()


@app.get("/api/reports/export/pdf")
def export_pdf(title: str = Query(default="Security Risk & Trust Assessment Report")):
    conn = get_conn()
    try:
        trust = get_all_agent_trust(conn)
        avg_trust = round(sum(a["trust_percent"] for a in trust) / max(1, len(trust)), 1)
        f_row = conn.execute("SELECT explanation_json FROM fusion_runs ORDER BY id DESC LIMIT 1").fetchone()
        latest_fusion = json.loads(f_row[0]) if f_row else None
        scans = [dict(r) for r in conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 15").fetchall()]
        events = [dict(r) for r in conn.execute("SELECT severity FROM threat_events").fetchall()]
        summary = {
            "total": len(events),
            "critical": sum(1 for e in events if e["severity"] == "Critical"),
            "high": sum(1 for e in events if e["severity"] == "High"),
            "medium": sum(1 for e in events if e["severity"] == "Medium"),
            "low": sum(1 for e in events if e["severity"] == "Low"),
            "avg_trust": avg_trust,
        }
        pdf_bytes = generate_trustfusion_pdf(title, trust, latest_fusion, scans, summary)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=trustfusion_security_report.pdf"},
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@app.get("/api/settings")
def get_settings():
    conn = get_conn()
    try:
        rows = conn.execute("SELECT key, value, updated_at FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}
    finally:
        conn.close()


@app.put("/api/settings")
def update_settings(payload: SettingsUpdateRequest):
    conn = get_conn()
    try:
        for k, v in payload.values.items():
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (str(k), str(v), utc_now_iso()),
            )
        conn.commit()
        return {"message": "Settings saved.", "values": payload.values}
    finally:
        conn.close()
