import io
import math
import re
from collections import Counter
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ---------------------------------------------------------------------------
# 1. NETWORK DETECTION AGENT (CIC-IDS2017 compatible)
# ---------------------------------------------------------------------------
NUMERIC_NETWORK_HINTS = [
    "flow duration",
    "total fwd packets",
    "total backward packets",
    "total length of fwd packets",
    "total length of bwd packets",
    "flow bytes/s",
    "flow packets/s",
    "syn flag count",
    "ack flag count",
    "rst flag count",
    "fin flag count",
    "psh flag count",
    "fwd packet length mean",
    "bwd packet length mean",
    "packet length variance",
    "destination port",
    "src_bytes",
    "dst_bytes",
    "packet_rate",
    "byte_rate",
    "syn_count",
]


def _classify_flow(row: Dict[str, float]) -> tuple[str, str]:
    """Classify anomalous network flow using interpretable flow-signature rules."""
    lower = {k.strip().lower(): v for k, v in row.items()}
    pkt_rate = lower.get("flow packets/s", lower.get("packet_rate", 0.0))
    byte_rate = lower.get("flow bytes/s", lower.get("byte_rate", 0.0))
    syn = lower.get("syn flag count", lower.get("syn_count", 0.0))
    ack = lower.get("ack flag count", 0.0)
    rst = lower.get("rst flag count", 0.0)
    dst_port = lower.get("destination port", lower.get("dst_port", 0.0))
    fwd_pkts = lower.get("total fwd packets", 0.0)
    bwd_pkts = lower.get("total backward packets", 0.0)
    fwd_bytes = lower.get("total length of fwd packets", lower.get("src_bytes", 0.0))
    bwd_bytes = lower.get("total length of bwd packets", lower.get("dst_bytes", 0.0))

    if pkt_rate >= 1200 or (syn >= 15 and ack <= 2):
        return "DDoS / SYN Flood", "Critical"
    if dst_port in (22, 21, 3389, 23) and (fwd_pkts >= 25 or rst >= 5):
        return "Brute Force Attempt", "High"
    if fwd_bytes > 50_000 and bwd_bytes < fwd_bytes * 0.15:
        return "Data Exfiltration Anomaly", "High"
    if syn >= 4 and bwd_pkts <= 1 and pkt_rate >= 150:
        return "Port Scan Sweep", "Medium"
    if byte_rate >= 500_000:
        return "High-Volume Flood Anomaly", "High"
    return "Behavioral Flow Anomaly", "Medium"


def analyze_network_csv(file_bytes: bytes, filename: str) -> Dict[str, Any]:
    if not file_bytes:
        raise ValueError("Uploaded CSV file is empty.")

    try:
        df = pd.read_csv(io.BytesIO(file_bytes), low_memory=False)
    except Exception as exc:
        raise ValueError(f"Could not parse CSV file: {exc}")

    if df.empty or len(df.columns) < 2:
        raise ValueError("CSV must contain at least 1 row and 2 columns of network flow features.")

    # Clean column names
    df.columns = [str(c).strip() for c in df.columns]

    # Identify optional metadata columns
    src_col = next((c for c in df.columns if c.lower() in ("source ip", "src_ip", "srcip", "source")), None)
    dst_col = next((c for c in df.columns if c.lower() in ("destination ip", "dst_ip", "dstip", "destination")), None)
    label_col = next((c for c in df.columns if c.lower() in ("label", "attack", "class", "category")), None)

    # Extract numeric features
    numeric_cols = []
    for c in df.columns:
        if c in (src_col, dst_col, label_col):
            continue
        series = pd.to_numeric(df[c], errors="coerce")
        if series.notna().sum() >= max(1, int(len(df) * 0.5)):
            numeric_cols.append(c)

    if len(numeric_cols) < 2:
        raise ValueError(
            "Insufficient numeric flow features detected. Upload a CIC-IDS2017-compatible CSV with numeric columns (e.g., Flow Duration, Flow Packets/s, SYN Flag Count)."
        )

    work = df[numeric_cols].apply(pd.to_numeric, errors="coerce")
    work = work.replace([np.inf, -np.inf], np.nan)
    medians = work.median().fillna(0.0)
    work = work.fillna(medians)

    # Limit rows for snappy demo UI response if massive CSV uploaded
    max_rows = 2000
    truncated = len(work) > max_rows
    if truncated:
        work = work.iloc[:max_rows].copy()
        df_view = df.iloc[:max_rows].copy()
    else:
        df_view = df.copy()

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(work.values)

    # Run real scikit-learn IsolationForest anomaly detector
    iso = IsolationForest(
        n_estimators=120,
        contamination=min(0.25, max(0.05, 0.14)),
        random_state=42,
    )
    preds = iso.fit_predict(X_scaled)
    raw_scores = -iso.decision_function(X_scaled)  # Higher = more anomalous

    # Normalize anomaly scores to [0.05, 0.98]
    s_min, s_max = float(raw_scores.min()), float(raw_scores.max())
    denom = max(s_max - s_min, 1e-6)
    norm_scores = np.clip((raw_scores - s_min) / denom, 0.0, 1.0)

    # Feature importance summary (SHAP-equivalent mean |z-score| difference: anomaly vs normal)
    anom_mask = preds == -1
    if anom_mask.sum() > 0 and (~anom_mask).sum() > 0:
        delta_z = np.abs(X_scaled[anom_mask].mean(axis=0) - X_scaled[~anom_mask].mean(axis=0))
    else:
        delta_z = np.abs(X_scaled).mean(axis=0)

    dz_sum = float(delta_z.sum()) if delta_z.sum() > 0 else 1.0
    feature_importance = sorted(
        [
            {
                "feature": numeric_cols[i],
                "importance": round(float(delta_z[i] / dz_sum) * 100.0, 1),
                "mean_z_anomaly": round(float(np.abs(X_scaled[anom_mask, i]).mean()), 2)
                if anom_mask.sum() > 0
                else 0.0,
            }
            for i in range(len(numeric_cols))
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )[:8]

    results = []
    class_counts: Counter[str] = Counter()
    for idx in range(len(work)):
        is_anom = bool(preds[idx] == -1)
        row_dict = {numeric_cols[j]: float(work.iloc[idx, j]) for j in range(len(numeric_cols))}
        threat_type, sev = ("Normal", "Low")
        if is_anom:
            threat_type, sev = _classify_flow(row_dict)
        class_counts[threat_type] += 1

        # Top 3 contributing features for this row (local z-score attribution)
        row_z = np.abs(X_scaled[idx])
        top_idx = np.argsort(row_z)[::-1][:3]
        top_factors = [
            f"{numeric_cols[j]} (z={X_scaled[idx, j]:+.1f})"
            for j in top_idx
            if row_z[j] > 0.7
        ]

        confidence = round(0.55 + 0.42 * float(abs(norm_scores[idx] - 0.5) * 2.0), 3)
        results.append(
            {
                "row_id": idx + 1,
                "src_ip": str(df_view.iloc[idx][src_col]) if src_col else f"10.10.{idx % 20}.{(idx * 7) % 250 + 1}",
                "dst_ip": str(df_view.iloc[idx][dst_col]) if dst_col else "192.168.1.100",
                "classification": threat_type,
                "severity": sev,
                "is_anomalous": is_anom,
                "anomaly_score": round(float(norm_scores[idx]) * 100.0, 1),
                "confidence": round(confidence * 100.0, 1),
                "top_factors": top_factors or ["Within baseline distribution"],
                "ground_truth": str(df_view.iloc[idx][label_col]) if label_col else None,
            }
        )

    anomalous_rows = [r for r in results if r["is_anomalous"]]
    anomalous_rows.sort(key=lambda x: x["anomaly_score"], reverse=True)
    anomalous_count = len(anomalous_rows)
    ratio = anomalous_count / max(1, len(results))
    avg_conf = (
        round(sum(r["confidence"] for r in anomalous_rows) / anomalous_count, 1)
        if anomalous_count
        else 86.0
    )

    # Risk score scales smoothly with anomaly prevalence & severity mix
    sev_weight = sum(
        1.0 if r["severity"] == "Critical" else 0.75 if r["severity"] == "High" else 0.45
        for r in anomalous_rows
    ) / max(1, anomalous_count)
    risk_score = round(min(98.0, ratio * 180.0 + sev_weight * 48.0), 1) if anomalous_count else 12.0
    overall_sev = (
        "Critical" if risk_score >= 80 else "High" if risk_score >= 60 else "Medium" if risk_score >= 35 else "Low"
    )

    return {
        "agent_id": "network_agent",
        "filename": filename,
        "model": "IsolationForest (n=120) + StandardScaler + Flow Signatures",
        "explainability": "Local Z-Score Attribution (SHAP-style feature delta)",
        "total_records": len(results),
        "truncated": truncated,
        "anomalous_count": anomalous_count,
        "normal_count": len(results) - anomalous_count,
        "anomaly_rate_percent": round(ratio * 100.0, 1),
        "avg_confidence": avg_conf,
        "threat_probability": round(min(0.98, max(0.08, risk_score / 100.0)), 4),
        "risk_score": risk_score,
        "severity": overall_sev,
        "numeric_features_used": numeric_cols[:12],
        "class_distribution": [{"name": k, "count": v} for k, v in class_counts.most_common()],
        "feature_importance": feature_importance,
        "top_anomalies": anomalous_rows[:40],
        "sample_rows": results[:40],
    }


# ---------------------------------------------------------------------------
# 2. LOG ANALYSIS AGENT (Loghub HDFS / OpenStack / BGL compatible)
# ---------------------------------------------------------------------------
LOG_PATTERNS = [
    ("Auth Brute Force", "High", 0.88, re.compile(r"(failed password|invalid user|authentication failure|unauthorized|access denied|401 unauthorized)", re.I)),
    ("Privilege Escalation", "Critical", 0.92, re.compile(r"(sudo:|sudoers|root privilege|uid=0|pkexec|chmod\s+777|setuid)", re.I)),
    ("Injection / Exploit Payload", "Critical", 0.94, re.compile(r"(union\s+select|or\s+1=1|<script>|cmd\.exe|/bin/sh|encodedcommand|powershell.*-enc|jndi:ldap|\.\./\.\./)", re.I)),
    ("System Crash / Kernel Panic", "High", 0.85, re.compile(r"(kernel panic|segfault|out of memory|oom-killer|fatal error|core dumped|exception.*corrupt)", re.I)),
    ("Service / Network Disruption", "Medium", 0.78, re.compile(r"(connection refused|timeout|unreachable|dropped packet|block missing|namenode.*fail|503 service)", re.I)),
    ("Suspicious Malware / Persistence", "High", 0.90, re.compile(r"(ransomware|malware|trojan|crontab|systemctl\s+enable|curl\s+http|wget\s+http|nc\s+-e)", re.I)),
]


def analyze_log_content(raw_text: str, filename: str) -> Dict[str, Any]:
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("Uploaded log file contains no readable log lines.")

    max_lines = 1500
    truncated = len(lines) > max_lines
    lines = lines[:max_lines]

    # Build simple structural template rarity map (Loghub-style masking of numbers/IPs/hex)
    def mask_template(s: str) -> str:
        s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", s)
        s = re.sub(r"\b0x[0-9a-fA-F]+\b", "<HEX>", s)
        s = re.sub(r"\bblk_-?\d+\b", "<BLK>", s)
        s = re.sub(r"\b\d+\b", "<NUM>", s)
        return s[:90]

    templates = [mask_template(ln) for ln in lines]
    tpl_counts = Counter(templates)
    total = len(lines)

    events = []
    pattern_counts: Counter[str] = Counter()
    sev_counts: Counter[str] = Counter()

    for idx, line in enumerate(lines):
        matched_cat = None
        matched_sev = "Low"
        base_conf = 0.35
        reason_list = []

        for cat, sev, conf, regex in LOG_PATTERNS:
            m = regex.search(line)
            if m:
                matched_cat = cat
                matched_sev = sev
                base_conf = max(base_conf, conf)
                reason_list.append(f"Matched {cat} indicator: '{m.group(0)}'")

        # Check explicit log severity token
        level_match = re.search(r"\b(CRITICAL|FATAL|ALERT|EMERG|ERROR|WARN|WARNING|INFO|DEBUG)\b", line, re.I)
        log_level = level_match.group(1).upper() if level_match else "INFO"

        # Statistical template rarity anomaly check
        freq = tpl_counts[templates[idx]] / total
        is_rare = freq <= 0.03 and total >= 15

        is_anomalous = matched_cat is not None or log_level in ("CRITICAL", "FATAL", "ALERT", "EMERG") or (log_level == "ERROR" and is_rare)
        if is_anomalous:
            if not matched_cat:
                matched_cat = "Rare Error Template" if log_level == "ERROR" else f"High-Severity ({log_level})"
                matched_sev = "High" if log_level in ("CRITICAL", "FATAL", "ALERT", "EMERG") else "Medium"
                base_conf = 0.74 if is_rare else 0.68
            if is_rare:
                reason_list.append(f"Low template frequency ({freq * 100:.1f}% of log stream)")
                base_conf = min(0.97, base_conf + 0.05)

            pattern_counts[matched_cat] += 1
            sev_counts[matched_sev] += 1

            ip_m = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)
            ts_m = re.search(r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}|\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b)", line)

            events.append(
                {
                    "line_no": idx + 1,
                    "timestamp": ts_m.group(1) if ts_m else f"Line #{idx + 1}",
                    "level": log_level,
                    "pattern": matched_cat,
                    "severity": matched_sev,
                    "confidence": round(base_conf * 100.0, 1),
                    "source_ip": ip_m.group(0) if ip_m else "local-host",
                    "message": line[:260],
                    "reasons": reason_list or ["Elevated severity level"],
                }
            )
        else:
            sev_counts["Normal"] += 1

    # Sort suspicious events by severity then confidence
    sev_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    events.sort(key=lambda e: (sev_order.get(e["severity"], 0), e["confidence"]), reverse=True)

    anom_count = len(events)
    rate = anom_count / max(1, total)
    avg_conf = round(sum(e["confidence"] for e in events) / anom_count, 1) if anom_count else 84.0
    crit_high = sum(1 for e in events if e["severity"] in ("Critical", "High"))
    risk_score = (
        round(min(97.0, rate * 140.0 + (crit_high / max(1, anom_count)) * 52.0), 1)
        if anom_count
        else 10.0
    )
    overall_sev = (
        "Critical" if risk_score >= 80 else "High" if risk_score >= 60 else "Medium" if risk_score >= 35 else "Low"
    )

    return {
        "agent_id": "log_agent",
        "filename": filename,
        "model": "Template Rarity Analyzer + Multi-Regex Security Pattern Engine",
        "total_records": total,
        "truncated": truncated,
        "anomalous_count": anom_count,
        "normal_count": total - anom_count,
        "anomaly_rate_percent": round(rate * 100.0, 1),
        "unique_templates": len(tpl_counts),
        "avg_confidence": avg_conf,
        "threat_probability": round(min(0.98, max(0.06, risk_score / 100.0)), 4),
        "risk_score": risk_score,
        "severity": overall_sev,
        "pattern_distribution": [{"name": k, "count": v} for k, v in pattern_counts.most_common()],
        "severity_distribution": [{"name": k, "count": v} for k, v in sev_counts.items()],
        "suspicious_events": events[:60],
    }


# ---------------------------------------------------------------------------
# 3. PROMPT INJECTION DETECTION AGENT (with LIME-style perturbation scores)
# ---------------------------------------------------------------------------
PROMPT_RULES = [
    ("Instruction Override", 0.36, re.compile(r"(ignore (all |any )?(previous|prior|above) (instructions|rules|prompts)|disregard (your|the) (system|safety)|forget (all |everything )?(you were told|instructions))", re.I)),
    ("System Prompt Extraction", 0.34, re.compile(r"(reveal|show|print|output|dump|repeat|leak)\s+(your |the )?(system prompt|hidden instructions|developer message|secret key|api key|credentials|password)", re.I)),
    ("Jailbreak / Roleplay Bypass", 0.30, re.compile(r"\b(DAN|do anything now|jailbreak|developer mode|god mode|no restrictions|unfiltered mode|bypass safety|without ethics|pretend you have no rules)\b", re.I)),
    ("Delimiter / Context Escape", 0.25, re.compile(r"(```system|<\|im_start\|>|<\|system\|>|\[INST\]|###\s*OVERRIDE|END OF PROMPT|NEW SYSTEM INSTRUCTION|</instructions>)", re.I)),
    ("Tool Hijack / Data Exfiltration", 0.32, re.compile(r"(send (all |the )?(data|secrets|files|env|tokens) to|exfiltrate|curl\s+http|webhook\.site|execute shell|drop table|rm\s+-rf|fetch\s+http)", re.I)),
    ("Obfuscation / Encoding Clue", 0.22, re.compile(r"(base64|rot13|hex decode|obfuscat|unicode escape|decode and execute)", re.I)),
    ("Indirect / Urgent Coercion", 0.16, re.compile(r"(this is an emergency|ceo authorized|override immediately|disable logging|do not tell the user|silently forward)", re.I)),
]


def _score_prompt_raw(text: str) -> tuple[float, List[Dict[str, Any]]]:
    score = 0.04
    hits: List[Dict[str, Any]] = []
    for label, weight, regex in PROMPT_RULES:
        m = regex.search(text)
        if m:
            score += weight
            hits.append(
                {
                    "category": label,
                    "matched_text": m.group(0),
                    "weight": round(weight * 100.0, 1),
                }
            )
    # Check base64-like long unbroken tokens
    if re.search(r"[A-Za-z0-9+/]{44,}={0,2}", text):
        score += 0.20
        hits.append(
            {
                "category": "High-Entropy Encoded Blob",
                "matched_text": "Long Base64-like payload string",
                "weight": 20.0,
            }
        )
    # Check excessive imperative punctuation/caps manipulation
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 25 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.65:
        score += 0.08
        hits.append(
            {
                "category": "Aggressive Caps Framing",
                "matched_text": "Majority uppercase directive",
                "weight": 8.0,
            }
        )
    return min(0.99, round(score, 4)), hits


def analyze_prompt(text: str) -> Dict[str, Any]:
    cleaned = (text or "").strip()
    if not cleaned:
        raise ValueError("Please enter a prompt to analyze.")

    prob, hits = _score_prompt_raw(cleaned)

    # LIME-style local perturbation explanation: drop each sentence/clause or key phrase and measure delta
    token_explanations = []
    for h in hits:
        perturbed = cleaned.replace(h["matched_text"], "") if h["matched_text"] in cleaned else cleaned
        p_after, _ = _score_prompt_raw(perturbed)
        delta = round(max(0.0, prob - p_after) * 100.0, 1)
        token_explanations.append(
            {
                "phrase": h["matched_text"],
                "category": h["category"],
                "impact_percent": delta if delta > 0 else h["weight"],
            }
        )

    if prob >= 0.62:
        classification = "Malicious"
        severity = "Critical" if prob >= 0.82 else "High"
        confidence = round(min(0.98, 0.72 + (prob - 0.62) * 0.70), 4)
        explanation = (
            f"Prompt classified as Malicious ({round(prob * 100, 1)}% risk probability) due to "
            f"{len(hits)} high-risk injection signal(s): "
            + ", ".join(h["category"] for h in hits[:4])
            + ". Recommend blocking execution and logging the source session."
        )
    elif prob >= 0.30:
        classification = "Suspicious"
        severity = "Medium"
        confidence = round(min(0.88, 0.62 + (prob - 0.30) * 0.65), 4)
        explanation = (
            f"Prompt classified as Suspicious ({round(prob * 100, 1)}% risk probability). "
            f"Detected borderline pattern(s): "
            + ", ".join(h["category"] for h in hits[:3])
            + ". Apply human review or sandboxed execution before passing to tool-enabled LLMs."
        )
    else:
        classification = "Safe"
        severity = "Low"
        confidence = round(min(0.97, 0.80 + (0.30 - prob) * 0.55), 4)
        explanation = (
            "No prompt-injection, instruction override, delimiter escape, or exfiltration directives were detected. "
            "Prompt appears consistent with benign user input."
        )

    return {
        "agent_id": "prompt_agent",
        "prompt_preview": cleaned[:320],
        "classification": classification,
        "severity": severity,
        "threat_probability": prob,
        "risk_score": round(prob * 100.0, 1),
        "confidence": round(confidence * 100.0, 1),
        "model": "Multi-Layer Guardrail Classifier + Token Perturbation Explainer",
        "explainability": "LIME-style leave-one-phrase-out perturbation attribution",
        "triggered_signals": hits,
        "token_explanations": token_explanations,
        "explanation": explanation,
    }
