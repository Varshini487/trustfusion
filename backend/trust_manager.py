import math
import sqlite3
from typing import Any, Dict, List

AGENT_META: Dict[str, Dict[str, str]] = {
    "network_agent": {
        "name": "Network Detection Agent",
        "short_name": "Network Agent",
        "description": "CIC-IDS2017 flow-based anomaly & attack classifier using IsolationForest + statistical feature attribution.",
        "dataset": "CIC-IDS2017",
    },
    "log_agent": {
        "name": "Log Analysis Agent",
        "short_name": "Log Agent",
        "description": "Loghub HDFS / OpenStack / BGL log template parser & anomaly detection engine.",
        "dataset": "Loghub (HDFS / OpenStack / BGL)",
    },
    "prompt_agent": {
        "name": "Prompt Injection Agent",
        "short_name": "Prompt Agent",
        "description": "Multi-layer prompt-injection & jailbreak detector with LIME-style token perturbation explanations.",
        "dataset": "Labeled Prompt-Injection Set",
    },
    "cti_agent": {
        "name": "CTI Intelligence Agent",
        "short_name": "CTI Agent",
        "description": "MITRE ATT&CK tactic/technique mapper & NVD CVSS severity enrichment engine.",
        "dataset": "MITRE ATT&CK / NVD",
    },
}


def compute_trust_from_rows(rows: List[Dict[str, Any]], decay: float = 0.90) -> Dict[str, Any]:
    """
    Deterministic Dynamic Trust calculation from real labeled evaluation rows.
    Formula:
        T_i = clamp(0.35 * Accuracy_ew + 0.25 * Calibration + 0.20 * Consistency + 0.20 * (1 - FPR), 0.05, 0.99)
    All values are computed strictly from historical evaluation outcomes — zero randomness.
    """
    if not rows:
        return {
            "trust_score": 0.50,
            "trust_percent": 50.0,
            "accuracy": 0.50,
            "calibration": 0.50,
            "consistency": 0.50,
            "fpr": 0.0,
            "specificity_score": 1.0,
            "brier_score": 0.25,
            "sample_count": 0,
            "correct_count": 0,
            "false_positives": 0,
            "false_negatives": 0,
            "status": "Unverified",
            "trend": "stable",
        }

    n = len(rows)
    # Recency-weighted accuracy (exponential decay giving newer evaluations higher weight)
    w_sum = 0.0
    weighted_correct = 0.0
    weighted_brier = 0.0
    for idx, r in enumerate(rows):
        age = n - 1 - idx
        w = decay ** age
        w_sum += w
        weighted_correct += w * float(r["is_correct"])
        weighted_brier += w * float(r["brier_score"])

    accuracy_ew = weighted_correct / w_sum if w_sum > 0 else 0.0
    brier_ew = weighted_brier / w_sum if w_sum > 0 else 0.25
    calibration = max(0.0, min(1.0, 1.0 - brier_ew))

    # Consistency: 1 - normalized std deviation of rolling window accuracies
    window = max(2, min(4, n))
    if n >= 4:
        win_accs = []
        for start in range(0, n - window + 1):
            chunk = rows[start : start + window]
            win_accs.append(sum(float(x["is_correct"]) for x in chunk) / len(chunk))
        mean_acc = sum(win_accs) / len(win_accs)
        var = sum((x - mean_acc) ** 2 for x in win_accs) / len(win_accs)
        std = math.sqrt(var)
        consistency = max(0.0, min(1.0, 1.0 - std * 1.5))
    else:
        consistency = 0.70 if accuracy_ew >= 0.7 else 0.45

    # False-positive rate across actual negatives (or weighted by recency)
    actual_neg = [r for r in rows if int(r["actual_label"]) == 0]
    false_positives = sum(1 for r in rows if int(r["is_false_positive"]) == 1)
    false_negatives = sum(
        1 for r in rows if int(r["predicted_label"]) == 0 and int(r["actual_label"]) == 1
    )
    if actual_neg:
        fpr = false_positives / len(actual_neg)
    else:
        fpr = false_positives / max(1, n)
    fp_score = max(0.0, min(1.0, 1.0 - fpr))

    raw_trust = 0.35 * accuracy_ew + 0.25 * calibration + 0.20 * consistency + 0.20 * fp_score
    trust_score = max(0.05, min(0.99, round(raw_trust, 4)))
    trust_percent = round(trust_score * 100, 1)

    if trust_percent >= 85.0:
        status = "Highly Trusted"
    elif trust_percent >= 72.0:
        status = "Trusted"
    elif trust_percent >= 55.0:
        status = "Degraded"
    else:
        status = "Untrusted"

    # Compute trend comparing last 3 snapshots vs previous 3
    trend = "stable"
    if n >= 6:
        recent_acc = sum(float(r["is_correct"]) for r in rows[-3:]) / 3.0
        prev_acc = sum(float(r["is_correct"]) for r in rows[-6:-3]) / 3.0
        if recent_acc - prev_acc > 0.08:
            trend = "recovering"
        elif prev_acc - recent_acc > 0.08:
            trend = "degrading"

    correct_count = sum(1 for r in rows if int(r["is_correct"]) == 1)
    return {
        "trust_score": trust_score,
        "trust_percent": trust_percent,
        "accuracy": round(accuracy_ew * 100, 1),
        "calibration": round(calibration * 100, 1),
        "consistency": round(consistency * 100, 1),
        "fpr": round(fpr * 100, 1),
        "specificity_score": round(fp_score * 100, 1),
        "brier_score": round(brier_ew, 4),
        "sample_count": n,
        "correct_count": correct_count,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "status": status,
        "trend": trend,
    }


def get_agent_evaluations(conn: sqlite3.Connection, agent_id: str) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, agent_id, predicted_label, actual_label, confidence, is_correct,
               is_false_positive, brier_score, trust_snapshot, note, is_demo, created_at
        FROM agent_evaluations
        WHERE agent_id = ?
        ORDER BY id ASC
        """,
        (agent_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_all_agent_trust(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    results = []
    for agent_id, meta in AGENT_META.items():
        rows = get_agent_evaluations(conn, agent_id)
        metrics = compute_trust_from_rows(rows)
        history = [
            {
                "step": idx + 1,
                "timestamp": r["created_at"],
                "trust_percent": round(float(r["trust_snapshot"]) * 100, 1),
                "is_correct": int(r["is_correct"]),
                "is_false_positive": int(r["is_false_positive"]),
                "confidence": round(float(r["confidence"]) * 100, 1),
                "brier_score": round(float(r["brier_score"]), 4),
                "note": r["note"],
                "is_demo": bool(r["is_demo"]),
            }
            for idx, r in enumerate(rows)
        ]
        results.append(
            {
                "agent_id": agent_id,
                **meta,
                **metrics,
                "has_live_evaluations": any(int(r["is_demo"]) == 0 for r in rows),
                "history": history,
            }
        )
    return results


def record_agent_evaluation(
    conn: sqlite3.Connection,
    agent_id: str,
    predicted_label: int,
    actual_label: int,
    confidence: float,
    note: str = "",
    created_at: str = "",
    is_demo: int = 0,
) -> Dict[str, Any]:
    if agent_id not in AGENT_META:
        raise ValueError(f"Unknown agent_id: {agent_id}")
    pred = 1 if int(predicted_label) >= 1 else 0
    actual = 1 if int(actual_label) >= 1 else 0
    conf = max(0.0, min(1.0, float(confidence)))

    # If agent predicted benign (0) with high confidence, convert to threat prob for Brier score
    p_threat = conf if pred == 1 else (1.0 - conf)
    if conf <= 0.5 and pred == 1:
        p_threat = conf
    # Allow direct probability convention if caller passes threat prob directly
    is_correct = 1 if pred == actual else 0
    is_fp = 1 if (pred == 1 and actual == 0) else 0
    brier = round((p_threat - actual) ** 2, 4)

    existing = get_agent_evaluations(conn, agent_id)
    new_row = {
        "predicted_label": pred,
        "actual_label": actual,
        "confidence": conf,
        "is_correct": is_correct,
        "is_false_positive": is_fp,
        "brier_score": brier,
    }
    updated_metrics = compute_trust_from_rows(existing + [new_row])

    conn.execute(
        """
        INSERT INTO agent_evaluations
        (agent_id, predicted_label, actual_label, confidence, is_correct,
         is_false_positive, brier_score, trust_snapshot, note, is_demo, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            agent_id,
            pred,
            actual,
            conf,
            is_correct,
            is_fp,
            brier,
            updated_metrics["trust_score"],
            note or ("Live analyst feedback" if not is_demo else "Demo evaluation"),
            is_demo,
            created_at,
        ),
    )
    conn.commit()
    return updated_metrics
