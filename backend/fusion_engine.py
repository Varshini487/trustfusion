from typing import Any, Dict, List

from trust_manager import AGENT_META


def _combine_two_bpas(
    m1: Dict[str, float], m2: Dict[str, float]
) -> tuple[Dict[str, float], float]:
    """Dempster's rule of combination over binary frame {T, B, U}."""
    k = m1["T"] * m2["B"] + m1["B"] * m2["T"]
    denom = 1.0 - k
    if denom <= 1e-6 or k > 0.60:
        # High conflict: apply Yager-style safe discounting so conflict flows into uncertainty
        combined = {
            "T": m1["T"] * m2["T"] + m1["T"] * m2["U"] + m1["U"] * m2["T"],
            "B": m1["B"] * m2["B"] + m1["B"] * m2["U"] + m1["U"] * m2["B"],
            "U": m1["U"] * m2["U"] + k,
        }
    else:
        combined = {
            "T": (m1["T"] * m2["T"] + m1["T"] * m2["U"] + m1["U"] * m2["T"]) / denom,
            "B": (m1["B"] * m2["B"] + m1["B"] * m2["U"] + m1["U"] * m2["B"]) / denom,
            "U": (m1["U"] * m2["U"]) / denom,
        }

    total = combined["T"] + combined["B"] + combined["U"]
    if total > 0:
        combined = {key: val / total for key, val in combined.items()}
    return combined, k


def classify_severity(risk_score: float) -> str:
    if risk_score >= 80.0:
        return "Critical"
    if risk_score >= 60.0:
        return "High"
    if risk_score >= 35.0:
        return "Medium"
    return "Low"


def build_recommendations(severity: str, top_agents: List[Dict[str, Any]], high_conflict: bool) -> List[str]:
    actions: List[str] = []
    if high_conflict:
        actions.append(
            "Agent disagreement detected (high conflict mass). Trigger manual SOC analyst triage before automated blocking."
        )
    if severity == "Critical":
        actions.extend(
            [
                "Isolate impacted endpoints/subnets and enforce temporary firewall deny rules on offending sources.",
                "Revoke active session tokens / SSH credentials linked to flagged identities.",
                "Escalate incident to Tier-2 Incident Response with fused evidence bundle attached.",
            ]
        )
    elif severity == "High":
        actions.extend(
            [
                "Apply rate-limiting / WAF mitigation rules and increase telemetry sampling.",
                "Correlate flagged IOCs against live endpoint EDR logs and recent privilege escalations.",
                "Verify affected services against NVD patch baseline before closing alert.",
            ]
        )
    elif severity == "Medium":
        actions.extend(
            [
                "Keep source entities on heightened monitoring watchlist for the next 24 hours.",
                "Submit analyst true/false-positive feedback to refine Dynamic Trust weights.",
            ]
        )
    else:
        actions.append(
            "No immediate containment required. Archive evidence snapshot and continue continuous monitoring."
        )

    top_ids = {a["agent_id"] for a in top_agents if a["threat_probability"] >= 0.65}
    if "prompt_agent" in top_ids:
        actions.append("Enforce LLM prompt sanitizer & restrict tool-calling scope for flagged prompt channels.")
    if "network_agent" in top_ids:
        actions.append("Inspect PCAP / NetFlow traces for SYN bursts or anomalous outbound exfiltration volume.")
    return actions[:5]


def run_trust_weighted_fusion(
    agent_inputs: List[Dict[str, Any]],
    trust_map: Dict[str, float],
) -> Dict[str, Any]:
    """
    Dynamic Trust-Weighted Evidence Fusion using Shafer-discounted Dempster-Shafer belief masses
    with conflict-aware Yager safety fallback when agents strongly disagree.
    """
    if not agent_inputs:
        raise ValueError("At least one agent evidence input is required.")

    enriched_inputs: List[Dict[str, Any]] = []
    bpas: List[Dict[str, float]] = []

    total_effective_weight = 0.0
    weighted_prob_sum = 0.0

    for item in agent_inputs:
        agent_id = item["agent_id"]
        trust = max(0.05, min(0.99, float(trust_map.get(agent_id, 0.50))))
        p_threat = max(0.0, min(1.0, float(item["threat_probability"])))
        conf = max(0.05, min(1.0, float(item.get("confidence", 0.80))))

        # Reliability discounting factor: combines dynamic historical trust + current prediction confidence
        reliability = round(trust * conf, 4)
        m_threat = reliability * p_threat
        m_benign = reliability * (1.0 - p_threat)
        m_uncert = 1.0 - reliability

        bpa = {"T": m_threat, "B": m_benign, "U": m_uncert}
        bpas.append(bpa)

        total_effective_weight += reliability
        weighted_prob_sum += reliability * p_threat

        meta = AGENT_META.get(agent_id, {"name": agent_id, "short_name": agent_id})
        enriched_inputs.append(
            {
                "agent_id": agent_id,
                "agent_name": meta["name"],
                "short_name": meta["short_name"],
                "trust_score": round(trust, 4),
                "trust_percent": round(trust * 100, 1),
                "threat_probability": round(p_threat, 4),
                "threat_percent": round(p_threat * 100, 1),
                "confidence": round(conf, 4),
                "confidence_percent": round(conf * 100, 1),
                "effective_weight": reliability,
                "mass_threat": round(m_threat, 4),
                "mass_benign": round(m_benign, 4),
                "mass_uncertainty": round(m_uncert, 4),
                "label": item.get("label", "Threat Signal"),
                "evidence": item.get("evidence", ""),
            }
        )

    # Combine BPAs iteratively
    fused = dict(bpas[0])
    max_conflict = 0.0
    conflict_steps = []
    for idx in range(1, len(bpas)):
        fused, k = _combine_two_bpas(fused, bpas[idx])
        max_conflict = max(max_conflict, k)
        conflict_steps.append(round(k, 4))

    belief_threat = round(fused["T"], 4)
    uncertainty = round(fused["U"], 4)
    plausibility_threat = round(min(1.0, fused["T"] + fused["U"]), 4)
    conflict_score = round(max_conflict, 4)

    # Pignistic probability transformation: BetP(Threat) = Bel(Threat) + 0.5 * U
    pignistic_threat = belief_threat + 0.5 * uncertainty
    # Blend slightly with trust-weighted mean so extreme single-agent uncertainty doesn't obscure strong consensus
    tw_mean = weighted_prob_sum / total_effective_weight if total_effective_weight > 0 else 0.5
    fused_prob = 0.65 * pignistic_threat + 0.35 * tw_mean
    fused_risk_score = round(max(0.0, min(100.0, fused_prob * 100.0)), 1)
    severity = classify_severity(fused_risk_score)

    # Unweighted average for research comparison (demonstrating why Dynamic Trust Fusion helps!)
    unweighted_mean = sum(x["threat_probability"] for x in enriched_inputs) / len(enriched_inputs)
    unweighted_risk = round(unweighted_mean * 100.0, 1)

    high_conflict = conflict_score >= 0.45
    if high_conflict:
        verification_status = "Conflicting Evidence — Analyst Verification Required"
    elif uncertainty >= 0.35:
        verification_status = "Unverified Prediction (Elevated Uncertainty)"
    elif fused_risk_score >= 60.0:
        verification_status = "High-Confidence Correlated Alert (Pending Triage)"
    else:
        verification_status = "Low-Risk Baseline Assessment"

    # Exact contribution share of each agent
    contributions = []
    for entry in enriched_inputs:
        share = (
            (entry["effective_weight"] / total_effective_weight) * 100.0
            if total_effective_weight > 0
            else 100.0 / len(enriched_inputs)
        )
        risk_points = (entry["effective_weight"] * entry["threat_probability"] / max(total_effective_weight, 1e-6)) * 100.0
        contributions.append(
            {
                **entry,
                "weight_share_percent": round(share, 1),
                "risk_contribution_points": round(risk_points, 1),
                "direction": "Threat" if entry["threat_probability"] >= 0.5 else "Benign",
            }
        )

    contributions.sort(key=lambda x: x["weight_share_percent"], reverse=True)
    dominant = contributions[0]
    conflict_note = (
        f"Significant inter-agent conflict detected (K={conflict_score:.2f}); Yager conflict-to-uncertainty discounting prevented overconfident escalation."
        if high_conflict
        else f"Inter-agent conflict remained low (K={conflict_score:.2f}), indicating consistent evidence alignment."
    )
    explanation = (
        f"Fused risk score is {fused_risk_score}/100 ({severity}) using Dynamic Trust-Weighted Dempster-Shafer fusion "
        f"(vs. {unweighted_risk}/100 naive unweighted average). "
        f"{dominant['agent_name']} carried the highest influence ({dominant['weight_share_percent']}% share) "
        f"due to its {dominant['trust_percent']}% dynamic trust and {dominant['confidence_percent']}% confidence. "
        f"{conflict_note} Uncertainty band: [Bel={belief_threat:.2f}, Pl={plausibility_threat:.2f}]."
    )

    return {
        "fused_risk_score": fused_risk_score,
        "unweighted_baseline_score": unweighted_risk,
        "trust_adjustment_delta": round(fused_risk_score - unweighted_risk, 1),
        "severity": severity,
        "belief_threat": belief_threat,
        "plausibility_threat": plausibility_threat,
        "uncertainty": uncertainty,
        "conflict_score": conflict_score,
        "conflict_steps": conflict_steps,
        "high_conflict": high_conflict,
        "fusion_method": "Yager Conflict-Safe Fallback" if conflict_score > 0.60 else "Trust-Discounted Dempster-Shafer",
        "verification_status": verification_status,
        "agent_inputs": enriched_inputs,
        "agent_contributions": contributions,
        "explanation": explanation,
        "recommended_actions": build_recommendations(severity, contributions, high_conflict),
    }
