import io
from datetime import datetime, timezone
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_trustfusion_pdf(
    report_title: str,
    agent_trust: List[Dict[str, Any]],
    latest_fusion: Dict[str, Any] | None,
    recent_scans: List[Dict[str, Any]],
    threat_summary: Dict[str, Any],
) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.6 * cm,
        leftMargin=1.6 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#061024")
    cyan = colors.HexColor("#06b6d4")
    slate = colors.HexColor("#334155")
    light_bg = colors.HexColor("#f1f5f9")
    border_col = colors.HexColor("#cbd5e1")

    title_style = ParagraphStyle(
        "TFTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.white,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "TFSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#bae6fd"),
    )
    section_style = ParagraphStyle(
        "TFSection",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=navy,
        spaceBefore=14,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "TFBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=slate,
    )

    story = []

    # Dark header banner
    banner_data = [
        [Paragraph(f"TrustFusion — {report_title}", title_style)],
        [
            Paragraph(
                f"Dynamic Trust-Weighted Evidence Fusion for Multi-Agent Cybersecurity Risk Assessment  |  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
                subtitle_style,
            )
        ],
    ]
    banner = Table(banner_data, colWidths=[17.8 * cm])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (0, 0), 14),
                ("BOTTOMPADDING", (0, -1), (0, -1), 12),
                ("LINEBELOW", (0, -1), (-1, -1), 2.5, cyan),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "<b>Note on Data Provenance:</b> This report combines real user-submitted scans and evaluations with clearly labeled demonstration baseline entries when no live dataset has been ingested. Unverified AI predictions are never reported as confirmed compromises without analyst review.",
            body_style,
        )
    )

    # Executive Summary KPIs
    story.append(Paragraph("1. Executive Security Summary", section_style))
    kpi_data = [
        ["Total Threats", "Critical", "High", "Medium", "Low", "Avg Agent Trust"],
        [
            str(threat_summary.get("total", 0)),
            str(threat_summary.get("critical", 0)),
            str(threat_summary.get("high", 0)),
            str(threat_summary.get("medium", 0)),
            str(threat_summary.get("low", 0)),
            f"{threat_summary.get('avg_trust', 0)}%",
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[2.95 * cm] * 6)
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2547")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 1), (-1, 1), light_bg),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
            ]
        )
    )
    story.append(kpi_table)

    # Dynamic Trust Manager Table
    story.append(Paragraph("2. Dynamic Trust Manager — Agent Reliability Scores", section_style))
    trust_rows = [["Agent", "Trust Score", "Accuracy", "Calibration", "Consistency", "FPR", "Status"]]
    for a in agent_trust:
        trust_rows.append(
            [
                a["short_name"],
                f"{a['trust_percent']}%",
                f"{a['accuracy']}%",
                f"{a['calibration']}%",
                f"{a['consistency']}%",
                f"{a['fpr']}%",
                a["status"],
            ]
        )
    t_table = Table(trust_rows, colWidths=[3.6 * cm, 2.2 * cm, 2.1 * cm, 2.2 * cm, 2.3 * cm, 1.8 * cm, 3.6 * cm])
    t_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2547")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light_bg]),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
            ]
        )
    )
    story.append(t_table)

    # Latest Evidence Fusion Assessment
    story.append(Paragraph("3. Latest Dynamic Trust-Weighted Evidence Fusion", section_style))
    if latest_fusion:
        story.append(
            Paragraph(
                f"<b>Fused Risk Score:</b> {latest_fusion.get('fused_risk_score', 0)}/100 ({latest_fusion.get('severity', 'Low')}) &nbsp;|&nbsp; "
                f"<b>Method:</b> {latest_fusion.get('fusion_method', 'Trust-Discounted Dempster-Shafer')} &nbsp;|&nbsp; "
                f"<b>Conflict (K):</b> {latest_fusion.get('conflict_score', 0)} &nbsp;|&nbsp; "
                f"<b>Uncertainty (U):</b> {latest_fusion.get('uncertainty', 0)}",
                body_style,
            )
        )
        story.append(Spacer(1, 5))
        story.append(Paragraph(latest_fusion.get("explanation", ""), body_style))
        story.append(Spacer(1, 6))
        actions = latest_fusion.get("recommended_actions", [])
        if actions:
            story.append(Paragraph("<b>Recommended Defensive Actions:</b>", body_style))
            for act in actions:
                story.append(Paragraph(f"&bull; {act}", body_style))
    else:
        story.append(Paragraph("No evidence fusion runs recorded yet.", body_style))

    # Recent Scans Table
    story.append(Paragraph("4. Recent Security Scan History", section_style))
    scan_rows = [["Date (UTC)", "Agent", "Source", "Records", "Anomalies", "Risk", "Data Mode"]]
    for s in recent_scans[:12]:
        scan_rows.append(
            [
                str(s["created_at"])[:16].replace("T", " "),
                s["agent_id"].replace("_agent", "").title(),
                str(s["source_name"])[:24],
                str(s["total_records"]),
                str(s["anomalous_count"]),
                f"{s['risk_score']} ({s['severity']})",
                "Demo" if s["is_demo"] else "Live",
            ]
        )
    s_table = Table(scan_rows, colWidths=[2.9 * cm, 2.0 * cm, 4.3 * cm, 1.7 * cm, 1.9 * cm, 3.1 * cm, 1.9 * cm])
    s_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2547")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (3, 0), (-1, -1), "CENTER"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light_bg]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
            ]
        )
    )
    story.append(s_table)

    story.append(Spacer(1, 14))
    story.append(
        Paragraph(
            "Generated by TrustFusion Platform — B.Tech CSE Final-Year IEEE Research Project. Compliance indicators shown in the dashboard reflect demonstration assessments and are not formal certifications.",
            ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#64748b")),
        )
    )

    doc.build(story)
    return buffer.getvalue()
