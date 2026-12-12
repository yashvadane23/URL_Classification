import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape as xml_escape

import openpyxl
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session, joinedload

from app.core.config import get_settings
from app.models.classification import CategoryDefinition, URLClassification
from app.models.operations import BackgroundJob, Report
from app.models.scan import URLScan
from app.models.vendor import VendorResponse
from app.services.scan_service import _serialize_scan_detail

settings = get_settings()


def _gather_report_dataset(
    db: Session,
    *,
    scope: str,
    scan_id: Optional[int] = None,
    bulk_job_id: Optional[int] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    query = db.query(URLScan).options(
        joinedload(URLScan.result),
        joinedload(URLScan.classifications).joinedload(URLClassification.category),
        joinedload(URLScan.classifications).joinedload(URLClassification.evidence_items),
        joinedload(URLScan.vendor_responses).joinedload(VendorResponse.vendor),
    )

    job_obj = None
    if scope == "individual" and scan_id:
        scans = query.filter(URLScan.id == scan_id).all()
        if not scans:
            raise ValueError(f"Scan #{scan_id} not found")
    elif scope == "bulk" and bulk_job_id:
        job_obj = db.query(BackgroundJob).filter(BackgroundJob.id == bulk_job_id).first()
        if not job_obj:
            raise ValueError(f"Bulk job #{bulk_job_id} not found")
        scans = query.filter(URLScan.bulk_job_id == bulk_job_id).order_by(URLScan.created_at.desc()).all()
    else:
        scans = query.order_by(URLScan.created_at.desc()).limit(limit).all()

    serialized_scans = [_serialize_scan_detail(s, db) for s in scans]

    counts = {"safe": 0, "suspicious": 0, "malicious": 0, "unknown": 0}
    risk_dist = {"Low Risk": 0, "Moderate Risk": 0, "High Risk": 0, "Critical Risk": 0}
    cat_counts: Dict[int, int] = {}
    failed_checks_total = 0
    unavailable_vendors_total = 0
    total_duration = 0.0

    for sc in serialized_scans:
        v = sc["verdict_status"]
        counts[v] = counts.get(v, 0) + 1
        rl = sc["risk_level"]
        risk_dist[rl] = risk_dist.get(rl, 0) + 1
        pc = sc.get("primary_category")
        if pc:
            cat_counts[pc["category_id"]] = cat_counts.get(pc["category_id"], 0) + 1
        vs = sc.get("result", {}).get("vendor_summary", {})
        unavailable_vendors_total += int(vs.get("total_unavailable", 0))
        failed_checks_total += sum(
            1 for vr in sc.get("vendor_comparison", [])
            if vr.get("verdict") in ("API Error", "Rate Limited")
        )
        total_duration += float(sc.get("scan_duration_ms", 0.0))

    all_categories = db.query(CategoryDefinition).order_by(CategoryDefinition.id.asc()).all()
    category_stats = [
        {
            "category_id": c.id,
            "name": c.name,
            "group_code": c.group_code,
            "group_name": c.group_name,
            "count": cat_counts.get(c.id, 0),
        }
        for c in all_categories
    ]

    total = len(serialized_scans)
    avg_risk = round(sum(s["risk_score"] for s in serialized_scans) / total, 2) if total else 0.0
    avg_conf = round(sum(s["confidence_score"] for s in serialized_scans) / total, 2) if total else 0.0
    avg_comp = round(sum(s["analysis_completeness"] for s in serialized_scans) / total, 2) if total else 0.0

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "bulk_job": {
            "id": job_obj.id,
            "title": job_obj.title,
            "status": job_obj.status,
            "total_items": job_obj.total_items,
            "success_count": job_obj.success_count,
            "failure_count": job_obj.failure_count,
            "duplicate_count": job_obj.duplicate_count,
        } if job_obj else None,
        "executive_summary": {
            "total_urls_analyzed": total,
            "verdict_counts": counts,
            "risk_distribution": risk_dist,
            "average_risk_score": avg_risk,
            "average_confidence_score": avg_conf,
            "average_completeness_pct": avg_comp,
            "failed_vendor_checks": failed_checks_total,
            "unavailable_vendor_checks": unavailable_vendors_total,
            "total_processing_ms": round(total_duration, 2),
        },
        "all_150_category_statistics": category_stats,
        "findings": serialized_scans,
    }


def generate_report_file(
    db: Session,
    *,
    title: str,
    scope: str,
    fmt: str,
    user_id: Optional[int],
    scan_id: Optional[int] = None,
    bulk_job_id: Optional[int] = None,
) -> Report:
    fmt_lower = fmt.lower()
    if fmt_lower not in ("pdf", "xlsx", "csv", "json"):
        raise ValueError(f"Unsupported report format: {fmt}")

    dataset = _gather_report_dataset(db, scope=scope, scan_id=scan_id, bulk_job_id=bulk_job_id)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    out_dir = Path(settings.REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    file_path = out_dir / f"aegis_report_{scope}_{ts}.{fmt_lower}"

    if fmt_lower == "json":
        file_path.write_text(json.dumps(dataset, indent=2, default=str), encoding="utf-8")

    elif fmt_lower == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow([
            "Scan ID", "Normalized URL", "Domain", "Resolved IP", "Verdict",
            "Risk Score", "Risk Level", "Confidence", "Completeness %",
            "Primary Category", "Blocked", "Block Reason", "Vendors Checked",
            "Malicious Vendors", "Unavailable Vendors", "Scan Duration (ms)", "Timestamp",
        ])
        for f in dataset["findings"]:
            vs = f.get("result", {}).get("vendor_summary", {})
            pc = f.get("primary_category") or {}
            writer.writerow([
                f["id"], f["normalized_url"], f["domain_name"], f.get("resolved_ip") or "",
                f["verdict_status"], f["risk_score"], f["risk_level"], f["confidence_score"],
                f["analysis_completeness"], pc.get("category_name", "Unknown"),
                f["is_blocked"], f.get("block_reason") or "",
                vs.get("total_vendors_checked", 0), vs.get("total_malicious", 0),
                vs.get("total_unavailable", 0), f["scan_duration_ms"], f["created_at"],
            ])
        file_path.write_bytes(buf.getvalue().encode("utf-8"))

    elif fmt_lower == "xlsx":
        wb = openpyxl.Workbook()
        ws_exec = wb.active
        ws_exec.title = "Executive Summary"
        header_fill = PatternFill(start_color="22252A", end_color="22252A", fill_type="solid")
        header_font = Font(color="E5E7EB", bold=True)

        ws_exec.append(["THREATCHECK Threat Intelligence Report", title])
        ws_exec.append(["Generated At (UTC)", dataset["generated_at"]])
        ws_exec.append(["Scope", scope])
        es = dataset["executive_summary"]
        for k, v in [
            ("Total URLs Analyzed", es["total_urls_analyzed"]),
            ("Safe URLs", es["verdict_counts"].get("safe", 0)),
            ("Suspicious URLs", es["verdict_counts"].get("suspicious", 0)),
            ("Malicious URLs", es["verdict_counts"].get("malicious", 0)),
            ("Unknown URLs", es["verdict_counts"].get("unknown", 0)),
            ("Average Risk Score", es["average_risk_score"]),
            ("Average Confidence Score", es["average_confidence_score"]),
            ("Average Analysis Completeness %", es["average_completeness_pct"]),
            ("Failed Vendor Checks", es["failed_vendor_checks"]),
            ("Unavailable Vendor Checks", es["unavailable_vendor_checks"]),
            ("Total Processing Time (ms)", es["total_processing_ms"]),
        ]:
            ws_exec.append([k, v])

        ws_find = wb.create_sheet("URL Findings")
        cols = [
            "Scan ID", "URL", "Domain", "IP", "Verdict", "Risk Score", "Risk Level",
            "Confidence", "Completeness %", "Primary Category", "Blocked", "Reasons", "Timestamp",
        ]
        ws_find.append(cols)
        for cell in ws_find[1]:
            cell.fill = header_fill
            cell.font = header_font
        for f in dataset["findings"]:
            pc = f.get("primary_category") or {}
            reasons = "; ".join(f.get("result", {}).get("risk_reasons", []))
            ws_find.append([
                f["id"], f["normalized_url"], f["domain_name"], f.get("resolved_ip") or "",
                f["verdict_status"], f["risk_score"], f["risk_level"], f["confidence_score"],
                f["analysis_completeness"], pc.get("category_name", "Unknown"),
                "Yes" if f["is_blocked"] else "No", reasons, f["created_at"],
            ])

        ws_cats = wb.create_sheet("150 Category Stats")
        ws_cats.append(["ID", "Group", "Group Name", "Category Name", "Matched Scans"])
        for cell in ws_cats[1]:
            cell.fill = header_fill
            cell.font = header_font
        for cs in dataset["all_150_category_statistics"]:
            ws_cats.append([cs["category_id"], cs["group_code"], cs["group_name"], cs["name"], cs["count"]])

        ws_ven = wb.create_sheet("Vendor Comparison")
        ws_ven.append(["Scan ID", "URL", "Vendor", "Category", "Verdict", "Confidence", "Response ms", "Status", "Details"])
        for cell in ws_ven[1]:
            cell.fill = header_fill
            cell.font = header_font
        for f in dataset["findings"]:
            for vr in f.get("vendor_comparison", []):
                ws_ven.append([
                    f["id"], f["normalized_url"], vr["vendor_name"], vr["vendor_category"],
                    vr["verdict"], vr["confidence"], vr["response_time_ms"],
                    vr["integration_status"], vr["detection_details"],
                ])

        wb.save(str(file_path))

    elif fmt_lower == "pdf":
        doc = SimpleDocTemplate(str(file_path), pagesize=LETTER, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle("AegisTitle", parent=styles["Title"], textColor=colors.HexColor("#17191C"), fontSize=18)
        h2_style = ParagraphStyle("AegisH2", parent=styles["Heading2"], textColor=colors.HexColor("#22252A"), spaceBefore=12)
        body_style = styles["BodyText"]

        es = dataset["executive_summary"]
        story: List[Any] = [
            Paragraph(f"THREATCHECK Threat Intelligence Report: {xml_escape(title)}", title_style),
            Spacer(1, 6),
            Paragraph(f"Generated: {xml_escape(dataset['generated_at'])} | Scope: {scope.upper()}", body_style),
            Spacer(1, 12),
            Paragraph("1. Executive Summary & Processing Statistics", h2_style),
        ]

        summary_table = Table([
            ["Metric", "Value", "Metric", "Value"],
            ["Total URLs Analyzed", str(es["total_urls_analyzed"]), "Average Risk Score", f"{es['average_risk_score']} / 100"],
            ["Safe", str(es["verdict_counts"].get("safe", 0)), "Average Confidence", f"{es['average_confidence_score']}%"],
            ["Suspicious", str(es["verdict_counts"].get("suspicious", 0)), "Completeness", f"{es['average_completeness_pct']}%"],
            ["Malicious", str(es["verdict_counts"].get("malicious", 0)), "Failed Vendor Checks", str(es["failed_vendor_checks"])],
            ["Unknown", str(es["verdict_counts"].get("unknown", 0)), "Unavailable Vendors", str(es["unavailable_vendor_checks"])],
        ], colWidths=[140, 90, 140, 110])
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#22252A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#E5E7EB")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#9299A3")),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 12))

        story.append(Paragraph("2. URL Investigation Findings", h2_style))
        for f in dataset["findings"]:
            pc = f.get("primary_category") or {}
            di = f.get("domain_intelligence") or {}
            safe_url = xml_escape(f["normalized_url"][:110])
            safe_cat = xml_escape(str(pc.get("category_name", "Unknown")))
            safe_dom = xml_escape(str(f["domain_name"]))
            safe_reg = xml_escape(str(di.get("registrar") or "N/A"))
            reasons = xml_escape("; ".join(f.get("result", {}).get("risk_reasons", [])[:4]))
            story.append(Paragraph(
                f"<b>#{f['id']} {safe_url}</b> — Verdict: <b>{xml_escape(f['verdict_status'].upper())}</b> "
                f"| Risk: {f['risk_score']} ({xml_escape(f['risk_level'])}) | Category: {safe_cat} | Confidence: {f['confidence_score']}%",
                body_style,
            ))
            story.append(Paragraph(
                f"Domain: {safe_dom} | IP: {xml_escape(str(f.get('resolved_ip') or 'N/A'))} | Registrar: {safe_reg} | Evidence: {reasons}",
                body_style,
            ))
            story.append(Spacer(1, 6))

        story.append(Paragraph("3. 150-Category Taxonomy Distribution (Active Matches)", h2_style))
        matched_cats = [c for c in dataset["all_150_category_statistics"] if c["count"] > 0]
        if matched_cats:
            cat_rows = [["ID", "Group", "Category", "Count"]] + [
                [str(c["category_id"]), c["group_code"], c["name"], str(c["count"])] for c in matched_cats[:40]
            ]
        else:
            cat_rows = [["ID", "Group", "Category", "Count"], ["150", "L", "Unknown or Unclassified", "0"]]
        cat_table = Table(cat_rows, colWidths=[45, 55, 290, 60])
        cat_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#22252A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#E5E7EB")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#9299A3")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(cat_table)
        doc.build(story)

    size_bytes = file_path.stat().st_size
    report = Report(
        title=title,
        report_scope=scope,
        format=fmt_lower,
        scan_id=scan_id,
        bulk_job_id=bulk_job_id,
        file_path=str(file_path),
        file_size_bytes=size_bytes,
        summary_stats=dataset["executive_summary"],
        generated_by=user_id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
