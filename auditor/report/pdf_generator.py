from datetime import datetime
from typing import List
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable,
)
from reportlab.platypus.flowables import KeepTogether
from auditor.models import AuditReport, CheckResult, Status, Severity, ISO27001_LABELS

# ── Palette ────────────────────────────────────────────────────────────────────
C_DARK   = colors.HexColor("#1a2332")
C_ACCENT = colors.HexColor("#0052cc")
C_PASS   = colors.HexColor("#0a7b45")
C_FAIL   = colors.HexColor("#c0392b")
C_WARN   = colors.HexColor("#d68910")
C_ERROR  = colors.HexColor("#7f8c8d")
C_LIGHT  = colors.HexColor("#f4f6f9")
C_BORDER = colors.HexColor("#dce3ec")

STATUS_COLOR = {
    Status.PASS:  C_PASS,
    Status.FAIL:  C_FAIL,
    Status.WARN:  C_WARN,
    Status.ERROR: C_ERROR,
}


def _styles():
    base = getSampleStyleSheet()
    custom = {
        "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=22, textColor=C_DARK, spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", fontName="Helvetica", fontSize=11, textColor=colors.HexColor("#4a5568"), spaceAfter=2),
        "section": ParagraphStyle("section", fontName="Helvetica-Bold", fontSize=13, textColor=C_ACCENT, spaceBefore=14, spaceAfter=6),
        "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9, textColor=C_DARK, leading=13),
        "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, textColor=colors.HexColor("#4a5568"), leading=11),
        "bold": ParagraphStyle("bold", fontName="Helvetica-Bold", fontSize=9, textColor=C_DARK),
        "mono": ParagraphStyle("mono", fontName="Courier", fontSize=8, textColor=C_DARK, leading=11),
        "caption": ParagraphStyle("caption", fontName="Helvetica-Oblique", fontSize=8, textColor=colors.HexColor("#718096")),
    }
    return custom


def _status_badge(status: Status) -> Paragraph:
    c = STATUS_COLOR[status]
    s = _styles()
    label = status.value
    return Paragraph(
        f'<font color="{c.hexval()}" name="Helvetica-Bold"><b> {label} </b></font>',
        s["bold"]
    )


def _score_color(score: float) -> colors.Color:
    if score >= 80:
        return C_PASS
    elif score >= 50:
        return C_WARN
    return C_FAIL


def _build_cover(report: AuditReport, styles) -> List:
    elements = []
    elements.append(Spacer(1, 30 * mm))
    elements.append(HRFlowable(width="100%", thickness=3, color=C_ACCENT))
    elements.append(Spacer(1, 8 * mm))
    elements.append(Paragraph("RAPPORT D'AUDIT DE CONFORMITÉ", styles["title"]))
    elements.append(Paragraph("ANSSI RGS · ISO 27001:2022", styles["subtitle"]))
    elements.append(Spacer(1, 6 * mm))
    elements.append(HRFlowable(width="100%", thickness=1, color=C_BORDER))
    elements.append(Spacer(1, 20 * mm))

    score = report.compliance_score
    sc = _score_color(score)
    score_data = [
        [Paragraph(f'<font color="{sc.hexval()}" size="36"><b>{score}%</b></font>', styles["title"])],
        [Paragraph("Score de conformité global", styles["subtitle"])],
    ]
    elements.append(Table(score_data, colWidths=[160 * mm], style=TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ])))
    elements.append(Spacer(1, 20 * mm))

    meta = [
        ["Hôte audité", report.hostname],
        ["Date d'audit", report.date.strftime("%d/%m/%Y %H:%M")],
        ["Contrôles effectués", str(report.total)],
        ["Conformes", str(report.passed)],
        ["Non conformes", str(report.failed)],
        ["Avertissements", str(report.warnings)],
        ["Erreurs d'exécution", str(report.errors)],
    ]
    meta_table = Table(
        [[Paragraph(k, styles["bold"]), Paragraph(v, styles["body"])] for k, v in meta],
        colWidths=[55 * mm, 100 * mm],
    )
    meta_table.setStyle(TableStyle([
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [C_LIGHT, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 10 * mm))
    elements.append(Paragraph(
        "Ce rapport a été généré automatiquement par l'outil d'audit ANSSI RGS. "
        "Les résultats doivent être interprétés dans leur contexte opérationnel.",
        styles["caption"]
    ))
    elements.append(PageBreak())
    return elements


def _build_summary(report: AuditReport, styles) -> List:
    elements = []
    elements.append(Paragraph("Résumé exécutif", styles["section"]))

    high_fails = report.high_failures
    if high_fails:
        elements.append(Paragraph(
            f"⚠ {len(high_fails)} contrôle(s) de sévérité HAUTE en échec — action immédiate requise.",
            styles["bold"]
        ))
        elements.append(Spacer(1, 4 * mm))
        rows = [["ID", "Contrôle", "Détails"]]
        for r in high_fails:
            rows.append([
                Paragraph(r.id, styles["mono"]),
                Paragraph(r.title, styles["bold"]),
                Paragraph(r.details[:100] + ("…" if len(r.details) > 100 else ""), styles["small"]),
            ])
        t = Table(rows, colWidths=[25 * mm, 55 * mm, 85 * mm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), C_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#fff5f5"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
    else:
        elements.append(Paragraph("Aucun contrôle de sévérité HAUTE en échec.", styles["body"]))
    elements.append(PageBreak())
    return elements


def _build_findings(report: AuditReport, styles) -> List:
    elements = []
    categories = {}
    for r in report.results:
        categories.setdefault(r.category, []).append(r)

    for cat, results in categories.items():
        elements.append(Paragraph(cat, styles["section"]))
        for r in results:
            sc = STATUS_COLOR[r.status]
            sev_color = {Severity.HIGH: C_FAIL, Severity.MEDIUM: C_WARN, Severity.LOW: C_PASS}
            sv_c = sev_color.get(r.severity, C_ERROR)
            iso_text = " · ".join(
                f"{ctrl} ({ISO27001_LABELS.get(ctrl, '')})" for ctrl in r.iso27001_controls
            )
            header = Table([[
                Paragraph(f'<font color="{sc.hexval()}"><b>[{r.status.value}]</b></font> {r.id} — {r.title}', styles["bold"]),
                Paragraph(f'<font color="{sv_c.hexval()}"><b>{r.severity.value}</b></font>', styles["bold"]),
            ]], colWidths=[140 * mm, 25 * mm])
            header.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), C_LIGHT),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                ("RIGHTPADDING", (1, 0), (1, 0), 6),
            ]))
            detail_rows = [
                [Paragraph("Constat", styles["bold"]), Paragraph(r.details, styles["small"])],
            ]
            if r.status != Status.PASS:
                detail_rows.append(
                    [Paragraph("Recommandation", styles["bold"]), Paragraph(r.recommendation, styles["small"])]
                )
            if iso_text:
                detail_rows.append(
                    [Paragraph("ISO 27001", styles["bold"]), Paragraph(iso_text, styles["small"])]
                )
            body = Table(detail_rows, colWidths=[30 * mm, 135 * mm])
            body.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#fafbfc")]),
            ]))
            elements.append(KeepTogether([header, body, Spacer(1, 3 * mm)]))
        elements.append(Spacer(1, 3 * mm))
    elements.append(PageBreak())
    return elements


def _build_iso_mapping(report: AuditReport, styles) -> List:
    elements = []
    elements.append(Paragraph("Mapping ISO 27001:2022", styles["section"]))
    elements.append(Paragraph(
        "Tableau de correspondance entre les contrôles RGS audités et les exigences ISO 27001:2022.",
        styles["body"]
    ))
    elements.append(Spacer(1, 4 * mm))

    mapping: dict = {}
    for r in report.results:
        for ctrl in r.iso27001_controls:
            mapping.setdefault(ctrl, []).append(r)

    rows = [["Contrôle ISO 27001", "Intitulé", "Checks RGS associés", "Statut global"]]
    for ctrl in sorted(mapping.keys()):
        checks = mapping[ctrl]
        statuses = [c.status for c in checks]
        if Status.FAIL in statuses:
            overall = "FAIL"
            oc = C_FAIL
        elif Status.WARN in statuses:
            overall = "WARN"
            oc = C_WARN
        elif Status.ERROR in statuses:
            overall = "ERROR"
            oc = C_ERROR
        else:
            overall = "PASS"
            oc = C_PASS
        check_ids = ", ".join(c.id for c in checks)
        rows.append([
            Paragraph(ctrl, styles["bold"]),
            Paragraph(ISO27001_LABELS.get(ctrl, ""), styles["small"]),
            Paragraph(check_ids, styles["mono"]),
            Paragraph(f'<font color="{oc.hexval()}"><b>{overall}</b></font>', styles["bold"]),
        ])

    t = Table(rows, colWidths=[22 * mm, 52 * mm, 70 * mm, 21 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_LIGHT, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(t)
    return elements


def generate(report: AuditReport, output_path: str) -> None:
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title="Rapport Audit ANSSI RGS",
        author="ANSSI RGS Auditor",
    )
    styles = _styles()
    story = []
    story += _build_cover(report, styles)
    story += _build_summary(report, styles)
    story += _build_findings(report, styles)
    story += _build_iso_mapping(report, styles)
    doc.build(story)
