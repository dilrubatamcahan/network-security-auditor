"""
ReportLab kullanarak PDF rapor üretici.
Profesyonel, renk kodlu güvenlik denetim raporu oluşturur.
"""

from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

# ---------------------------------------------------------------------------
# Renk paleti
# ---------------------------------------------------------------------------
C_CRITICAL = colors.HexColor("#C0392B")
C_HIGH     = colors.HexColor("#E67E22")
C_MEDIUM   = colors.HexColor("#F1C40F")
C_LOW      = colors.HexColor("#27AE60")
C_PASS     = colors.HexColor("#2ECC71")
C_HEADER   = colors.HexColor("#2C3E50")
C_ACCENT   = colors.HexColor("#2980B9")
C_LIGHT    = colors.HexColor("#ECF0F1")

SEV_TR  = {"CRITICAL": "KRİTİK", "HIGH": "YÜKSEK", "MEDIUM": "ORTA", "LOW": "DÜŞÜK"}
STAT_TR = {"PASS": "GEÇTİ", "FAIL": "BAŞARISIZ", "WARN": "UYARI"}


def _severity_color(severity: str) -> colors.Color:
    return {
        "CRITICAL": C_CRITICAL,
        "HIGH":     C_HIGH,
        "MEDIUM":   C_MEDIUM,
        "LOW":      C_LOW,
    }.get(severity, colors.grey)


def _status_color(status: str) -> colors.Color:
    return C_PASS if status == "PASS" else (
        C_MEDIUM if status == "WARN" else C_CRITICAL
    )


def _risk_label(total_score: int) -> tuple[str, colors.Color]:
    if total_score == 0:
        return "GÜVENLİ", C_PASS
    elif total_score <= 20:
        return "DÜŞÜK RİSK", C_LOW
    elif total_score <= 50:
        return "ORTA RİSK", C_MEDIUM
    elif total_score <= 100:
        return "YÜKSEK RİSK", C_HIGH
    else:
        return "KRİTİK RİSK", C_CRITICAL


# ---------------------------------------------------------------------------
# Genel API
# ---------------------------------------------------------------------------

def generate_report(results: list[dict], device_info: dict, output_path: str) -> str:
    """
    results     : checks.run_all_checks() çıktısı
    device_info : { hostname, ip, auditor, device_type }
    output_path : PDF'nin kaydedileceği yol

    output_path döner.
    """
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2*cm, leftMargin=2*cm,
        topMargin=2*cm,   bottomMargin=2*cm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", fontSize=20, textColor=colors.white,
                                  alignment=TA_CENTER, fontName="Helvetica-Bold",
                                  spaceAfter=4)
    sub_style   = ParagraphStyle("sub",   fontSize=11, textColor=colors.white,
                                  alignment=TA_CENTER, fontName="Helvetica",
                                  spaceAfter=2)
    h2_style    = ParagraphStyle("h2",    fontSize=13, textColor=C_HEADER,
                                  fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6)
    body_style  = ParagraphStyle("body",  fontSize=9,  textColor=colors.black,
                                  fontName="Helvetica", leading=13)
    small_style = ParagraphStyle("small", fontSize=8,  textColor=colors.grey,
                                  fontName="Helvetica-Oblique")

    total_score = sum(r["score"] for r in results)
    risk_label, risk_color = _risk_label(total_score)
    passed  = sum(1 for r in results if r["status"] == "PASS")
    failed  = sum(1 for r in results if r["status"] == "FAIL")
    warned  = sum(1 for r in results if r["status"] == "WARN")

    story = []

    # ---- Kapak banner'ı ----
    banner_data = [[Paragraph("AĞ GÜVENLİK DENETİM RAPORU", title_style)],
                   [Paragraph(f"Cihaz: {device_info.get('hostname','N/A')}  |  "
                              f"IP: {device_info.get('ip','N/A')}  |  "
                              f"Tarih: {datetime.now().strftime('%Y-%m-%d %H:%M')}", sub_style)]]
    banner_table = Table(banner_data, colWidths=[17*cm])
    banner_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), C_HEADER),
        ("TOPPADDING",    (0,0), (-1,-1), 14),
        ("BOTTOMPADDING", (0,0), (-1,-1), 14),
        ("ROUNDEDCORNERS", [6]),
    ]))
    story.append(banner_table)
    story.append(Spacer(1, 0.5*cm))

    # ---- Yönetici Özeti ----
    story.append(Paragraph("Yönetici Özeti", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    summary_data = [
        ["Risk Puanı", "Risk Seviyesi", "Kontrol Sayısı", "GEÇTİ", "BAŞARISIZ", "UYARI"],
        [str(total_score), risk_label, str(len(results)),
         str(passed), str(failed), str(warned)],
    ]
    summary_table = Table(summary_data, colWidths=[3*cm]*6)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0), C_HEADER),
        ("TEXTCOLOR",   (0,0), (-1,0), colors.white),
        ("BACKGROUND",  (1,1), (1,1), risk_color),
        ("TEXTCOLOR",   (1,1), (1,1), colors.white),
        ("BACKGROUND",  (3,1), (3,1), C_PASS),
        ("TEXTCOLOR",   (3,1), (3,1), colors.white),
        ("BACKGROUND",  (4,1), (4,1), C_CRITICAL if failed else C_PASS),
        ("TEXTCOLOR",   (4,1), (4,1), colors.white),
        ("ALIGN",       (0,0), (-1,-1), "CENTER"),
        ("FONTNAME",    (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTNAME",    (0,1), (-1,1), "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 10),
        ("GRID",        (0,0), (-1,-1), 0.5, colors.white),
        ("TOPPADDING",  (0,0), (-1,-1), 8),
        ("BOTTOMPADDING",(0,0),(-1,-1), 8),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 0.5*cm))

    # ---- Cihaz Bilgileri ----
    story.append(Paragraph("Cihaz Bilgileri", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.2*cm))
    dev_rows = [
        ["Hostname",      device_info.get("hostname",    "N/A")],
        ["IP Adresi",     device_info.get("ip",          "N/A")],
        ["Cihaz Türü",    device_info.get("device_type", "N/A")],
        ["Denetçi",       device_info.get("auditor",     "N/A")],
        ["Denetim Tarihi", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
    ]
    dev_table = Table(dev_rows, colWidths=[5*cm, 12*cm])
    dev_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (0,-1), C_LIGHT),
        ("FONTNAME",    (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("GRID",        (0,0), (-1,-1), 0.5, colors.lightgrey),
        ("TOPPADDING",  (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(dev_table)
    story.append(Spacer(1, 0.5*cm))

    # ---- Ayrıntılı Bulgular ----
    story.append(Paragraph("Ayrıntılı Bulgular", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    for i, r in enumerate(results, 1):
        sev_col   = _severity_color(r["severity"])
        stat_col  = _status_color(r["status"])
        sev_label  = SEV_TR.get(r["severity"], r["severity"])
        stat_label = STAT_TR.get(r["status"],  r["status"])

        header_row = [
            Paragraph(f"<b>{i}. {r['name']}</b>", body_style),
            Paragraph(f"<b>{sev_label}</b>", ParagraphStyle(
                "sev", fontSize=9, textColor=colors.white,
                fontName="Helvetica-Bold", alignment=TA_CENTER)),
            Paragraph(f"<b>{stat_label}</b>", ParagraphStyle(
                "stat", fontSize=9, textColor=colors.white,
                fontName="Helvetica-Bold", alignment=TA_CENTER)),
            Paragraph(f"<b>+{r['score']}</b>", ParagraphStyle(
                "sc", fontSize=9, textColor=colors.white,
                fontName="Helvetica-Bold", alignment=TA_CENTER)),
        ]
        detail_row = [
            Paragraph(r["detail"], body_style), "", "", ""
        ]
        rows = [header_row, detail_row]
        if r.get("recommendation"):
            rows.append([
                Paragraph(f"Öneri: {r['recommendation']}", small_style),
                "", "", ""
            ])

        check_table = Table(rows, colWidths=[10*cm, 2.5*cm, 2.5*cm, 2*cm])
        style_cmds = [
            ("BACKGROUND",   (0,0), (-1,0), C_LIGHT),
            ("BACKGROUND",   (1,0), (1,0), sev_col),
            ("BACKGROUND",   (2,0), (2,0), stat_col),
            ("BACKGROUND",   (3,0), (3,0), C_ACCENT),
            ("SPAN",         (0,1), (-1,1)),
            ("BACKGROUND",   (0,1), (-1,1), colors.white),
            ("FONTSIZE",     (0,0), (-1,-1), 9),
            ("GRID",         (0,0), (-1,-1), 0.5, colors.lightgrey),
            ("TOPPADDING",   (0,0), (-1,-1), 5),
            ("BOTTOMPADDING",(0,0), (-1,-1), 5),
            ("LEFTPADDING",  (0,0), (-1,-1), 7),
            ("VALIGN",       (0,0), (-1,-1), "MIDDLE"),
        ]
        if r.get("recommendation"):
            style_cmds += [
                ("SPAN",       (0,2), (-1,2)),
                ("BACKGROUND", (0,2), (-1,2), colors.HexColor("#FDFEFE")),
            ]
        check_table.setStyle(TableStyle(style_cmds))
        story.append(KeepTogether([check_table, Spacer(1, 0.25*cm)]))

    # ---- Önem derecesine göre bulgular tablosu ----
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Önem Derecesine Göre Bulgular", h2_style))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        items = [r for r in results if r["severity"] == sev and r["status"] != "PASS"]
        if not items:
            continue
        story.append(Paragraph(f"<b>{SEV_TR[sev]}</b>", ParagraphStyle(
            "sevh", fontSize=10, textColor=_severity_color(sev),
            fontName="Helvetica-Bold", spaceBefore=6)))
        for r in items:
            story.append(Paragraph(f"• {r['name']}: {r['detail']}", body_style))
        story.append(Spacer(1, 0.2*cm))

    # ---- Dipnot ----
    story.append(Spacer(1, cm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.grey))
    story.append(Paragraph(
        "Ağ Güvenlik Denetçisi tarafından üretilmiştir — yalnızca yetkili kullanım içindir.",
        small_style))

    doc.build(story)
    return output_path
