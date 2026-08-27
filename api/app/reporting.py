import base64
import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Circle, Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABELS = {
    "es": {
        "critical": "Critica",
        "high": "Alta",
        "medium": "Media",
        "low": "Baja",
        "info": "Informativa",
    },
    "en": {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Informational",
    },
}
SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#16a34a"),
    "info": colors.HexColor("#2563eb"),
}

STATUS_LABELS = {
    "es": {
        "open": "Abierto",
        "triaged": "Triage",
        "accepted": "Aceptado",
        "fixed": "Corregido",
        "false_positive": "Falso positivo",
    },
    "en": {
        "open": "Open",
        "triaged": "Triaged",
        "accepted": "Accepted",
        "fixed": "Fixed",
        "false_positive": "False positive",
    },
}
STATUS_CHART_LABELS = {
    "es": {
        "open": "Abierto",
        "triaged": "Triage",
        "accepted": "Aceptado",
        "fixed": "Corregido",
        "false_positive": "Falso +",
    },
    "en": {
        "open": "Open",
        "triaged": "Triaged",
        "accepted": "Accepted",
        "fixed": "Fixed",
        "false_positive": "False +",
    },
}
STATUS_COLORS = {
    "open": colors.HexColor("#ef4444"),
    "triaged": colors.HexColor("#f59e0b"),
    "accepted": colors.HexColor("#8b5cf6"),
    "fixed": colors.HexColor("#10b981"),
    "false_positive": colors.HexColor("#64748b"),
}

PRIORITY_BUCKET_LABELS = {
    "es": {
        "today": "Hoy (SLA vencido)",
        "this_week": "Esta semana",
        "next_cycle": "Proximo ciclo de mantenimiento",
    },
    "en": {
        "today": "Today (SLA overdue)",
        "this_week": "This week",
        "next_cycle": "Next maintenance cycle",
    },
}
PRIORITY_BUCKET_ORDER = ("today", "this_week", "next_cycle")

RISK_POSTURE_LABELS = {
    "es": {"critical": "Critico", "high": "Alto", "medium": "Medio", "low": "Bajo"},
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
}

ASSET_TYPE_LABELS = {
    "es": {
        "api": "API",
        "web_app": "Aplicacion web",
        "host": "Host",
        "mobile_app": "Aplicacion movil",
        "network": "Red",
        "cloud": "Nube",
        "database": "Base de datos",
        "iot": "IoT",
        "unclassified": "Sin clasificar",
    },
    "en": {
        "api": "API",
        "web_app": "Web application",
        "host": "Host",
        "mobile_app": "Mobile app",
        "network": "Network",
        "cloud": "Cloud",
        "database": "Database",
        "iot": "IoT",
        "unclassified": "Unclassified",
    },
}

TACTIC_LABELS_ES = {
    "Reconnaissance": "Reconocimiento",
    "Resource Development": "Desarrollo de recursos",
    "Initial Access": "Acceso inicial",
    "Execution": "Ejecucion",
    "Persistence": "Persistencia",
    "Privilege Escalation": "Escalamiento de privilegios",
    "Defense Evasion": "Evasion de defensas",
    "Credential Access": "Acceso a credenciales",
    "Discovery": "Descubrimiento",
    "Lateral Movement": "Movimiento lateral",
    "Collection": "Recoleccion",
    "Command And Control": "Comando y control",
    "Command and Control": "Comando y control",
    "Exfiltration": "Exfiltracion",
    "Impact": "Impacto",
}

REPORT_VARIANTS = {
    "es": {
        "executive": {
            "cover_title": "Informe Ejecutivo de Vulnerabilidades",
            "cover_label": "Informe Ejecutivo",
            "description": "Documento orientado a direccion y tomadores de decision.",
        },
        "technical": {
            "cover_title": "Informe Tecnico de Vulnerabilidades",
            "cover_label": "Informe Tecnico",
            "description": "Documento orientado a equipos de remediacion y analistas tecnicos.",
        },
    },
    "en": {
        "executive": {
            "cover_title": "Executive Vulnerability Report",
            "cover_label": "Executive Report",
            "description": "Document oriented to leadership and decision makers.",
        },
        "technical": {
            "cover_title": "Technical Vulnerability Report",
            "cover_label": "Technical Report",
            "description": "Document oriented to remediation teams and technical analysts.",
        },
    },
}

STRINGS = {
    "es": {
        "doc_confidential": "Documento confidencial",
        "doc_confidential_full": "Documento confidencial. Uso interno del cliente.",
        "process_default": "PROCESO GESTION DE SOC-NOC",
        "report_name_default_executive": "Informe de SOC",
        "report_name_default_technical": "Informe Tecnico de SOC",
        "label_code": "Codigo",
        "label_version": "Version",
        "label_date": "Fecha",
        "label_page": "Pagina",
        "footer_generated_default": "Informe generado por CYWEX",
        "page_label": "Pagina {n}",
        "technical_banner": "INFORME TECNICO",
        "toc_title": "Tabla de contenido",
        "section_intro": "INTRODUCCION",
        "section_scope": "ALCANCE",
        "section_methodology": "METODOLOGIA",
        "section_filters": "CRITERIOS DE EXPORTACION",
        "section_kpis": "KPIS Y GRAFICAS",
        "section_coverage": "COBERTURA DEL ANALISIS",
        "section_trend": "TENDENCIA (EVOLUCION)",
        "section_matrix": "MATRIZ DE HALLAZGOS",
        "section_priority": "MATRIZ DE PRIORIZACION DE REMEDIACION",
        "section_detail": "DETALLE TECNICO DE HALLAZGOS",
        "section_posture": "RESUMEN DE LA POSTURA DE SEGURIDAD",
        "section_impact": "IMPACTO AL NEGOCIO",
        "section_recommendations": "RECOMENDACIONES ESTRATEGICAS",
        "section_summary_exec": "Resumen gerencial",
        "section_dashboard_exec": "Resumen gerencial - KPIs y graficas",
        "dashboard_note": (
            "Vista consolidada para seguimiento gerencial. No incluye detalle tecnico, evidencia ni plan "
            "de remediacion por vulnerabilidad."
        ),
        "no_custom_content": "No se proporciono contenido personalizado para esta seccion.",
        "no_filters_applied": "No se aplicaron filtros. El reporte contempla todos los hallazgos del proyecto.",
        "filters_label_severity": "Severidad",
        "filters_label_status": "Estado",
        "filters_from": "Desde",
        "filters_to": "Hasta",
        "filters_applied_heading": "Filtros aplicados",
        "filters_none_note": "Sin filtros adicionales. El PDF incluye todo el proyecto.",
        "methodology_tools": "Herramientas utilizadas: {tools}.",
        "methodology_window": "Ventana de escaneo cubierta: {date_from} a {date_to}.",
        "methodology_scans_total": "Escaneos considerados en este informe: {n}.",
        "coverage_detail": "{with_findings} de {registered} activos registrados presentan hallazgos evaluados en este informe.",
        "coverage_gauge_label": "Cobertura de activos evaluados",
        "trend_no_data": "Sin {noun} en el periodo anterior para comparar.",
        "trend_increase": "aumentaron",
        "trend_decrease": "se redujeron",
        "trend_stable": "se mantuvieron",
        "trend_sentence": "Los {noun} {direction} un {pct}% respecto al periodo anterior.",
        "noun_findings_total": "hallazgos totales",
        "noun_high_risk": "hallazgos de riesgo alto/critico",
        "trend_comparison_period": " Periodo de comparacion: {date_from} a {date_to}.",
        "trend_table_metric": "Metrica",
        "trend_table_current": "Periodo actual",
        "trend_table_previous": "Periodo anterior",
        "trend_table_variation": "Variacion",
        "trend_row_findings": "Hallazgos totales",
        "trend_row_high_risk": "Riesgo alto/critico",
        "na": "N/D",
        "priority_intro": "Hallazgos abiertos clasificados segun el SLA de remediacion vigente por severidad.",
        "priority_table_finding": "Hallazgo",
        "priority_table_asset": "Activo",
        "priority_table_severity": "Severidad",
        "priority_table_due": "Vence",
        "kpi_findings": "Hallazgos",
        "kpi_high_risk": "Riesgo alto/critico",
        "kpi_assets_impacted": "Activos impactados",
        "kpi_open": "Abiertos",
        "kpi_findings_total": "Hallazgos totales",
        "kpi_assets": "Activos",
        "kpi_pending": "Pendientes",
        "top_assets_heading": "Activos con mayor exposicion",
        "top_assets_table_asset": "Activo",
        "top_assets_table_findings": "Hallazgos",
        "top_assets_table_max_severity": "Mayor severidad",
        "top_assets_no_data": "Sin datos",
        "highlights_table_finding": "Hallazgo",
        "highlights_table_asset": "Activo",
        "highlights_table_severity": "Severidad",
        "highlights_table_status": "Estado",
        "matrix_table_date": "Fecha",
        "matrix_table_asset": "Activo",
        "matrix_table_finding": "Hallazgo",
        "matrix_table_severity": "Severidad",
        "matrix_table_status": "Estado",
        "detail_no_findings": "No hay hallazgos registrados para los filtros seleccionados.",
        "detail_severity": "Severidad",
        "detail_status": "Estado",
        "detail_asset": "Activo",
        "detail_uri": "URI",
        "detail_cwe": "CWE",
        "detail_owasp": "OWASP",
        "detail_cvss": "CVSS",
        "detail_rule": "Regla",
        "detail_created": "Creado",
        "detail_updated": "Actualizado",
        "detail_description": "Descripcion",
        "detail_no_description": "Sin descripcion.",
        "detail_recommendation": "Recomendacion",
        "detail_no_recommendation": "Sin recomendacion registrada.",
        "detail_references": "Referencias",
        "detail_finding_fallback": "Hallazgo {n}",
        "attack_evidence_label": "Evidencia (MITRE ATT&amp;CK)",
        "attack_tactics_label": "Tacticas",
        "attack_risk_label": "Riesgo compuesto",
        "cover_confidentiality_default": "Documento confidencial para uso del cliente.",
        "cover_technical_kicker": "Documento orientado a equipos tecnicos y de remediacion.",
        "cover_directed_to": "Dirigido a",
        "cover_project": "Proyecto",
        "cover_prepared_by": "Preparado por",
        "cover_version": "Version",
        "cover_date": "Fecha",
        "cover_client": "Cliente",
        "chart_severity_distribution": "Distribucion por severidad",
        "chart_status_distribution": "Distribucion por estado",
        "chart_assets_by_severity": "Activos afectados por severidad",
        "chart_top_assets": "Activos con mayor exposicion",
        "chart_asset_type_distribution": "Distribucion por tipo de activo",
        "chart_top_assets_critical": "Top 5 activos - Critico",
        "chart_top_assets_high_medium": "Top 5 activos - Alto y Medio",
        "chart_monthly_trend": "Tendencia mensual por severidad",
        "chart_no_name": "Sin nombre",
        "chart_no_data": "Sin datos",
        "total_assets_affected": "Total de activos afectados",
        "section_known_exploited": "HALLAZGOS CON INDICIOS DE EXPLOTACION CONOCIDA",
        "known_exploited_intro": (
            "Estos hallazgos mencionan senales de explotacion activa (exploit, PoC, RCE) en su descripcion o "
            "referencias, segun el analisis interno del sistema. No corresponden a un feed oficial de "
            "inteligencia de amenazas."
        ),
        "known_exploited_no_data": "No se identificaron hallazgos con indicios de explotacion conocida en este periodo.",
        "known_exploited_table_finding": "Hallazgo",
        "known_exploited_table_asset": "Activo",
        "known_exploited_table_severity": "Severidad",
        "known_exploited_table_cvss": "CVSS",
        "section_exec_priority": "PRIORIZACION DE REMEDIACION",
        "exec_priority_intro": "Resumen de hallazgos abiertos clasificados por urgencia de remediacion segun el SLA vigente.",
        "posture_sentence": (
            "El nivel de riesgo general del proyecto se clasifica como {level}. Se identificaron {total} "
            "hallazgos sobre {assets} activos evaluados, de los cuales {high_risk} corresponden a severidad "
            "alta o critica y requieren atencion prioritaria.{coverage_sentence}"
        ),
        "posture_coverage_sentence": " La evaluacion cubrio el {pct}% de los activos registrados en el proyecto.",
        "business_impact_with_risk": (
            "La explotacion de los {critical} hallazgos criticos y {high} hallazgos altos identificados "
            "podria derivar en interrupcion de servicio, acceso no autorizado a informacion sensible o "
            "perdida de integridad de los sistemas evaluados{asset_clause}. Se recomienda tratarlos como "
            "prioridad de negocio y no unicamente como tarea tecnica."
        ),
        "business_impact_asset_clause": ", incluyendo el activo con mayor exposicion ({name})",
        "business_impact_low": (
            "No se identificaron hallazgos de severidad critica o alta en el periodo evaluado. El riesgo de "
            "impacto directo al negocio se mantiene bajo, sujeto al seguimiento continuo de los hallazgos de "
            "severidad media y baja."
        ),
        "reco_overdue": "Priorizar de inmediato los {n} hallazgos con SLA de remediacion vencido.",
        "reco_high_level": (
            "Asignar responsables y ventanas de mantenimiento dedicadas para el cierre de hallazgos "
            "criticos y altos en el corto plazo."
        ),
        "reco_open_followup": (
            "Dar seguimiento a los {n} hallazgos abiertos, en triage o aceptados mediante revisiones "
            "periodicas con los equipos responsables."
        ),
        "reco_recurring": "Mantener un ciclo recurrente de evaluacion para verificar la efectividad de las remediaciones aplicadas.",
        "summary_auto_technical": (
            "La muestra tecnica analizada incluye {total} hallazgos distribuidos en {assets} activos. "
            "De ellos, {high_risk} corresponden a riesgo alto o critico y {open_total} permanecen abiertos, "
            "en triage o aceptados."
        ),
        "summary_auto_executive": (
            "El proyecto presenta {total} hallazgos sobre {assets} activos evaluados. Se identifican "
            "{high_risk} hallazgos de riesgo alto o critico y {open_total} requieren seguimiento de remediacion."
        ),
    },
    "en": {
        "doc_confidential": "Confidential document",
        "doc_confidential_full": "Confidential document. For internal client use only.",
        "process_default": "SOC-NOC MANAGEMENT PROCESS",
        "report_name_default_executive": "SOC Report",
        "report_name_default_technical": "SOC Technical Report",
        "label_code": "Code",
        "label_version": "Version",
        "label_date": "Date",
        "label_page": "Page",
        "footer_generated_default": "Report generated by CYWEX",
        "page_label": "Page {n}",
        "technical_banner": "TECHNICAL REPORT",
        "toc_title": "Table of contents",
        "section_intro": "INTRODUCTION",
        "section_scope": "SCOPE",
        "section_methodology": "METHODOLOGY",
        "section_filters": "EXPORT CRITERIA",
        "section_kpis": "KPIS AND CHARTS",
        "section_coverage": "ANALYSIS COVERAGE",
        "section_trend": "TREND (EVOLUTION)",
        "section_matrix": "FINDINGS MATRIX",
        "section_priority": "REMEDIATION PRIORITY MATRIX",
        "section_detail": "TECHNICAL FINDINGS DETAIL",
        "section_posture": "SECURITY POSTURE SUMMARY",
        "section_impact": "BUSINESS IMPACT",
        "section_recommendations": "STRATEGIC RECOMMENDATIONS",
        "section_summary_exec": "Management summary",
        "section_dashboard_exec": "Management summary - KPIs and charts",
        "dashboard_note": (
            "Consolidated view for management tracking. Does not include technical detail, evidence, or "
            "per-vulnerability remediation plan."
        ),
        "no_custom_content": "No custom content was provided for this section.",
        "no_filters_applied": "No filters were applied. The report includes all findings in the project.",
        "filters_label_severity": "Severity",
        "filters_label_status": "Status",
        "filters_from": "From",
        "filters_to": "To",
        "filters_applied_heading": "Filters applied",
        "filters_none_note": "No additional filters. The PDF includes the entire project.",
        "methodology_tools": "Tools used: {tools}.",
        "methodology_window": "Scan window covered: {date_from} to {date_to}.",
        "methodology_scans_total": "Scans considered in this report: {n}.",
        "coverage_detail": "{with_findings} of {registered} registered assets have findings evaluated in this report.",
        "coverage_gauge_label": "Assets coverage evaluated",
        "trend_no_data": "No {noun} in the previous period to compare.",
        "trend_increase": "increased",
        "trend_decrease": "decreased",
        "trend_stable": "remained stable",
        "trend_sentence": "{noun} {direction} {pct}% compared to the previous period.",
        "noun_findings_total": "Total findings",
        "noun_high_risk": "High/critical risk findings",
        "trend_comparison_period": " Comparison period: {date_from} to {date_to}.",
        "trend_table_metric": "Metric",
        "trend_table_current": "Current period",
        "trend_table_previous": "Previous period",
        "trend_table_variation": "Variation",
        "trend_row_findings": "Total findings",
        "trend_row_high_risk": "High/critical risk",
        "na": "N/A",
        "priority_intro": "Open findings classified by the current remediation SLA per severity.",
        "priority_table_finding": "Finding",
        "priority_table_asset": "Asset",
        "priority_table_severity": "Severity",
        "priority_table_due": "Due",
        "kpi_findings": "Findings",
        "kpi_high_risk": "High/critical risk",
        "kpi_assets_impacted": "Impacted assets",
        "kpi_open": "Open",
        "kpi_findings_total": "Total findings",
        "kpi_assets": "Assets",
        "kpi_pending": "Pending",
        "top_assets_heading": "Assets with highest exposure",
        "top_assets_table_asset": "Asset",
        "top_assets_table_findings": "Findings",
        "top_assets_table_max_severity": "Highest severity",
        "top_assets_no_data": "No data",
        "highlights_table_finding": "Finding",
        "highlights_table_asset": "Asset",
        "highlights_table_severity": "Severity",
        "highlights_table_status": "Status",
        "matrix_table_date": "Date",
        "matrix_table_asset": "Asset",
        "matrix_table_finding": "Finding",
        "matrix_table_severity": "Severity",
        "matrix_table_status": "Status",
        "detail_no_findings": "No findings recorded for the selected filters.",
        "detail_severity": "Severity",
        "detail_status": "Status",
        "detail_asset": "Asset",
        "detail_uri": "URI",
        "detail_cwe": "CWE",
        "detail_owasp": "OWASP",
        "detail_cvss": "CVSS",
        "detail_rule": "Rule",
        "detail_created": "Created",
        "detail_updated": "Updated",
        "detail_description": "Description",
        "detail_no_description": "No description.",
        "detail_recommendation": "Recommendation",
        "detail_no_recommendation": "No recommendation recorded.",
        "detail_references": "References",
        "detail_finding_fallback": "Finding {n}",
        "attack_evidence_label": "Evidence (MITRE ATT&amp;CK)",
        "attack_tactics_label": "Tactics",
        "attack_risk_label": "Composite risk",
        "cover_confidentiality_default": "Confidential document for client use.",
        "cover_technical_kicker": "Document oriented to technical and remediation teams.",
        "cover_directed_to": "Addressed to",
        "cover_project": "Project",
        "cover_prepared_by": "Prepared by",
        "cover_version": "Version",
        "cover_date": "Date",
        "cover_client": "Client",
        "chart_severity_distribution": "Distribution by severity",
        "chart_status_distribution": "Distribution by status",
        "chart_assets_by_severity": "Assets affected by severity",
        "chart_top_assets": "Assets with highest exposure",
        "chart_asset_type_distribution": "Distribution by asset type",
        "chart_top_assets_critical": "Top 5 assets - Critical",
        "chart_top_assets_high_medium": "Top 5 assets - High and Medium",
        "chart_monthly_trend": "Monthly trend by severity",
        "chart_no_name": "Unnamed",
        "chart_no_data": "No data",
        "total_assets_affected": "Total assets affected",
        "section_known_exploited": "FINDINGS WITH KNOWN EXPLOITATION SIGNALS",
        "known_exploited_intro": (
            "These findings mention active exploitation signals (exploit, PoC, RCE) in their description or "
            "references, per the system's internal analysis. They do not come from an official threat "
            "intelligence feed."
        ),
        "known_exploited_no_data": "No findings with known exploitation signals were identified in this period.",
        "known_exploited_table_finding": "Finding",
        "known_exploited_table_asset": "Asset",
        "known_exploited_table_severity": "Severity",
        "known_exploited_table_cvss": "CVSS",
        "section_exec_priority": "REMEDIATION PRIORITIZATION",
        "exec_priority_intro": "Summary of open findings classified by remediation urgency per the current SLA.",
        "posture_sentence": (
            "The project's overall risk level is classified as {level}. {total} findings were identified "
            "across {assets} evaluated assets, of which {high_risk} are high or critical severity and "
            "require priority attention.{coverage_sentence}"
        ),
        "posture_coverage_sentence": " The assessment covered {pct}% of the assets registered in the project.",
        "business_impact_with_risk": (
            "Exploiting the {critical} critical and {high} high findings identified could result in service "
            "disruption, unauthorized access to sensitive information, or loss of integrity of the evaluated "
            "systems{asset_clause}. These should be treated as a business priority, not only a technical task."
        ),
        "business_impact_asset_clause": ", including the asset with the highest exposure ({name})",
        "business_impact_low": (
            "No critical or high severity findings were identified in the evaluated period. Direct business "
            "impact risk remains low, subject to continuous monitoring of medium and low severity findings."
        ),
        "reco_overdue": "Immediately prioritize the {n} findings with an overdue remediation SLA.",
        "reco_high_level": (
            "Assign owners and dedicated maintenance windows to close critical and high findings in the "
            "short term."
        ),
        "reco_open_followup": (
            "Follow up on the {n} open, triaged, or accepted findings through periodic reviews with the "
            "responsible teams."
        ),
        "reco_recurring": "Maintain a recurring assessment cycle to verify the effectiveness of applied remediations.",
        "summary_auto_technical": (
            "The technical sample analyzed includes {total} findings across {assets} assets. Of these, "
            "{high_risk} correspond to high or critical risk and {open_total} remain open, in triage, or "
            "accepted."
        ),
        "summary_auto_executive": (
            "The project has {total} findings across {assets} evaluated assets. {high_risk} high or critical "
            "risk findings were identified and {open_total} require remediation follow-up."
        ),
    },
}

TECHNICAL_NAVY = colors.HexColor("#1F3763")
TECHNICAL_RED = colors.HexColor("#E12C26")
TECHNICAL_BG = colors.HexColor("#F7F9FC")
TECHNICAL_BORDER = colors.HexColor("#D7DEE9")

CHART_CELL_WIDTH = 8.0 * cm


def _normalize_language(value: str | None) -> str:
    return "en" if str(value or "es").strip().lower().startswith("en") else "es"


def t(language: str, key: str, **kwargs) -> str:
    table = STRINGS.get(language) or STRINGS["es"]
    text = table.get(key)
    if text is None:
        text = STRINGS["es"].get(key, key)
    return text.format(**kwargs) if kwargs else text


def _prettify_asset_type(value: str, language: str) -> str:
    key = (value or "").strip().lower().replace(" ", "_")
    label = ASSET_TYPE_LABELS.get(language, ASSET_TYPE_LABELS["es"]).get(key)
    if label:
        return label
    return (value or "").replace("_", " ").replace("-", " ").strip().title() or value


def _translate_tactic(name: str, language: str) -> str:
    if language != "es":
        return name
    return TACTIC_LABELS_ES.get(name, name)


def _scaled_chart_drawing(drawing: Drawing) -> Drawing:
    scale = CHART_CELL_WIDTH / drawing.width
    drawing.width *= scale
    drawing.height *= scale
    drawing.scale(scale, scale)
    return drawing


class ReportDocTemplate(BaseDocTemplate):
    def __init__(self, filename, *, footer_note: str, accent_color: colors.Color, variant: str, template: dict, language: str = "es", **kwargs):
        super().__init__(filename, **kwargs)
        self.footer_note = footer_note
        self.accent_color = accent_color
        self.variant = variant
        self.template = template or {}
        self.language = language
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
        self.addPageTemplates([PageTemplate(id="report", frames=[frame], onPage=self._draw_page)])

    def afterFlowable(self, flowable):
        level = getattr(flowable, "_toc_level", None)
        bookmark = getattr(flowable, "_bookmark_name", None)
        if level is None or not bookmark:
            return
        title = flowable.getPlainText()
        self.canv.bookmarkPage(bookmark)
        try:
            self.canv.addOutlineEntry(title, bookmark, level=level, closed=False)
        except ValueError:
            pass
        self.notify("TOCEntry", (level, title, self.page, bookmark))

    def _draw_page(self, canvas, doc):
        if doc.page == 1:
            self._draw_cover_background(canvas, doc)
            return
        self._draw_standard_page(canvas, doc)

    def _draw_cover_background(self, canvas, doc):
        canvas.saveState()
        page_width, page_height = doc.pagesize
        variant_meta = REPORT_VARIANTS.get(self.language, REPORT_VARIANTS["es"])[self.variant]
        if self.variant == "technical":
            canvas.setFillColor(colors.white)
            canvas.rect(0, 0, page_width, page_height, fill=1, stroke=0)

            band_height = 4.4 * cm
            self._draw_horizontal_gradient(
                canvas,
                x=0,
                y=page_height - band_height,
                width=page_width,
                height=band_height,
                start=TECHNICAL_NAVY,
                end=TECHNICAL_RED,
            )

            canvas.setStrokeColor(TECHNICAL_RED)
            canvas.setLineWidth(1)
            canvas.line(doc.leftMargin, page_height - band_height - 0.28 * cm, page_width - doc.rightMargin, page_height - band_height - 0.28 * cm)

            cover_bg = _data_url_to_image_reader(self.template.get("cover_background_data_url"))
            if cover_bg is not None:
                image_top = page_height - band_height - 0.6 * cm
                image_height = 8.4 * cm
                image_y = image_top - image_height
                canvas.saveState()
                canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.42))
                canvas.rect(0, image_y, page_width, image_height, fill=1, stroke=0)
                canvas.restoreState()
                canvas.drawImage(cover_bg, 0, image_y, width=page_width, height=image_height, preserveAspectRatio=True, anchor="c", mask="auto")

            canvas.setFillColor(colors.HexColor("#6b7280"))
            canvas.setFont("Helvetica", 9)
            footer_website = (self.template.get("footer_website") or "").strip()
            canvas.drawString(doc.leftMargin, 1.2 * cm, self.footer_note or t(self.language, "doc_confidential"))
            canvas.setFillColor(TECHNICAL_NAVY)
            canvas.drawRightString(page_width - doc.rightMargin, 1.2 * cm, footer_website or variant_meta["cover_label"])
            canvas.restoreState()
            return

        canvas.setFillColor(colors.HexColor("#0f172a"))
        canvas.rect(0, 0, page_width, page_height, fill=1, stroke=0)

        canvas.setFillColor(colors.Color(self.accent_color.red, self.accent_color.green, self.accent_color.blue, alpha=0.2))
        canvas.circle(page_width - 3.5 * cm, page_height - 2.5 * cm, 4.2 * cm, fill=1, stroke=0)
        canvas.setFillColor(colors.Color(self.accent_color.red, self.accent_color.green, self.accent_color.blue, alpha=0.1))
        canvas.circle(page_width - 1.5 * cm, page_height - 6.5 * cm, 2.6 * cm, fill=1, stroke=0)
        canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.04))
        canvas.rect(-1 * cm, 0, page_width + 2 * cm, 2.7 * cm, fill=1, stroke=0)

        cover_bg = _data_url_to_image_reader(self.template.get("cover_background_data_url"))
        if cover_bg is not None:
            image_y = page_height - 13.2 * cm
            image_h = 8.4 * cm
            canvas.drawImage(cover_bg, 0, image_y, width=page_width, height=image_h, preserveAspectRatio=True, anchor="c", mask="auto")
            canvas.setFillColor(colors.Color(0.06, 0.09, 0.16, alpha=0.38))
            canvas.rect(0, image_y, page_width, image_h, fill=1, stroke=0)

        canvas.setStrokeColor(colors.Color(1, 1, 1, alpha=0.1))
        canvas.setLineWidth(1)
        canvas.line(doc.leftMargin, page_height - 5.2 * cm, page_width - doc.rightMargin, page_height - 5.2 * cm)

        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.Color(1, 1, 1, alpha=0.72))
        canvas.drawString(doc.leftMargin, 1.2 * cm, self.footer_note or t(self.language, "doc_confidential"))
        canvas.drawRightString(page_width - doc.rightMargin, 1.2 * cm, variant_meta["cover_label"])
        canvas.restoreState()

    def _draw_standard_page(self, canvas, doc):
        canvas.saveState()
        header_process = (self.template.get("header_process_name") or "").strip()
        header_report = (self.template.get("header_report_name") or "").strip()
        header_logo = _data_url_to_image_reader(self.template.get("header_logo_data_url"))
        footer_logo = _data_url_to_image_reader(self.template.get("footer_logo_data_url"))
        footer_contact = (self.template.get("footer_contact") or "").strip()
        footer_website = (self.template.get("footer_website") or "").strip()

        if header_process or header_report or header_logo or footer_contact or footer_website or footer_logo:
            header_top = doc.pagesize[1] - 0.9 * cm
            header_h = 1.3 * cm
            canvas.setFillColor(colors.HexColor("#f3f4f6"))
            canvas.roundRect(doc.leftMargin, header_top - header_h, doc.width, header_h, 10, fill=1, stroke=0)

            if header_logo is not None:
                canvas.drawImage(header_logo, doc.leftMargin + 0.25 * cm, header_top - header_h + 0.2 * cm, width=2.5 * cm, height=0.85 * cm, preserveAspectRatio=True, anchor="w", mask="auto")

            canvas.setFillColor(TECHNICAL_RED)
            canvas.setFont("Helvetica", 9)
            canvas.drawString(doc.leftMargin + 3.0 * cm, header_top - 0.52 * cm, header_process or t(self.language, "process_default"))
            canvas.setFillColor(colors.black)
            canvas.setFont("Helvetica-Bold", 10)
            default_report_name = t(self.language, "report_name_default_executive" if self.variant == "executive" else "report_name_default_technical")
            canvas.drawString(doc.leftMargin + 3.0 * cm, header_top - 0.92 * cm, header_report or default_report_name)

            meta_x = doc.pagesize[0] - doc.rightMargin - 3.6 * cm
            canvas.setFillColor(TECHNICAL_RED)
            canvas.setFont("Helvetica", 8)
            canvas.drawString(meta_x, header_top - 0.5 * cm, t(self.language, "label_code"))
            canvas.drawString(meta_x, header_top - 0.8 * cm, t(self.language, "label_version"))
            canvas.drawString(meta_x, header_top - 1.1 * cm, t(self.language, "label_date"))
            canvas.drawString(meta_x, header_top - 1.4 * cm, t(self.language, "label_page"))
            canvas.setFillColor(colors.black)
            canvas.drawString(meta_x + 1.5 * cm, header_top - 0.5 * cm, (self.template.get("header_code") or "SN-FR-01")[:20])
            canvas.drawString(meta_x + 1.5 * cm, header_top - 0.8 * cm, (self.template.get("header_version") or "01")[:12])
            canvas.drawString(meta_x + 1.5 * cm, header_top - 1.1 * cm, (self.template.get("header_date") or datetime.utcnow().strftime("%d/%m/%Y"))[:14])
            canvas.drawString(meta_x + 1.5 * cm, header_top - 1.4 * cm, f"{doc.page}")

            footer_y = 0.95 * cm
            footer_h = 0.85 * cm
            canvas.setFillColor(colors.HexColor("#f3f4f6"))
            canvas.roundRect(doc.leftMargin, footer_y, doc.width, footer_h, 10, fill=1, stroke=0)
            canvas.setFillColor(colors.HexColor("#374151"))
            canvas.setFont("Helvetica", 8)
            canvas.drawString(doc.leftMargin + 0.4 * cm, footer_y + 0.32 * cm, (footer_contact or self.footer_note or t(self.language, "doc_confidential"))[:54])
            if footer_logo is not None:
                canvas.drawImage(footer_logo, doc.leftMargin + (doc.width / 2) - 1.6 * cm, footer_y + 0.18 * cm, width=3.2 * cm, height=0.5 * cm, preserveAspectRatio=True, anchor="c", mask="auto")
            canvas.setFillColor(TECHNICAL_RED)
            canvas.drawRightString(doc.leftMargin + doc.width - 0.35 * cm, footer_y + 0.32 * cm, (footer_website or "www.wexler.com.co")[:40])
            canvas.restoreState()
            return

        if self.variant == "technical":
            canvas.setStrokeColor(TECHNICAL_NAVY)
            canvas.setLineWidth(1.1)
            canvas.line(doc.leftMargin, doc.pagesize[1] - 1.7 * cm, doc.pagesize[0] - doc.rightMargin, doc.pagesize[1] - 1.7 * cm)
            canvas.setStrokeColor(TECHNICAL_RED)
            canvas.setLineWidth(0.9)
            canvas.line(doc.leftMargin, doc.pagesize[1] - 1.85 * cm, doc.pagesize[0] - doc.rightMargin, doc.pagesize[1] - 1.85 * cm)
            canvas.setFillColor(TECHNICAL_NAVY)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.drawRightString(doc.pagesize[0] - doc.rightMargin, doc.pagesize[1] - 1.45 * cm, t(self.language, "technical_banner"))
        else:
            canvas.setStrokeColor(self.accent_color)
            canvas.setLineWidth(0.8)
            canvas.line(doc.leftMargin, doc.pagesize[1] - 1.8 * cm, doc.pagesize[0] - doc.rightMargin, doc.pagesize[1] - 1.8 * cm)
        canvas.line(doc.leftMargin, 1.8 * cm, doc.pagesize[0] - doc.rightMargin, 1.8 * cm)
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(doc.leftMargin, 1.25 * cm, (self.footer_note or t(self.language, "footer_generated_default"))[:110])
        canvas.drawRightString(doc.pagesize[0] - doc.rightMargin, 1.25 * cm, t(self.language, "page_label", n=doc.page))
        canvas.restoreState()

    def _draw_horizontal_gradient(self, canvas, *, x: float, y: float, width: float, height: float, start: colors.Color, end: colors.Color):
        steps = 96
        segment = width / steps
        for index in range(steps):
            ratio = index / max(steps - 1, 1)
            red = start.red + (end.red - start.red) * ratio
            green = start.green + (end.green - start.green) * ratio
            blue = start.blue + (end.blue - start.blue) * ratio
            canvas.setFillColor(colors.Color(red, green, blue))
            canvas.rect(x + segment * index, y, segment + 0.4, height, fill=1, stroke=0)


def build_executive_pdf(*, project_name: str, organization_name: str, branding: dict, template: dict, metrics: dict, findings: list[dict], language: str = "es") -> bytes:
    return build_report_pdf(
        project_name=project_name,
        organization_name=organization_name,
        branding=branding,
        template=template,
        metrics=metrics,
        findings=findings,
        variant="executive",
        filters={},
        language=language,
    )


def build_report_pdf(
    *,
    project_name: str,
    organization_name: str,
    branding: dict,
    template: dict,
    metrics: dict,
    findings: list[dict],
    variant: str,
    filters: dict,
    language: str = "es",
) -> bytes:
    variant_key = variant if variant in REPORT_VARIANTS["es"] else "executive"
    lang = _normalize_language(language)
    buffer = io.BytesIO()
    accent_color = TECHNICAL_RED if variant_key == "technical" else _accent_color(branding.get("accent_color"))
    styles = _build_styles(accent_color, variant_key)
    variant_meta = REPORT_VARIANTS[lang][variant_key]

    doc = ReportDocTemplate(
        buffer,
        footer_note=template.get("footer_note") or t(lang, "doc_confidential_full"),
        accent_color=accent_color,
        variant=variant_key,
        template=template,
        language=lang,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2.6 * cm,
        bottomMargin=2.4 * cm,
        title=template.get("title") or variant_meta["cover_title"],
        author=template.get("prepared_by") or branding.get("brand_name") or organization_name,
    )

    story = []
    story.extend(
        _build_cover_story(
            project_name=project_name,
            organization_name=organization_name,
            branding=branding,
            template=template,
            metrics=metrics,
            styles=styles,
            accent_color=accent_color,
            variant=variant_key,
            filters=filters,
            language=lang,
        )
    )
    story.append(PageBreak())

    if variant_key == "executive":
        story.append(_heading(t(lang, "section_posture"), styles["section_heading"], "posture", 0))
        story.append(Paragraph(_safe_paragraph_text(template.get("executive_summary") or _auto_posture_text(metrics, lang)), styles["body"]))
        story.append(Spacer(1, 0.3 * cm))

        story.extend(_build_metrics_section(metrics, styles, accent_color, variant_key, t(lang, "section_summary_exec"), lang))

        story.extend(_build_known_exploited_section(metrics, styles, t(lang, "section_known_exploited"), lang))
        story.extend(_build_executive_priority_section(metrics, styles, t(lang, "section_exec_priority"), lang))

        story.extend(_build_coverage_section(metrics, styles, accent_color, t(lang, "section_coverage"), lang))
        story.extend(_build_trend_section(metrics, styles, variant_key, t(lang, "section_trend"), lang))

        story.append(_heading(t(lang, "section_impact"), styles["section_heading"], "impact", 0))
        story.append(Paragraph(_safe_paragraph_text(template.get("business_impact") or _auto_business_impact_text(metrics, lang)), styles["body"]))
        story.append(Spacer(1, 0.3 * cm))

        story.append(_heading(t(lang, "section_recommendations"), styles["section_heading"], "recommendations", 0))
        story.append(Paragraph(_safe_paragraph_text(template.get("strategic_recommendations") or _auto_recommendations_text(metrics, lang)), styles["body"]))

        doc.multiBuild(story)
        return buffer.getvalue()

    toc_heading = _heading(t(lang, "toc_title"), styles["section_heading"], "toc", 0)
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(
            name="TOCLevel0",
            fontName="Helvetica-Bold" if variant_key == "technical" else "Helvetica",
            fontSize=10 if variant_key == "technical" else 11,
            leftIndent=0,
            firstLineIndent=0,
            spaceBefore=5 if variant_key == "technical" else 6,
            leading=13 if variant_key == "technical" else 14,
            textColor=TECHNICAL_NAVY if variant_key == "technical" else colors.HexColor("#0f172a"),
        )
    ]
    story.extend([toc_heading, Spacer(1, 0.4 * cm), toc, PageBreak()])

    section_no = 1
    story.extend(
        _narrative_section(
            f"{section_no}. {t(lang, 'section_intro')}",
            template.get("executive_summary") or _auto_summary_text(metrics, variant_key, lang),
            styles,
            "summary",
            lang,
        )
    )
    section_no += 1
    story.extend(_narrative_section(f"{section_no}. {t(lang, 'section_scope')}", template.get("scope"), styles, "scope", lang))
    section_no += 1
    story.extend(_build_methodology_section(template, metrics, styles, f"{section_no}. {t(lang, 'section_methodology')}", lang))
    section_no += 1
    story.extend(_build_filter_section(filters, styles, f"{section_no}. {t(lang, 'section_filters')}", lang))
    section_no += 1
    story.extend(_build_metrics_section(metrics, styles, accent_color, variant_key, f"{section_no}. {t(lang, 'section_kpis')}", lang))

    section_no += 1
    coverage_story = _build_coverage_section(metrics, styles, accent_color, f"{section_no}. {t(lang, 'section_coverage')}", lang)
    if coverage_story:
        story.extend(coverage_story)
    else:
        section_no -= 1

    section_no += 1
    trend_story = _build_trend_section(metrics, styles, variant_key, f"{section_no}. {t(lang, 'section_trend')}", lang)
    if trend_story:
        story.extend(trend_story)
    else:
        section_no -= 1

    section_no += 1
    story.extend(_build_findings_matrix_section(findings, styles, variant_key, f"{section_no}. {t(lang, 'section_matrix')}", lang))

    section_no += 1
    priority_story = _build_priority_matrix_section(metrics, styles, variant_key, f"{section_no}. {t(lang, 'section_priority')}", lang)
    if priority_story:
        story.extend(priority_story)
    else:
        section_no -= 1

    section_no += 1
    story.extend(
        _build_findings_detail_section(
            findings,
            styles,
            variant_key,
            f"{section_no}. {t(lang, 'section_detail')}",
            lang,
        )
    )
    doc.multiBuild(story)
    return buffer.getvalue()


def _build_cover_story(*, project_name: str, organization_name: str, branding: dict, template: dict, metrics: dict, styles: dict, accent_color: colors.Color, variant: str, filters: dict, language: str):
    variant_meta = REPORT_VARIANTS[language][variant]
    story = []
    logo_image = _logo_image(template.get("header_logo_data_url") or branding.get("logo_data_url"))
    if logo_image is not None:
        story.extend([logo_image, Spacer(1, 0.55 * cm)])

    title = template.get("title") or variant_meta["cover_title"]
    subtitle = template.get("subtitle") or project_name
    confidentiality = template.get("confidentiality_notice") or t(language, "cover_confidentiality_default")
    prepared_by = template.get("prepared_by") or branding.get("brand_name") or organization_name

    if variant == "technical":
        story.append(Spacer(1, 1.35 * cm))
        story.append(Paragraph(str(title).upper(), styles["cover_title"]))
        story.append(Spacer(1, 0.15 * cm))
        story.append(Paragraph(str(subtitle).upper(), styles["cover_subtitle"]))
        story.append(Spacer(1, 0.5 * cm))
        story.append(Paragraph(t(language, "cover_technical_kicker"), styles["cover_kicker"]))
        story.append(Spacer(1, 0.55 * cm))
        story.append(Paragraph(confidentiality, styles["cover_note"]))
        story.append(Spacer(1, 0.8 * cm))
        cover_table = Table(
            [
                [Paragraph(f"<b>{t(language, 'cover_directed_to')}</b>", styles["cover_meta_label"]), Paragraph(organization_name, styles["cover_meta_value"])],
                [Paragraph(f"<b>{t(language, 'cover_project')}</b>", styles["cover_meta_label"]), Paragraph(project_name, styles["cover_meta_value"])],
                [Paragraph(f"<b>{t(language, 'cover_prepared_by')}</b>", styles["cover_meta_label"]), Paragraph(prepared_by, styles["cover_meta_value"])],
                [Paragraph(f"<b>{t(language, 'cover_version')}</b>", styles["cover_meta_label"]), Paragraph("1.0", styles["cover_meta_value"])],
                [Paragraph(f"<b>{t(language, 'cover_date')}</b>", styles["cover_meta_label"]), Paragraph(datetime.utcnow().strftime("%Y-%m-%d"), styles["cover_meta_value"])],
            ],
            colWidths=[4.3 * cm, 10.6 * cm],
            hAlign="LEFT",
        )
        cover_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f6fb")),
                    ("BACKGROUND", (1, 0), (1, -1), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.6, TECHNICAL_BORDER),
                    ("PADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(cover_table)
        story.append(Spacer(1, 0.55 * cm))
        story.append(_cover_kpi_table(metrics, styles, accent_color, variant, language))
        story.append(Spacer(1, 0.45 * cm))
        story.append(_cover_filters_block(filters, styles, language))
        return story

    story.append(Spacer(1, 2.2 * cm))
    story.append(Paragraph(title, styles["cover_title"]))
    story.append(Spacer(1, 0.22 * cm))
    story.append(Paragraph(subtitle, styles["cover_subtitle"]))
    story.append(Spacer(1, 0.18 * cm))
    story.append(Paragraph(variant_meta["description"], styles["cover_kicker"]))
    story.append(Spacer(1, 0.7 * cm))
    story.append(Paragraph(confidentiality, styles["cover_note"]))
    story.append(Spacer(1, 1.0 * cm))

    cover_table = Table(
        [
            [Paragraph(f"<b>{t(language, 'cover_client')}</b>", styles["cover_meta_label"]), Paragraph(organization_name, styles["cover_meta_value"])],
            [Paragraph(f"<b>{t(language, 'cover_project')}</b>", styles["cover_meta_label"]), Paragraph(project_name, styles["cover_meta_value"])],
            [Paragraph(f"<b>{t(language, 'cover_prepared_by')}</b>", styles["cover_meta_label"]), Paragraph(prepared_by, styles["cover_meta_value"])],
            [Paragraph(f"<b>{t(language, 'cover_date')}</b>", styles["cover_meta_label"]), Paragraph(datetime.utcnow().strftime("%Y-%m-%d"), styles["cover_meta_value"])],
        ],
        colWidths=[4.3 * cm, 10.6 * cm],
        hAlign="LEFT",
    )
    cover_table.setStyle(
        TableStyle(
            (
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f6fb")),
                    ("BACKGROUND", (1, 0), (1, -1), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.6, TECHNICAL_BORDER),
                    ("PADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
                if variant == "technical"
                else [
                    ("BACKGROUND", (0, 0), (0, -1), colors.Color(1, 1, 1, alpha=0.08)),
                    ("BACKGROUND", (1, 0), (1, -1), colors.Color(1, 1, 1, alpha=0.03)),
                    ("GRID", (0, 0), (-1, -1), 0.6, colors.Color(1, 1, 1, alpha=0.18)),
                    ("PADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
    )

    story.append(cover_table)
    story.append(Spacer(1, 0.7 * cm))
    story.append(_cover_kpi_table(metrics, styles, accent_color, variant, language))
    story.append(Spacer(1, 0.5 * cm))
    story.append(_cover_filters_block(filters, styles, language))
    return story


def _cover_kpi_table(metrics: dict, styles: dict, accent_color: colors.Color, variant: str, language: str):
    cells = [
        _cover_kpi_cell(t(language, "kpi_findings"), metrics.get("findings_total", 0), styles),
        _cover_kpi_cell(t(language, "kpi_high_risk"), metrics.get("high_risk_total", 0), styles),
        _cover_kpi_cell(t(language, "kpi_assets_impacted"), metrics.get("assets_total", 0), styles),
        _cover_kpi_cell(t(language, "kpi_open"), metrics.get("open_total", 0), styles),
    ]
    table = Table([cells[:2], cells[2:]], colWidths=[7.25 * cm, 7.25 * cm], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            (
                [
                    ("BACKGROUND", (0, 0), (-1, -1), TECHNICAL_BG),
                    ("BOX", (0, 0), (-1, -1), 0.8, TECHNICAL_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.6, TECHNICAL_BORDER),
                    ("PADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
                if variant == "technical"
                else [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.Color(1, 1, 1, alpha=0.06)),
                    ("BOX", (0, 0), (-1, -1), 0.8, colors.Color(accent_color.red, accent_color.green, accent_color.blue, alpha=0.25)),
                    ("INNERGRID", (0, 0), (-1, -1), 0.6, colors.Color(1, 1, 1, alpha=0.12)),
                    ("PADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
    )
    return table


def _cover_kpi_cell(label: str, value: int, styles: dict):
    return Paragraph(f"<font size='9'>{label}</font><br/><font size='21'><b>{value}</b></font>", styles["cover_kpi"])


def _cover_filters_block(filters: dict, styles: dict, language: str):
    labels = _filter_labels(filters, language)
    if not labels:
        return Paragraph(f"<font color='#cbd5e1'>{t(language, 'filters_none_note')}</font>", styles["cover_small"])
    rendered = "<br/>".join(labels)
    return Paragraph(f"<b>{t(language, 'filters_applied_heading')}</b><br/>{rendered}", styles["cover_small"])


def _narrative_section(title: str, text: str | None, styles: dict, bookmark: str, language: str):
    body = (text or "").strip() or t(language, "no_custom_content")
    return [
        _heading(title, styles["section_heading"], bookmark, 0),
        Paragraph(_safe_paragraph_text(body), styles["body"]),
        Spacer(1, 0.35 * cm),
    ]


def _build_filter_section(filters: dict, styles: dict, title: str, language: str):
    labels = _filter_labels(filters, language)
    if not labels:
        content = t(language, "no_filters_applied")
    else:
        content = "<br/>".join(labels)
    return [
        _heading(title, styles["section_heading"], "filters", 0),
        Paragraph(content, styles["body"]),
        Spacer(1, 0.2 * cm),
    ]


def _build_methodology_section(template: dict, metrics: dict, styles: dict, title: str, language: str):
    body = (template.get("methodology") or "").strip() or t(language, "no_custom_content")
    lines = [_safe_paragraph_text(body)]
    scan_meta = metrics.get("scan_metadata") or {}
    tools = scan_meta.get("tools") or []
    if tools:
        lines.append(_safe_paragraph_text(t(language, "methodology_tools", tools=", ".join(tool.capitalize() for tool in tools))))
    if scan_meta.get("date_from") and scan_meta.get("date_to"):
        lines.append(_safe_paragraph_text(t(language, "methodology_window", date_from=scan_meta["date_from"], date_to=scan_meta["date_to"])))
    if scan_meta.get("scans_total"):
        lines.append(_safe_paragraph_text(t(language, "methodology_scans_total", n=scan_meta["scans_total"])))
    return [
        _heading(title, styles["section_heading"], "methodology", 0),
        Paragraph("<br/>".join(lines), styles["body"]),
        Spacer(1, 0.35 * cm),
    ]


def _build_coverage_section(metrics: dict, styles: dict, accent_color: colors.Color, title: str, language: str):
    coverage = metrics.get("coverage") or {}
    if not coverage:
        return []
    registered = coverage.get("assets_registered", 0)
    with_findings = coverage.get("assets_with_findings", 0)
    pct = coverage.get("coverage_pct", 0.0)
    gauge = _coverage_gauge(pct=pct, accent_color=accent_color, label=t(language, "coverage_gauge_label"))

    detail_lines = [
        _safe_paragraph_text(t(language, "coverage_detail", with_findings=with_findings, registered=registered)),
    ]
    return [
        _heading(title, styles["section_heading"], "coverage", 0),
        Table(
            [[gauge, Paragraph("<br/>".join(detail_lines), styles["body"])]],
            colWidths=[8.0 * cm, 9.0 * cm],
            hAlign="LEFT",
        ),
        Spacer(1, 0.35 * cm),
    ]


def _format_delta(delta: float | None, language: str) -> str:
    if delta is None:
        return t(language, "na")
    sign = "+" if delta > 0 else ""
    return f"{sign}{delta:.1f}%"


def _build_trend_section(metrics: dict, styles: dict, variant: str, title: str, language: str):
    trend = metrics.get("trend")
    if not trend:
        return []
    findings_delta = trend.get("findings_total_delta_pct")
    high_risk_delta = trend.get("high_risk_delta_pct")
    previous_period = trend.get("previous_period") or {}

    def _delta_text(delta, noun):
        if delta is None:
            return t(language, "trend_no_data", noun=noun)
        if delta > 0:
            direction = t(language, "trend_increase")
        elif delta < 0:
            direction = t(language, "trend_decrease")
        else:
            direction = t(language, "trend_stable")
        return t(language, "trend_sentence", noun=noun, direction=direction, pct=f"{abs(delta):.1f}")

    narrative = " ".join(
        [
            _delta_text(findings_delta, t(language, "noun_findings_total")),
            _delta_text(high_risk_delta, t(language, "noun_high_risk")),
        ]
    )
    if previous_period.get("date_from") and previous_period.get("date_to"):
        narrative += t(language, "trend_comparison_period", date_from=previous_period["date_from"], date_to=previous_period["date_to"])

    current_severity = metrics.get("severity_counts", {})
    previous_severity = trend.get("severity_counts_previous", {})
    severity_labels = SEVERITY_LABELS[language]
    rows = [[t(language, "trend_table_metric"), t(language, "trend_table_current"), t(language, "trend_table_previous"), t(language, "trend_table_variation")]]
    rows.append(
        [
            t(language, "trend_row_findings"),
            str(metrics.get("findings_total", 0)),
            str(trend.get("findings_total_previous", 0)),
            _format_delta(findings_delta, language),
        ]
    )
    rows.append(
        [
            t(language, "trend_row_high_risk"),
            str(metrics.get("high_risk_total", 0)),
            str(trend.get("high_risk_previous", 0)),
            _format_delta(high_risk_delta, language),
        ]
    )
    for key in ("critical", "high", "medium", "low", "info"):
        rows.append(
            [
                severity_labels[key],
                str(current_severity.get(key, 0)),
                str(previous_severity.get(key, 0)),
                "-",
            ]
        )
    table = Table(rows, colWidths=[5.5 * cm, 3.5 * cm, 3.8 * cm, 4.0 * cm], hAlign="LEFT")
    table.setStyle(_simple_table_style(variant))

    return [
        _heading(title, styles["section_heading"], "trend", 0),
        Paragraph(_safe_paragraph_text(narrative), styles["body"]),
        Spacer(1, 0.2 * cm),
        table,
        Spacer(1, 0.35 * cm),
    ]


def _build_priority_matrix_section(metrics: dict, styles: dict, variant: str, title: str, language: str):
    matrix = metrics.get("priority_matrix")
    if not matrix or variant != "technical":
        return []
    counts = matrix.get("counts") or {}
    items = matrix.get("items") or {}
    if not any(counts.values()):
        return []

    bucket_labels = PRIORITY_BUCKET_LABELS[language]
    severity_labels = SEVERITY_LABELS[language]
    summary_table = Table(
        [
            [bucket_labels[key] for key in PRIORITY_BUCKET_ORDER],
            [str(counts.get(key, 0)) for key in PRIORITY_BUCKET_ORDER],
        ],
        colWidths=[5.67 * cm] * 3,
        hAlign="LEFT",
    )
    summary_table.setStyle(_simple_table_style(variant))

    story = [
        _heading(title, styles["section_heading"], "priority-matrix", 0),
        Paragraph(t(language, "priority_intro"), styles["body"]),
        summary_table,
        Spacer(1, 0.3 * cm),
    ]

    for key in PRIORITY_BUCKET_ORDER:
        bucket_items = items.get(key) or []
        if not bucket_items:
            continue
        rows = [[t(language, "priority_table_finding"), t(language, "priority_table_asset"), t(language, "priority_table_severity"), t(language, "priority_table_due")]]
        for item in bucket_items:
            rows.append(
                [
                    _cell(item.get("title") or "-", styles),
                    _cell(item.get("asset_name") or "-", styles),
                    severity_labels.get(item.get("severity"), item.get("severity", "-")),
                    item.get("due_at") or "-",
                ]
            )
        story.append(Paragraph(bucket_labels[key], styles["subsection_heading"]))
        table = Table(rows, colWidths=[6.5 * cm, 4.0 * cm, 2.6 * cm, 2.9 * cm], hAlign="LEFT")
        table.setStyle(_simple_table_style(variant))
        story.append(table)
        story.append(Spacer(1, 0.25 * cm))

    return story


def _build_executive_priority_section(metrics: dict, styles: dict, title: str, language: str):
    matrix = metrics.get("priority_matrix")
    if not matrix:
        return []
    counts = matrix.get("counts") or {}
    if not any(counts.values()):
        return []

    bucket_labels = PRIORITY_BUCKET_LABELS[language]
    summary_table = Table(
        [
            [bucket_labels[key] for key in PRIORITY_BUCKET_ORDER],
            [str(counts.get(key, 0)) for key in PRIORITY_BUCKET_ORDER],
        ],
        colWidths=[5.67 * cm] * 3,
        hAlign="LEFT",
    )
    summary_table.setStyle(_simple_table_style("executive"))

    return [
        _heading(title, styles["section_heading"], "exec-priority", 0),
        Paragraph(t(language, "exec_priority_intro"), styles["body"]),
        summary_table,
        Spacer(1, 0.35 * cm),
    ]


def _build_known_exploited_section(metrics: dict, styles: dict, title: str, language: str):
    items = metrics.get("known_exploited") or []
    severity_labels = SEVERITY_LABELS[language]
    story = [
        _heading(title, styles["section_heading"], "known-exploited", 0),
        Paragraph(t(language, "known_exploited_intro"), styles["body"]),
        Spacer(1, 0.15 * cm),
    ]
    if not items:
        story.append(Paragraph(t(language, "known_exploited_no_data"), styles["body"]))
        story.append(Spacer(1, 0.2 * cm))
        return story

    rows = [
        [
            t(language, "known_exploited_table_finding"),
            t(language, "known_exploited_table_asset"),
            t(language, "known_exploited_table_severity"),
            t(language, "known_exploited_table_cvss"),
        ]
    ]
    for item in items:
        rows.append(
            [
                _cell(item.get("title") or "-", styles),
                _cell(item.get("asset_name") or "-", styles),
                severity_labels.get(item.get("severity"), item.get("severity", "-")),
                str(item.get("cvss_score") or "-"),
            ]
        )
    table = Table(rows, colWidths=[7.5 * cm, 4.5 * cm, 2.5 * cm, 1.5 * cm], hAlign="LEFT")
    table.setStyle(_simple_table_style("executive"))
    story.append(table)
    story.append(Spacer(1, 0.35 * cm))
    return story


def _build_metrics_section(
    metrics: dict,
    styles: dict,
    accent_color: colors.Color,
    variant: str,
    title: str,
    language: str,
):
    if variant == "executive":
        return _build_executive_dashboard_section(metrics, styles, accent_color, title, language)

    severity_labels = SEVERITY_LABELS[language]
    status_labels = STATUS_LABELS[language]
    status_chart_labels = STATUS_CHART_LABELS[language]

    summary_cards = Table(
        [
            [
                _metric_card(t(language, "kpi_findings"), metrics.get("findings_total", 0), styles),
                _metric_card(t(language, "kpi_high_risk"), metrics.get("high_risk_total", 0), styles),
            ],
            [
                _metric_card(t(language, "kpi_assets"), metrics.get("assets_total", 0), styles),
                _metric_card(t(language, "kpi_open"), metrics.get("open_total", 0), styles),
            ],
        ],
        colWidths=[7.6 * cm, 7.6 * cm],
        hAlign="LEFT",
    )
    summary_cards.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#e2e8f0")),
                ("PADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )

    severity_chart = _bar_chart(
        title=t(language, "chart_severity_distribution"),
        labels=[severity_labels[key] for key in ("critical", "high", "medium", "low", "info")],
        values=[metrics.get("severity_counts", {}).get(key, 0) for key in ("critical", "high", "medium", "low", "info")],
        palette=[SEVERITY_COLORS[key] for key in ("critical", "high", "medium", "low", "info")],
        accent_color=accent_color,
    )
    status_chart = _bar_chart(
        title=t(language, "chart_status_distribution"),
        labels=[status_chart_labels[key] for key in ("open", "triaged", "accepted", "fixed", "false_positive")],
        values=[metrics.get("status_counts", {}).get(key, 0) for key in ("open", "triaged", "accepted", "fixed", "false_positive")],
        palette=[STATUS_COLORS[key] for key in ("open", "triaged", "accepted", "fixed", "false_positive")],
        accent_color=accent_color,
    )

    top_assets_rows = [[t(language, "top_assets_table_asset"), t(language, "top_assets_table_findings"), t(language, "top_assets_table_max_severity")]]
    for asset in metrics.get("top_assets", []):
        top_assets_rows.append([_cell(asset.get("name", "-"), styles), str(asset.get("total", 0)), severity_labels.get(asset.get("max_severity"), asset.get("max_severity", "-"))])
    if len(top_assets_rows) == 1:
        top_assets_rows.append([t(language, "top_assets_no_data"), "0", "-"])
    top_assets_table = Table(top_assets_rows, colWidths=[8.2 * cm, 3 * cm, 4 * cm], hAlign="LEFT")
    top_assets_table.setStyle(_simple_table_style(variant))

    return [
        _heading(title, styles["section_heading"], "kpis", 0),
        summary_cards,
        Spacer(1, 0.4 * cm),
        Table([[severity_chart, status_chart]], colWidths=[8.0 * cm, 8.0 * cm], hAlign="LEFT"),
        Spacer(1, 0.35 * cm),
        Paragraph(t(language, "top_assets_heading"), styles["subsection_heading"]),
        top_assets_table,
        Spacer(1, 0.35 * cm),
    ]


def _build_executive_dashboard_section(metrics: dict, styles: dict, accent_color: colors.Color, title: str, language: str):
    severity_keys = ("medium", "high", "low", "critical", "info")
    status_keys = ("open", "triaged", "accepted", "fixed", "false_positive")
    asset_severity_keys = ("medium", "low", "high", "critical", "info")
    severity_labels = SEVERITY_LABELS[language]
    status_chart_labels = STATUS_CHART_LABELS[language]
    top_assets = metrics.get("top_assets", [])[:7]
    asset_types = sorted(
        (metrics.get("asset_type_counts") or {}).items(),
        key=lambda item: (-item[1], item[0]),
    )[:7]

    summary_cards = Table(
        [
            [
                _metric_card(t(language, "kpi_findings_total"), metrics.get("findings_total", 0), styles),
                _metric_card(t(language, "kpi_high_risk"), metrics.get("high_risk_total", 0), styles),
                _metric_card(t(language, "kpi_assets_impacted"), metrics.get("assets_total", 0), styles),
                _metric_card(t(language, "kpi_pending"), metrics.get("open_total", 0), styles),
            ]
        ],
        colWidths=[4.0 * cm, 4.0 * cm, 4.0 * cm, 4.0 * cm],
        hAlign="LEFT",
    )
    summary_cards.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff7ed")),
                ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#fed7aa")),
                ("INNERGRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#ffedd5")),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )

    severity_chart = _pie_chart(
        title=t(language, "chart_severity_distribution"),
        labels=[severity_labels[key] for key in severity_keys],
        values=[metrics.get("severity_counts", {}).get(key, 0) for key in severity_keys],
        palette=[SEVERITY_COLORS[key] for key in severity_keys],
        accent_color=accent_color,
        no_data_label=t(language, "chart_no_data"),
    )
    impacted_chart = _horizontal_bar_chart(
        title=t(language, "chart_assets_by_severity"),
        labels=[severity_labels[key] for key in asset_severity_keys],
        values=[metrics.get("assets_by_severity", {}).get(key, 0) for key in asset_severity_keys],
        palette=[SEVERITY_COLORS[key] for key in asset_severity_keys],
        accent_color=accent_color,
    )
    status_chart = _bar_chart(
        title=t(language, "chart_status_distribution"),
        labels=[status_chart_labels[key] for key in status_keys],
        values=[metrics.get("status_counts", {}).get(key, 0) for key in status_keys],
        palette=[STATUS_COLORS[key] for key in status_keys],
        accent_color=accent_color,
    )
    top_assets_chart = _horizontal_bar_chart(
        title=t(language, "chart_top_assets"),
        labels=[asset.get("name") or t(language, "chart_no_name") for asset in top_assets] or [t(language, "chart_no_data")],
        values=[asset.get("total", 0) for asset in top_assets] or [0],
        palette=[colors.HexColor("#94a3b8") for _ in (top_assets or [None])],
        accent_color=accent_color,
    )
    asset_types_chart = _horizontal_bar_chart(
        title=t(language, "chart_asset_type_distribution"),
        labels=[_prettify_asset_type(label, language) for label, _ in asset_types] or [t(language, "chart_no_data")],
        values=[value for _, value in asset_types] or [0],
        palette=[colors.HexColor("#ef4444") for _ in (asset_types or [None])],
        accent_color=accent_color,
    )

    top_assets_critical = metrics.get("top_assets_critical") or []
    top_assets_critical_chart = _horizontal_bar_chart(
        title=t(language, "chart_top_assets_critical"),
        labels=[entry.get("name") or t(language, "chart_no_name") for entry in top_assets_critical] or [t(language, "chart_no_data")],
        values=[entry.get("critical", 0) for entry in top_assets_critical] or [0],
        palette=[SEVERITY_COLORS["critical"] for _ in (top_assets_critical or [None])],
        accent_color=accent_color,
    )
    top_assets_high_medium = metrics.get("top_assets_high_medium") or []
    top_assets_high_medium_chart = _grouped_bar_chart(
        title=t(language, "chart_top_assets_high_medium"),
        labels=[entry.get("name") or t(language, "chart_no_name") for entry in top_assets_high_medium] or [t(language, "chart_no_data")],
        series=[
            (severity_labels["high"], [entry.get("high", 0) for entry in top_assets_high_medium] or [0], SEVERITY_COLORS["high"]),
            (severity_labels["medium"], [entry.get("medium", 0) for entry in top_assets_high_medium] or [0], SEVERITY_COLORS["medium"]),
        ],
        accent_color=accent_color,
    )

    monthly_trend = metrics.get("monthly_trend") or {}
    trend_labels = monthly_trend.get("labels") or []
    trend_series_data = monthly_trend.get("series") or {}
    monthly_trend_chart = None
    if trend_labels:
        monthly_trend_chart = _line_chart(
            title=t(language, "chart_monthly_trend"),
            labels=trend_labels,
            series=[
                (severity_labels[key], trend_series_data.get(key) or [0] * len(trend_labels), SEVERITY_COLORS[key])
                for key in ("critical", "high", "medium", "low")
            ],
            accent_color=accent_color,
        )

    story = [
        _heading(t(language, "section_dashboard_exec"), styles["section_heading"], "kpis", 0),
        Paragraph(t(language, "dashboard_note"), styles["body"]),
        summary_cards,
        Spacer(1, 0.3 * cm),
        _severity_kpi_cards(metrics, styles, language),
        Spacer(1, 0.3 * cm),
        _total_assets_affected_box(metrics, styles, language),
        Spacer(1, 0.35 * cm),
        Table([[severity_chart, impacted_chart]], colWidths=[8.0 * cm, 8.0 * cm], hAlign="LEFT"),
        Spacer(1, 0.25 * cm),
        Table([[status_chart, asset_types_chart]], colWidths=[8.0 * cm, 8.0 * cm], hAlign="LEFT"),
        Spacer(1, 0.25 * cm),
        top_assets_chart,
        Spacer(1, 0.25 * cm),
        Table([[top_assets_critical_chart, top_assets_high_medium_chart]], colWidths=[8.0 * cm, 8.0 * cm], hAlign="LEFT"),
        Spacer(1, 0.35 * cm),
    ]
    if monthly_trend_chart is not None:
        story.extend([monthly_trend_chart, Spacer(1, 0.35 * cm)])
    return story


def _build_highlights_section(findings: list[dict], styles: dict, title: str, variant: str, language: str):
    severity_labels = SEVERITY_LABELS[language]
    status_labels = STATUS_LABELS[language]
    ordered = sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.get("severity"), 99), item.get("title", "")))
    highlights = [item for item in ordered if item.get("severity") in {"critical", "high", "medium"}][:5]
    if not highlights:
        highlights = ordered[:5]
    if not highlights:
        return []

    rows = [[t(language, "highlights_table_finding"), t(language, "highlights_table_asset"), t(language, "highlights_table_severity"), t(language, "highlights_table_status")]]
    for item in highlights:
        rows.append(
            [
                _cell(item.get("title") or "-", styles),
                _cell(item.get("asset_name") or "-", styles),
                severity_labels.get(item.get("severity"), item.get("severity", "-")),
                status_labels.get(item.get("status"), item.get("status", "-")),
            ]
        )
    table = Table(rows, colWidths=[6.2 * cm, 4.2 * cm, 2.6 * cm, 3.2 * cm], hAlign="LEFT")
    table.setStyle(_simple_table_style(variant))
    return [
        _heading(title, styles["section_heading"], "highlights", 0),
        table,
        Spacer(1, 0.35 * cm),
    ]


def _build_findings_matrix_section(findings: list[dict], styles: dict, variant: str, title: str, language: str):
    severity_labels = SEVERITY_LABELS[language]
    status_labels = STATUS_LABELS[language]
    rows = [[t(language, "matrix_table_date"), t(language, "matrix_table_asset"), t(language, "matrix_table_finding"), t(language, "matrix_table_severity"), t(language, "matrix_table_status")]]
    ordered = sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.get("severity"), 99), item.get("created_at") or ""))
    for item in ordered:
        rows.append(
            [
                _format_date(item.get("created_at")),
                _cell(item.get("asset_name") or "-", styles),
                _cell(item.get("title") or "-", styles),
                severity_labels.get(item.get("severity"), item.get("severity", "-")),
                status_labels.get(item.get("status"), item.get("status", "-")),
            ]
        )
    table = Table(rows, colWidths=[2.7 * cm, 3.8 * cm, 6.2 * cm, 2.1 * cm, 2.6 * cm], repeatRows=1, hAlign="LEFT")
    table.setStyle(_simple_table_style(variant))
    return [
        _heading(title, styles["section_heading"], "matrix", 0),
        table,
        Spacer(1, 0.35 * cm),
    ]


def _build_findings_detail_section(findings: list[dict], styles: dict, variant: str, title: str, language: str):
    severity_labels = SEVERITY_LABELS[language]
    status_labels = STATUS_LABELS[language]
    story = [_heading(title, styles["section_heading"], "findings-detailed", 0)]
    if not findings:
        story.append(Paragraph(t(language, "detail_no_findings"), styles["body"]))
        return story

    ordered = sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.get("severity"), 99), item.get("title", "")))
    for index, finding in enumerate(ordered, start=1):
        metadata_rows = [
            [t(language, "detail_severity"), severity_labels.get(finding.get("severity"), finding.get("severity", "-")), t(language, "detail_status"), status_labels.get(finding.get("status"), finding.get("status", "-"))],
            [t(language, "detail_asset"), finding.get("asset_name") or "-", t(language, "detail_uri"), finding.get("asset_uri") or "-"],
            [t(language, "detail_cwe"), finding.get("cwe") or "-", t(language, "detail_owasp"), finding.get("owasp") or "-"],
            [t(language, "detail_cvss"), str(finding.get("cvss_score") or "-"), t(language, "detail_rule"), finding.get("rule_id") or "-"],
        ]
        if variant == "technical":
            metadata_rows.append([t(language, "detail_created"), _format_date(finding.get("created_at")), t(language, "detail_updated"), _format_date(finding.get("updated_at"))])
        metadata_table = Table(metadata_rows, colWidths=[2.2 * cm, 5.2 * cm, 2.2 * cm, 6 * cm], hAlign="LEFT")
        metadata_table.setStyle(_detail_table_style(variant))

        block = [
            Paragraph(f"{index}. {_safe_inline_text(finding.get('title') or t(language, 'detail_finding_fallback', n=index))}", styles["finding_title"]),
            Spacer(1, 0.12 * cm),
            metadata_table,
            Spacer(1, 0.18 * cm),
            Paragraph(
                f"<b>{t(language, 'detail_description')}:</b> {_safe_paragraph_text(finding.get('description') or t(language, 'detail_no_description'))}",
                styles["body"],
            ),
            Spacer(1, 0.1 * cm),
            Paragraph(
                f"<b>{t(language, 'detail_recommendation')}:</b> {_safe_paragraph_text(finding.get('recommendation') or t(language, 'detail_no_recommendation'))}",
                styles["body"],
            ),
        ]
        attack_info = finding.get("attack") if variant == "technical" else None
        if attack_info and (attack_info.get("technique_id") or attack_info.get("risk_score") is not None):
            technique_name = attack_info.get("technique_name") or "-"
            technique_label = f"{attack_info.get('technique_id') or '-'} - {technique_name}"
            tactics = ", ".join(_translate_tactic(tactic, language) for tactic in (attack_info.get("tactics") or [])) or "-"
            risk_score = attack_info.get("risk_score")
            risk_score_label = f"{risk_score:.0f}/100" if isinstance(risk_score, (int, float)) else "-"
            risk_level_raw = (attack_info.get("risk_level") or "").lower()
            risk_level_label = RISK_POSTURE_LABELS[language].get(risk_level_raw, attack_info.get("risk_level") or "-")
            block.extend(
                [
                    Spacer(1, 0.1 * cm),
                    Paragraph(
                        f"<b>{t(language, 'attack_evidence_label')}:</b> {_safe_inline_text(technique_label)} "
                        f"({t(language, 'attack_tactics_label')}: {_safe_inline_text(tactics)}) - "
                        f"<b>{t(language, 'attack_risk_label')}:</b> {_safe_inline_text(risk_score_label)} ({_safe_inline_text(risk_level_label)})",
                        styles["body"],
                    ),
                ]
            )
        references = finding.get("references")
        if references:
            block.extend(
                [
                    Spacer(1, 0.1 * cm),
                    Paragraph(f"<b>{t(language, 'detail_references')}:</b> {_safe_paragraph_text(references)}", styles["body"]),
                ]
            )
        block.append(Spacer(1, 0.32 * cm))
        story.append(KeepTogether(block))
    return story


def _metric_card(label: str, value: int, styles: dict):
    return Paragraph(f"<font size='9' color='#64748b'>{label}</font><br/><font size='20'><b>{value}</b></font>", styles["metric_card"])


def _severity_kpi_cell(label: str, value: int, styles: dict):
    return Paragraph(
        f"<font size='9' color='white'><b>{escape(str(label)).upper()}</b></font><br/><font size='22' color='white'><b>{value}</b></font>",
        styles["severity_kpi"],
    )


def _severity_kpi_cards(metrics: dict, styles: dict, language: str):
    severity_keys = ("critical", "high", "medium", "low")
    severity_labels = SEVERITY_LABELS[language]
    severity_counts = metrics.get("severity_counts", {})
    cells = [_severity_kpi_cell(severity_labels[key], severity_counts.get(key, 0), styles) for key in severity_keys]
    table = Table([cells], colWidths=[4.0 * cm] * 4, hAlign="LEFT")
    style_commands = [
        ("PADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("INNERGRID", (0, 0), (-1, -1), 1, colors.white),
    ]
    for index, key in enumerate(severity_keys):
        style_commands.append(("BACKGROUND", (index, 0), (index, 0), SEVERITY_COLORS[key]))
    table.setStyle(TableStyle(style_commands))
    return table


def _total_assets_affected_box(metrics: dict, styles: dict, language: str):
    box = Table(
        [[Paragraph(t(language, "total_assets_affected"), styles["subsection_heading"])], [Paragraph(str(metrics.get("assets_total", 0)), styles["cover_kpi_value"])]],
        colWidths=[16.0 * cm],
        hAlign="LEFT",
    )
    box.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#0f172a")),
                ("PADDING", (0, 0), (-1, -1), 10),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    return box


def _bar_chart(*, title: str, labels: list[str], values: list[int], palette: list[colors.Color], accent_color: colors.Color):
    width = 250
    height = 170
    left = 26
    bottom = 32
    chart_height = 86
    chart_width = width - left - 18
    max_value = max(max(values), 1)
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, title, fontName="Helvetica-Bold", fontSize=10, fillColor=accent_color))
    grid_color = colors.HexColor("#cbd5e1")
    for step in range(0, 5):
        y = bottom + (chart_height / 4) * step
        drawing.add(Line(left, y, width - 16, y, strokeColor=grid_color, strokeWidth=0.4))
        label_value = int(round((max_value / 4) * step))
        drawing.add(String(4, y - 3, str(label_value), fontName="Helvetica", fontSize=6, fillColor=colors.HexColor("#64748b")))

    slot_width = chart_width / max(len(values), 1)
    bar_width = min(24, slot_width * 0.55)
    for index, value in enumerate(values):
        bar_height = 0 if max_value == 0 else (value / max_value) * chart_height
        x = left + slot_width * index + (slot_width - bar_width) / 2
        if bar_height > 0:
            drawing.add(Rect(x, bottom, bar_width, bar_height, fillColor=palette[index], strokeColor=palette[index], rx=2, ry=2))
        drawing.add(String(x + bar_width / 2, bottom + bar_height + 6, str(value), textAnchor="middle", fontName="Helvetica-Bold", fontSize=7, fillColor=colors.HexColor("#334155")))
        drawing.add(String(x + bar_width / 2, 12, _truncate(labels[index], 13), textAnchor="middle", fontName="Helvetica", fontSize=6, fillColor=colors.HexColor("#475569")))
    return _scaled_chart_drawing(drawing)


def _horizontal_bar_chart(*, title: str, labels: list[str], values: list[int], palette: list[colors.Color], accent_color: colors.Color):
    width = 250
    height = 170
    left = 78
    top = 44
    row_height = 16
    chart_width = width - left - 28
    max_value = max(max(values), 1)
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, title, fontName="Helvetica-Bold", fontSize=10, fillColor=accent_color))

    for index, value in enumerate(values[:7]):
        y = height - top - (index * row_height)
        bar_width = 0 if max_value == 0 else (value / max_value) * chart_width
        bar_color = palette[index % len(palette)] if palette else accent_color
        drawing.add(String(10, y + 2, _truncate(labels[index], 18), fontName="Helvetica", fontSize=6.5, fillColor=colors.HexColor("#475569")))
        drawing.add(Rect(left, y, chart_width, 8, fillColor=colors.HexColor("#e5e7eb"), strokeColor=colors.HexColor("#e5e7eb"), rx=2, ry=2))
        if bar_width > 0:
            drawing.add(Rect(left, y, bar_width, 8, fillColor=bar_color, strokeColor=bar_color, rx=2, ry=2))
        drawing.add(String(left + max(bar_width, 0) + 4, y + 1, str(value), fontName="Helvetica-Bold", fontSize=7, fillColor=colors.HexColor("#334155")))
    return _scaled_chart_drawing(drawing)


def _pie_chart(*, title: str, labels: list[str], values: list[int], palette: list[colors.Color], accent_color: colors.Color, no_data_label: str = "Sin datos"):
    width = 250
    height = 170
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, title, fontName="Helvetica-Bold", fontSize=10, fillColor=accent_color))

    total = sum(values) if any(values) else 0
    chart_values = values if any(values) else [1]
    chart_labels = labels if any(values) else [no_data_label]
    chart_palette = palette if any(values) else [colors.HexColor("#cbd5e1")]

    pie = Pie()
    pie.x = 34
    pie.y = 34
    pie.width = 90
    pie.height = 90
    pie.data = chart_values
    pie.slices.strokeWidth = 0.5
    pie.slices.strokeColor = colors.white
    for index, color in enumerate(chart_palette):
        pie.slices[index].fillColor = color
    drawing.add(pie)

    legend = Legend()
    legend.x = 150
    legend.y = 108
    legend.dx = 7
    legend.dy = 7
    legend.fontName = "Helvetica"
    legend.fontSize = 7
    legend.boxAnchor = "nw"
    legend.columnMaximum = 6
    if total > 0:
        legend.colorNamePairs = [
            (chart_palette[index], f"{chart_labels[index]} ({chart_values[index]}) - {round(chart_values[index] / total * 100)}%")
            for index in range(len(chart_values))
        ]
    else:
        legend.colorNamePairs = [(chart_palette[index], f"{chart_labels[index]} ({chart_values[index]})") for index in range(len(chart_values))]
    drawing.add(legend)
    return _scaled_chart_drawing(drawing)


def _coverage_gauge(*, pct: float, accent_color: colors.Color, label: str):
    width = 250
    height = 90
    left = 14
    bar_height = 22
    bar_y = 30
    bar_width = width - left - 14
    clamped = max(0.0, min(100.0, pct))
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, label, fontName="Helvetica-Bold", fontSize=9.5, fillColor=accent_color))
    drawing.add(String(width - 14, height - 18, f"{clamped:.1f}%", textAnchor="end", fontName="Helvetica-Bold", fontSize=12, fillColor=colors.HexColor("#0f172a")))
    drawing.add(Rect(left, bar_y, bar_width, bar_height, fillColor=colors.HexColor("#e5e7eb"), strokeColor=colors.HexColor("#e5e7eb"), rx=6, ry=6))
    filled_width = clamped / 100.0 * bar_width
    if filled_width > 0:
        drawing.add(Rect(left, bar_y, filled_width, bar_height, fillColor=accent_color, strokeColor=accent_color, rx=6, ry=6))
    return _scaled_chart_drawing(drawing)


def _grouped_bar_chart(*, title: str, labels: list[str], series: list[tuple[str, list[int], colors.Color]], accent_color: colors.Color):
    width = 250
    height = 170
    left = 22
    bottom = 34
    chart_height = 82
    chart_width = width - left - 14
    all_values = [value for _, values, _ in series for value in values]
    max_value = max(all_values) if all_values else 1
    max_value = max(max_value, 1)
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, title, fontName="Helvetica-Bold", fontSize=9.5, fillColor=accent_color))

    grid_color = colors.HexColor("#cbd5e1")
    for step in range(5):
        y = bottom + (chart_height / 4) * step
        drawing.add(Line(left, y, width - 8, y, strokeColor=grid_color, strokeWidth=0.4))

    slot_width = chart_width / max(len(labels), 1)
    group_width = slot_width * 0.72
    series_count = max(len(series), 1)
    bar_width = group_width / series_count

    for label_index, label in enumerate(labels):
        slot_x = left + slot_width * label_index + (slot_width - group_width) / 2
        for series_index, (_series_label, values, color) in enumerate(series):
            value = values[label_index] if label_index < len(values) else 0
            bar_height = 0 if max_value == 0 else (value / max_value) * chart_height
            x = slot_x + bar_width * series_index
            if bar_height > 0:
                drawing.add(Rect(x, bottom, max(bar_width - 1, 1), bar_height, fillColor=color, strokeColor=color, rx=1.5, ry=1.5))
            drawing.add(
                String(
                    x + bar_width / 2,
                    bottom + bar_height + 4,
                    str(value),
                    textAnchor="middle",
                    fontName="Helvetica-Bold",
                    fontSize=6,
                    fillColor=colors.HexColor("#334155"),
                )
            )
        drawing.add(
            String(
                slot_x + group_width / 2,
                bottom - 10,
                _truncate(label, 12),
                textAnchor="middle",
                fontName="Helvetica",
                fontSize=6,
                fillColor=colors.HexColor("#475569"),
            )
        )

    legend_x = left
    legend_y = 8
    for series_label, _values, color in series:
        drawing.add(Rect(legend_x, legend_y, 6, 6, fillColor=color, strokeColor=color))
        drawing.add(String(legend_x + 9, legend_y, series_label, fontName="Helvetica", fontSize=6.5, fillColor=colors.HexColor("#334155")))
        legend_x += 9 + 7 * len(series_label) + 12
    return _scaled_chart_drawing(drawing)


def _line_chart(*, title: str, labels: list[str], series: list[tuple[str, list[int], colors.Color]], accent_color: colors.Color):
    width = 250
    height = 170
    left = 26
    right = 10
    bottom = 26
    top_pad = 40
    chart_width = width - left - right
    plot_top = height - top_pad
    plot_height = plot_top - bottom
    all_values = [value for _, values, _ in series for value in values]
    max_value = max(all_values) if all_values else 1
    max_value = max(max_value, 1)

    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f8fafc"), strokeColor=colors.HexColor("#e2e8f0"), rx=8, ry=8))
    drawing.add(String(12, height - 18, title, fontName="Helvetica-Bold", fontSize=9.5, fillColor=accent_color))

    legend_x = left
    legend_y = height - 30
    for series_label, _values, color in series:
        drawing.add(Rect(legend_x, legend_y, 6, 6, fillColor=color, strokeColor=color))
        drawing.add(String(legend_x + 9, legend_y, series_label, fontName="Helvetica", fontSize=6.5, fillColor=colors.HexColor("#334155")))
        legend_x += 9 + 6 * len(series_label) + 10

    grid_color = colors.HexColor("#cbd5e1")
    for step in range(4):
        y = bottom + (plot_height / 3) * step
        drawing.add(Line(left, y, width - right, y, strokeColor=grid_color, strokeWidth=0.4))

    point_count = len(labels)
    slot_width = chart_width / max(point_count - 1, 1) if point_count > 1 else 0

    for index, label in enumerate(labels):
        x = left + slot_width * index if point_count > 1 else left
        drawing.add(
            String(x, bottom - 10, _truncate(label, 8), textAnchor="middle", fontName="Helvetica", fontSize=6, fillColor=colors.HexColor("#475569"))
        )

    for _series_label, values, color in series:
        points = []
        for index in range(point_count):
            value = values[index] if index < len(values) else 0
            x = left + slot_width * index if point_count > 1 else left
            y = bottom + (0 if max_value == 0 else (value / max_value) * plot_height)
            points.append((x, y, value))
        for point_index in range(len(points) - 1):
            x1, y1, _ = points[point_index]
            x2, y2, _ = points[point_index + 1]
            drawing.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=1.4))
        for x, y, value in points:
            drawing.add(Circle(x, y, 1.8, fillColor=color, strokeColor=color))
            if value:
                drawing.add(
                    String(x, y + 4, str(value), textAnchor="middle", fontName="Helvetica-Bold", fontSize=5.5, fillColor=colors.HexColor("#334155"))
                )
    return _scaled_chart_drawing(drawing)


def _heading(text: str, style: ParagraphStyle, bookmark: str, level: int):
    paragraph = Paragraph(text, style)
    paragraph._toc_level = level
    paragraph._bookmark_name = bookmark
    return paragraph


def _build_styles(accent_color: colors.Color, variant: str):
    sample = getSampleStyleSheet()
    is_technical = variant == "technical"
    return {
        "cover_title": ParagraphStyle(
            "CoverTitle",
            parent=sample["Title"],
            fontName="Helvetica-Bold",
            fontSize=24 if is_technical else 25,
            leading=30 if is_technical else 31,
            textColor=colors.white,
            alignment=TA_CENTER,
            spaceAfter=10,
        ),
        "cover_subtitle": ParagraphStyle(
            "CoverSubtitle",
            parent=sample["Heading2"],
            fontName="Helvetica",
            fontSize=14,
            leading=18,
            textColor=colors.Color(1, 1, 1, alpha=0.92),
            alignment=TA_CENTER,
            spaceAfter=6,
        ),
        "cover_kicker": ParagraphStyle(
            "CoverKicker",
            parent=sample["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#d1d5db") if is_technical else accent_color,
            alignment=TA_CENTER,
        ),
        "cover_note": ParagraphStyle(
            "CoverNote",
            parent=sample["BodyText"],
            fontSize=10,
            leading=14,
            textColor=colors.Color(1, 1, 1, alpha=0.9) if is_technical else colors.Color(1, 1, 1, alpha=0.78),
            alignment=TA_CENTER,
        ),
        "cover_meta_label": ParagraphStyle(
            "CoverMetaLabel",
            parent=sample["BodyText"],
            fontSize=10,
            leading=13,
            textColor=colors.HexColor("#64748b") if is_technical else colors.Color(1, 1, 1, alpha=0.74),
        ),
        "cover_meta_value": ParagraphStyle(
            "CoverMetaValue",
            parent=sample["BodyText"],
            fontSize=10,
            leading=13,
            textColor=TECHNICAL_NAVY if is_technical else colors.white,
        ),
        "cover_kpi": ParagraphStyle(
            "CoverKpi",
            parent=sample["BodyText"],
            leading=15,
            textColor=TECHNICAL_NAVY if is_technical else colors.white,
            alignment=TA_LEFT,
        ),
        "cover_small": ParagraphStyle(
            "CoverSmall",
            parent=sample["BodyText"],
            fontSize=9,
            leading=12,
            textColor=TECHNICAL_NAVY if is_technical else colors.white,
        ),
        "section_heading": ParagraphStyle(
            "SectionHeading",
            parent=sample["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=16 if is_technical else 18,
            leading=22,
            textColor=TECHNICAL_RED if is_technical else accent_color,
            alignment=TA_LEFT,
            spaceBefore=8,
            spaceAfter=10,
        ),
        "subsection_heading": ParagraphStyle(
            "SubsectionHeading",
            parent=sample["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=8,
        ),
        "finding_title": ParagraphStyle(
            "FindingTitle",
            parent=sample["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=2,
        ),
        "body": ParagraphStyle(
            "Body",
            parent=sample["BodyText"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#1e293b"),
            spaceAfter=8,
        ),
        "metric_card": ParagraphStyle(
            "MetricCard",
            parent=sample["BodyText"],
            fontName="Helvetica",
            textColor=colors.HexColor("#0f172a"),
            leading=14,
        ),
        "table_cell": ParagraphStyle(
            "TableCell",
            parent=sample["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            leading=11,
            textColor=colors.HexColor("#1e293b"),
            spaceAfter=0,
        ),
        "table_cell_bold": ParagraphStyle(
            "TableCellBold",
            parent=sample["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=11,
            textColor=TECHNICAL_NAVY if is_technical else colors.HexColor("#0f172a"),
            spaceAfter=0,
        ),
        "severity_kpi": ParagraphStyle(
            "SeverityKpi",
            parent=sample["BodyText"],
            leading=16,
            alignment=TA_CENTER,
        ),
        "cover_kpi_value": ParagraphStyle(
            "CoverKpiValue",
            parent=sample["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#0f172a"),
        ),
    }


def _simple_table_style(variant: str = "executive"):
    if variant == "technical":
        return TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f9")),
                ("TEXTCOLOR", (0, 0), (-1, 0), TECHNICAL_NAVY),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.6, TECHNICAL_BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TECHNICAL_BG]),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
    )


def _detail_table_style(variant: str = "executive"):
    if variant == "technical":
        return TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf2fb")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#edf2fb")),
                ("TEXTCOLOR", (0, 0), (0, -1), TECHNICAL_NAVY),
                ("TEXTCOLOR", (2, 0), (2, -1), TECHNICAL_NAVY),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, TECHNICAL_BORDER),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f8fafc")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
    )


def _logo_image(data_url: str | None):
    if not data_url or "," not in data_url:
        return None
    try:
        _, raw_data = data_url.split(",", 1)
        decoded = base64.b64decode(raw_data)
    except Exception:
        return None
    image = Image(io.BytesIO(decoded))
    image._restrictSize(4.8 * cm, 4.8 * cm)
    image.hAlign = "CENTER"
    return image


def _data_url_to_image_reader(data_url: str | None):
    if not data_url or "," not in data_url:
        return None
    try:
        _, raw_data = data_url.split(",", 1)
        decoded = base64.b64decode(raw_data)
        return ImageReader(io.BytesIO(decoded))
    except Exception:
        return None


def _accent_color(value: str | None):
    try:
        return colors.HexColor(value or "#06b6d4")
    except Exception:
        return colors.HexColor("#06b6d4")


def _filter_labels(filters: dict, language: str) -> list[str]:
    labels: list[str] = []
    severity_values = filters.get("severity_filter") or []
    status_values = filters.get("status_filter") or []
    severity_labels = SEVERITY_LABELS[language]
    status_labels = STATUS_LABELS[language]
    if severity_values:
        labels.append(t(language, "filters_label_severity") + ": " + ", ".join(severity_labels.get(item, item) for item in severity_values))
    if status_values:
        labels.append(t(language, "filters_label_status") + ": " + ", ".join(status_labels.get(item, item) for item in status_values))
    if filters.get("date_from"):
        labels.append(f"{t(language, 'filters_from')}: {filters['date_from']}")
    if filters.get("date_to"):
        labels.append(f"{t(language, 'filters_to')}: {filters['date_to']}")
    return labels


def _format_date(value: str | None):
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d")
    except ValueError:
        return value[:10]


def _truncate(value: str, length: int):
    if len(value) <= length:
        return value
    return value[: max(0, length - 3)] + "..."


def _safe_paragraph_text(value: object) -> str:
    return escape(str(value or "")).replace("\n", "<br/>")


def _safe_inline_text(value: object) -> str:
    return escape(str(value or ""))


def _cell(value: object, styles: dict, bold: bool = False):
    style = styles["table_cell_bold"] if bold else styles["table_cell"]
    return Paragraph(_safe_inline_text(value), style)


def _auto_summary_text(metrics: dict, variant: str, language: str) -> str:
    total = metrics.get("findings_total", 0)
    high_risk = metrics.get("high_risk_total", 0)
    open_total = metrics.get("open_total", 0)
    assets = metrics.get("assets_total", 0)
    key = "summary_auto_technical" if variant == "technical" else "summary_auto_executive"
    return t(language, key, total=total, assets=assets, high_risk=high_risk, open_total=open_total)


def _risk_posture_level(metrics: dict) -> str:
    severity_counts = metrics.get("severity_counts", {})
    if severity_counts.get("critical", 0) > 0:
        return "critical"
    if severity_counts.get("high", 0) > 0:
        return "high"
    if severity_counts.get("medium", 0) > 0:
        return "medium"
    return "low"


def _auto_posture_text(metrics: dict, language: str) -> str:
    level_key = _risk_posture_level(metrics)
    level = RISK_POSTURE_LABELS[language][level_key]
    total = metrics.get("findings_total", 0)
    high_risk = metrics.get("high_risk_total", 0)
    assets = metrics.get("assets_total", 0)
    coverage = metrics.get("coverage") or {}
    coverage_pct = coverage.get("coverage_pct")
    coverage_sentence = t(language, "posture_coverage_sentence", pct=f"{coverage_pct:.1f}") if coverage_pct is not None else ""
    return t(
        language,
        "posture_sentence",
        level=level.upper(),
        total=total,
        assets=assets,
        high_risk=high_risk,
        coverage_sentence=coverage_sentence,
    )


def _auto_business_impact_text(metrics: dict, language: str) -> str:
    severity_counts = metrics.get("severity_counts", {})
    critical = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    top_assets = metrics.get("top_assets") or []
    top_asset_name = top_assets[0].get("name") if top_assets else None
    if critical or high:
        asset_clause = t(language, "business_impact_asset_clause", name=top_asset_name) if top_asset_name else ""
        return t(language, "business_impact_with_risk", critical=critical, high=high, asset_clause=asset_clause)
    return t(language, "business_impact_low")


def _auto_recommendations_text(metrics: dict, language: str) -> str:
    level_key = _risk_posture_level(metrics)
    open_total = metrics.get("open_total", 0)
    priority_matrix = metrics.get("priority_matrix") or {}
    overdue = (priority_matrix.get("counts") or {}).get("today", 0)
    recommendations = []
    if overdue:
        recommendations.append(t(language, "reco_overdue", n=overdue))
    if level_key in {"critical", "high"}:
        recommendations.append(t(language, "reco_high_level"))
    if open_total:
        recommendations.append(t(language, "reco_open_followup", n=open_total))
    recommendations.append(t(language, "reco_recurring"))
    return " ".join(recommendations)
