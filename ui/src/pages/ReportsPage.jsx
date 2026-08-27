import { useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { useBranding } from "../context/BrandingContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch } from "../utils/api";
import "../Reports.css";

const variantLabels = {
  executive: "Ejecutivo",
  technical: "Técnico",
};

const severityLabels = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Informativa",
};

const statusLabels = {
  open: "Abierto",
  triaged: "Triage",
  accepted: "Aceptado",
  fixed: "Corregido",
  false_positive: "Falso positivo",
};

function emptyTemplate() {
  return {
    title: "",
    subtitle: "",
    prepared_by: "",
    confidentiality_notice: "",
    executive_summary: "",
    scope: "",
    methodology: "",
    business_impact: "",
    strategic_recommendations: "",
    footer_note: "",
    cover_background_data_url: "",
    header_logo_data_url: "",
    header_process_name: "",
    header_report_name: "",
    header_code: "",
    header_version: "",
    header_date: "",
    footer_contact: "",
    footer_website: "",
    footer_logo_data_url: "",
    updated_at: null,
  };
}

function normalizeTemplate(value) {
  const base = emptyTemplate();
  const payload = value || {};
  return {
    ...base,
    ...payload,
    cover_background_data_url: payload.cover_background_data_url || "",
    header_logo_data_url: payload.header_logo_data_url || "",
    header_process_name: payload.header_process_name || "",
    header_report_name: payload.header_report_name || "",
    header_code: payload.header_code || "",
    header_version: payload.header_version || "",
    header_date: payload.header_date || "",
    footer_contact: payload.footer_contact || "",
    footer_website: payload.footer_website || "",
    footer_logo_data_url: payload.footer_logo_data_url || "",
  };
}

function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(new Error(`No se pudo leer ${file.name}`));
    reader.readAsDataURL(file);
  });
}

function emptySummary() {
  return {
    project_id: null,
    project_name: "",
    variant: "executive",
    severity_filter: [],
    status_filter: [],
    date_from: null,
    date_to: null,
    assets_total: 0,
    scans_total: 0,
    findings_total: 0,
    open_total: 0,
    high_risk_total: 0,
    severity_counts: {},
    status_counts: {},
    top_assets: [],
    assets_registered: 0,
    coverage_pct: 0,
    scan_tools: [],
    scan_date_from: null,
    scan_date_to: null,
    priority_matrix: {},
    trend: null,
  };
}

function defaultExportFilters() {
  return {
    variant: "executive",
    severity: [],
    status: [],
    dateFrom: "",
    dateTo: "",
    language: "es",
  };
}

const languageLabels = {
  es: "Español",
  en: "English",
};

function formatTimestamp(value) {
  if (!value) {
    return "Nunca";
  }
  return new Date(value).toLocaleString("es-CO");
}

function parseFilename(contentDisposition, fallbackName) {
  if (!contentDisposition) {
    return fallbackName;
  }
  const match = contentDisposition.match(/filename="?([^";]+)"?/i);
  return match?.[1] || fallbackName;
}

function buildQuery(filters) {
  const params = new URLSearchParams();
  params.set("variant", filters.variant);
  if (filters.severity.length) {
    params.set("severity", filters.severity.join(","));
  }
  if (filters.status.length) {
    params.set("status", filters.status.join(","));
  }
  if (filters.dateFrom) {
    params.set("date_from", filters.dateFrom);
  }
  if (filters.dateTo) {
    params.set("date_to", filters.dateTo);
  }
  params.set("language", filters.language || "es");
  return params.toString();
}

function toggleFilterValue(currentValues, value) {
  if (currentValues.includes(value)) {
    return currentValues.filter((item) => item !== value);
  }
  return [...currentValues, value];
}

export default function ReportsPage() {
  const { orgId, projectId, orgs, projects } = useProject();
  const { branding } = useBranding();
  const [activeTab, setActiveTab] = useState("template");
  const [template, setTemplate] = useState(emptyTemplate());
  const [summary, setSummary] = useState(emptySummary());
  const [exportFilters, setExportFilters] = useState(defaultExportFilters());
  const [loadingTemplate, setLoadingTemplate] = useState(false);
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name || "",
    [orgId, orgs]
  );
  const selectedProjectName = useMemo(
    () => projects.find((project) => String(project.id) === String(projectId))?.name || "",
    [projectId, projects]
  );

  useEffect(() => {
    let cancelled = false;

    async function loadTemplate() {
      if (!orgId) {
        if (!cancelled) {
          setTemplate(emptyTemplate());
          setLoadingTemplate(false);
        }
        return;
      }
      try {
        if (!cancelled) {
          setLoadingTemplate(true);
        }
        const response = await authFetch(`${API_BASE}/orgs/${orgId}/report-template`);
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudo cargar la plantilla de reporte");
        }
        const data = await response.json();
        if (!cancelled) {
          setTemplate(normalizeTemplate(data));
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudo cargar la plantilla de reporte");
        }
      } finally {
        if (!cancelled) {
          setLoadingTemplate(false);
        }
      }
    }

    loadTemplate();
    return () => {
      cancelled = true;
    };
  }, [orgId]);

  useEffect(() => {
    let cancelled = false;

    async function loadSummary() {
      if (!projectId) {
        if (!cancelled) {
          setSummary(emptySummary());
          setLoadingSummary(false);
        }
        return;
      }
      try {
        if (!cancelled) {
          setLoadingSummary(true);
        }
        const query = buildQuery(exportFilters);
        const response = await authFetch(`${API_BASE}/projects/${projectId}/reports/summary?${query}`);
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudo cargar el resumen del reporte");
        }
        const data = await response.json();
        if (!cancelled) {
          setSummary(data || emptySummary());
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudo cargar el resumen del reporte");
        }
      } finally {
        if (!cancelled) {
          setLoadingSummary(false);
        }
      }
    }

    loadSummary();
    return () => {
      cancelled = true;
    };
  }, [projectId, exportFilters]);

  async function handleTemplateSave(event) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/report-template`, {
        method: "PUT",
        body: JSON.stringify({
          title: template.title,
          subtitle: template.subtitle,
          prepared_by: template.prepared_by,
          confidentiality_notice: template.confidentiality_notice,
          executive_summary: template.executive_summary,
          scope: template.scope,
          methodology: template.methodology,
          business_impact: template.business_impact,
          strategic_recommendations: template.strategic_recommendations,
          footer_note: template.footer_note,
          cover_background_data_url: template.cover_background_data_url || null,
          header_logo_data_url: template.header_logo_data_url || null,
          header_process_name: template.header_process_name,
          header_report_name: template.header_report_name,
          header_code: template.header_code,
          header_version: template.header_version,
          header_date: template.header_date,
          footer_contact: template.footer_contact,
          footer_website: template.footer_website,
          footer_logo_data_url: template.footer_logo_data_url || null,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo guardar la plantilla de reporte");
      }
      const data = await response.json();
      setTemplate(normalizeTemplate(data));
      setSuccess("Plantilla PDF guardada correctamente.");
    } catch (err) {
      setError(err.message || "No se pudo guardar la plantilla de reporte");
    } finally {
      setSaving(false);
    }
  }

  async function handleTemplateReset() {
    if (!orgId) {
      return;
    }
    if (!window.confirm("Esto restablecerá la plantilla PDF del cliente seleccionado. ¿Continuar?")) {
      return;
    }
    setResetting(true);
    setError("");
    setSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/report-template`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo restablecer la plantilla de reporte");
      }
      const data = await response.json();
      setTemplate(normalizeTemplate(data));
      setSuccess("Plantilla PDF restablecida a valores por defecto.");
    } catch (err) {
      setError(err.message || "No se pudo restablecer la plantilla de reporte");
    } finally {
      setResetting(false);
    }
  }

  async function handleTemplateImageChange(field, file) {
    if (!file) {
      return;
    }
    try {
      const dataUrl = await fileToDataUrl(file);
      setTemplate((prev) => ({ ...prev, [field]: dataUrl }));
    } catch (err) {
      setError(err.message || "No se pudo cargar la imagen");
    }
  }

  async function handleDownloadPdf() {
    if (!projectId) {
      return;
    }
    setDownloading(true);
    setError("");
    setSuccess("");
    try {
      const query = buildQuery(exportFilters);
      const response = await authFetch(`${API_BASE}/projects/${projectId}/reports/pdf?${query}`);
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo generar el PDF");
      }
      const blob = await response.blob();
      const fallbackName = `reporte_${variantLabels[exportFilters.variant].toLowerCase()}_${selectedProjectName || "proyecto"}.pdf`;
      const filename = parseFilename(response.headers.get("Content-Disposition"), fallbackName);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      setSuccess(`PDF ${variantLabels[exportFilters.variant].toLowerCase()} generado y descargado.`);
    } catch (err) {
      setError(err.message || "No se pudo generar el PDF");
    } finally {
      setDownloading(false);
    }
  }

  function resetExportFilters() {
    setExportFilters(defaultExportFilters());
  }

  if (!orgId) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un cliente"
        description="Elige un cliente para personalizar la plantilla del PDF y sus reportes ejecutivos o técnicos."
      />
    );
  }

  return (
    <section className="reports-section">
      <div className="reports-header">
        <div>
          <h2 className="reports-title">Reportes</h2>
          <p className="reports-subtitle">
            Genera PDFs ejecutivos o técnicos con portada premium, tabla de contenido, KPIs, gráficas y filtros por fecha, severidad y estado.
          </p>
        </div>
      </div>

      <div className="reports-tabs" role="tablist" aria-label="Pestañas de reportes">
        <button
          type="button"
          className={`reports-tab ${activeTab === "template" ? "reports-tab--active" : ""}`}
          onClick={() => setActiveTab("template")}
        >
          Plantilla PDF
        </button>
        <button
          type="button"
          className={`reports-tab ${activeTab === "export" ? "reports-tab--active" : ""}`}
          onClick={() => setActiveTab("export")}
        >
          Exportar PDF
        </button>
      </div>

      {error && <div className="reports-banner reports-banner--error">{error}</div>}
      {success && <div className="reports-banner reports-banner--success">{success}</div>}

      {activeTab === "template" ? (
        <div className="reports-grid">
          <article className="card reports-card reports-preview-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Preview premium</h3>
                <p className="card-subtitle">La portada usará el branding de `Diseño` y la misma plantilla servirá para versión ejecutiva y técnica.</p>
              </div>
            </div>

            <div className="reports-preview-shell">
              <div
                className="reports-preview-cover reports-preview-cover--premium"
                style={{
                  borderColor: branding?.accent_color || "#06b6d4",
                  backgroundImage: template.cover_background_data_url
                    ? `linear-gradient(rgba(8,12,24,.58), rgba(8,12,24,.58)), url(${template.cover_background_data_url})`
                    : undefined,
                  backgroundSize: "cover",
                  backgroundPosition: "center",
                }}
              >
                <div className="reports-preview-cover-glow" style={{ background: branding?.accent_color || "#06b6d4" }} />
                {(template.header_logo_data_url || branding?.logo_data_url) ? (
                  <img className="reports-preview-logo" src={template.header_logo_data_url || branding.logo_data_url} alt={branding?.brand_name || selectedOrgName} />
                ) : (
                  <div className="reports-preview-logo-fallback">🔒</div>
                )}
                <h4>{template.title || "Informe Ejecutivo de Vulnerabilidades"}</h4>
                <p>{template.subtitle || selectedProjectName || "Proyecto seleccionado"}</p>
                <span>{template.confidentiality_notice || "Documento confidencial para revisión ejecutiva."}</span>
              </div>

              <div className="reports-preview-meta">
                <strong>El PDF ahora incluye</strong>
                <ul>
                  <li>Portada con look corporativo y branding del cliente</li>
                  <li>Tabla de contenido automática</li>
                  <li>KPIs ejecutivos y gráficas</li>
                  <li>Versión ejecutiva o técnica</li>
                  <li>Filtros por fecha, severidad y estado</li>
                </ul>
                <p>Última actualización de plantilla: {formatTimestamp(template.updated_at)}</p>
              </div>
            </div>
          </article>

          <article className="card reports-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Plantilla del cliente</h3>
                <p className="card-subtitle">Se aplica a cualquier PDF del cliente `{selectedOrgName}`.</p>
              </div>
            </div>

            <form className="reports-form" onSubmit={handleTemplateSave}>
              <div className="reports-form-grid">
                <div className="form-group">
                  <label className="form-label">Título</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Informe Ejecutivo de Vulnerabilidades"
                    value={template.title}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, title: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Subtítulo</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder={selectedProjectName || "Proyecto / campaña"}
                    value={template.subtitle}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, subtitle: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Preparado por</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder={branding?.brand_name || selectedOrgName || "Equipo de seguridad"}
                    value={template.prepared_by}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, prepared_by: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Nota de confidencialidad</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Documento confidencial para revisión ejecutiva"
                    value={template.confidentiality_notice}
                    onChange={(event) =>
                      setTemplate((prev) => ({ ...prev, confidentiality_notice: event.target.value }))
                    }
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Imagen de fondo para portada</label>
                  <input
                    className="form-input"
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                    onChange={(event) => handleTemplateImageChange("cover_background_data_url", event.target.files?.[0])}
                  />
                  {template.cover_background_data_url ? (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setTemplate((prev) => ({ ...prev, cover_background_data_url: "" }))}
                    >
                      Quitar imagen de portada
                    </button>
                  ) : null}
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Logo del encabezado del PDF</label>
                  <input
                    className="form-input"
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                    onChange={(event) => handleTemplateImageChange("header_logo_data_url", event.target.files?.[0])}
                  />
                  {template.header_logo_data_url ? (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setTemplate((prev) => ({ ...prev, header_logo_data_url: "" }))}
                    >
                      Quitar logo encabezado
                    </button>
                  ) : null}
                </div>

                <div className="form-group">
                  <label className="form-label">Encabezado - Proceso</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="PROCESO GESTION DE SOC-NOC"
                    value={template.header_process_name}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, header_process_name: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Encabezado - Nombre informe</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Informe de SOC"
                    value={template.header_report_name}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, header_report_name: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Encabezado - Código</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="SN-FR-01"
                    value={template.header_code}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, header_code: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Encabezado - Versión</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="01"
                    value={template.header_version}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, header_version: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Encabezado - Fecha</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="06/03/2026"
                    value={template.header_date}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, header_date: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Pie de página - Contacto</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="comercial@wexler.com.co"
                    value={template.footer_contact}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, footer_contact: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Pie de página - Sitio web</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="www.wexler.com.co"
                    value={template.footer_website}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, footer_website: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Logo del pie de página</label>
                  <input
                    className="form-input"
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                    onChange={(event) => handleTemplateImageChange("footer_logo_data_url", event.target.files?.[0])}
                  />
                  {template.footer_logo_data_url ? (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setTemplate((prev) => ({ ...prev, footer_logo_data_url: "" }))}
                    >
                      Quitar logo pie
                    </button>
                  ) : null}
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Resumen / introducción</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Se usa como narrativa principal del PDF. Si está vacío, el sistema generará un resumen automático."
                    value={template.executive_summary}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, executive_summary: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Alcance</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Describe activos, APIs, aplicaciones o segmentos cubiertos por el informe."
                    value={template.scope}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, scope: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Metodología</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Explica el enfoque del assessment: manual, automatizado, caja negra, caja gris, etc."
                    value={template.methodology}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, methodology: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Impacto al negocio (informe ejecutivo)</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Si se explotan los hallazgos críticos, ¿qué pasaría? Ej: riesgo de interrupción del servicio, filtración de datos de clientes. Si se deja vacío, se genera automáticamente a partir de la severidad de los hallazgos."
                    value={template.business_impact}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, business_impact: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Recomendaciones estratégicas (informe ejecutivo)</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Acciones a alto nivel para dirección. Si se deja vacío, se genera automáticamente a partir de los hallazgos abiertos y vencidos."
                    value={template.strategic_recommendations}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, strategic_recommendations: event.target.value }))}
                  />
                </div>

                <div className="form-group reports-form-grid-full">
                  <label className="form-label">Nota de pie</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Documento generado por CYWEX"
                    value={template.footer_note}
                    onChange={(event) => setTemplate((prev) => ({ ...prev, footer_note: event.target.value }))}
                  />
                </div>
              </div>

              <div className="reports-actions">
                <button className={`btn btn-primary ${saving ? "btn-loading" : ""}`} type="submit" disabled={saving || resetting || loadingTemplate}>
                  Guardar plantilla
                </button>
                <button className="btn btn-secondary" type="button" onClick={handleTemplateReset} disabled={saving || resetting}>
                  Restablecer plantilla
                </button>
              </div>
            </form>
          </article>
        </div>
      ) : (
        <div className="reports-export-grid">
          <article className="card reports-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Exportar PDF</h3>
                <p className="card-subtitle">Selecciona la variante y filtra qué quieres incluir en el informe.</p>
              </div>
            </div>

            {projectId ? (
              <div className="reports-export-content">
                <div className="reports-variant-grid">
                  {Object.entries(variantLabels).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      className={`reports-variant-card ${exportFilters.variant === key ? "reports-variant-card--active" : ""}`}
                      onClick={() => setExportFilters((prev) => ({ ...prev, variant: key }))}
                    >
                      <strong>{label}</strong>
                      <span>
                        {key === "executive"
                          ? "Pensado para dirección, comité o stakeholders."
                          : "Pensado para equipos técnicos y de remediación."}
                      </span>
                    </button>
                  ))}
                </div>

                <div className="reports-filter-grid">
                  <div className="form-group reports-filter-group--multi">
                    <label className="form-label">Idioma del PDF</label>
                    <div className="reports-multi-filter" role="group" aria-label="Idioma del PDF">
                      {Object.entries(languageLabels).map(([value, label]) => (
                        <button
                          key={value}
                          type="button"
                          className={`reports-filter-chip ${exportFilters.language === value ? "reports-filter-chip--active" : ""}`}
                          onClick={() => setExportFilters((prev) => ({ ...prev, language: value }))}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="form-group reports-filter-group--multi">
                    <label className="form-label">Severidad</label>
                    <div className="reports-multi-filter" role="group" aria-label="Filtrar por severidad">
                      <button
                        type="button"
                        className={`reports-filter-chip ${exportFilters.severity.length === 0 ? "reports-filter-chip--active" : ""}`}
                        onClick={() => setExportFilters((prev) => ({ ...prev, severity: [] }))}
                      >
                        Todas
                      </button>
                      {Object.entries(severityLabels).map(([value, label]) => (
                        <button
                          key={value}
                          type="button"
                          className={`reports-filter-chip ${exportFilters.severity.includes(value) ? "reports-filter-chip--active" : ""}`}
                          onClick={() => setExportFilters((prev) => ({
                            ...prev,
                            severity: toggleFilterValue(prev.severity, value),
                          }))}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="form-group reports-filter-group--multi">
                    <label className="form-label">Estado</label>
                    <div className="reports-multi-filter" role="group" aria-label="Filtrar por estado">
                      <button
                        type="button"
                        className={`reports-filter-chip ${exportFilters.status.length === 0 ? "reports-filter-chip--active" : ""}`}
                        onClick={() => setExportFilters((prev) => ({ ...prev, status: [] }))}
                      >
                        Todos
                      </button>
                      {Object.entries(statusLabels).map(([value, label]) => (
                        <button
                          key={value}
                          type="button"
                          className={`reports-filter-chip ${exportFilters.status.includes(value) ? "reports-filter-chip--active" : ""}`}
                          onClick={() => setExportFilters((prev) => ({
                            ...prev,
                            status: toggleFilterValue(prev.status, value),
                          }))}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Desde</label>
                    <input
                      className="form-input"
                      type="date"
                      value={exportFilters.dateFrom}
                      onChange={(event) => setExportFilters((prev) => ({ ...prev, dateFrom: event.target.value }))}
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label">Hasta</label>
                    <input
                      className="form-input"
                      type="date"
                      value={exportFilters.dateTo}
                      onChange={(event) => setExportFilters((prev) => ({ ...prev, dateTo: event.target.value }))}
                    />
                  </div>
                </div>

                <div className="reports-actions">
                  <button className="btn btn-secondary" type="button" onClick={resetExportFilters} disabled={downloading || loadingSummary}>
                    Limpiar filtros
                  </button>
                  <button
                    className={`btn btn-primary ${downloading ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleDownloadPdf}
                    disabled={downloading || loadingSummary}
                  >
                    Descargar PDF {variantLabels[exportFilters.variant].toLowerCase()}
                  </button>
                </div>

                <div className="reports-export-kpis">
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">Cliente</span>
                    <strong>{selectedOrgName}</strong>
                  </div>
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">Proyecto</span>
                    <strong>{selectedProjectName || "Proyecto seleccionado"}</strong>
                  </div>
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">Hallazgos en reporte</span>
                    <strong>{loadingSummary ? "..." : summary.findings_total}</strong>
                  </div>
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">Riesgo alto / crítico</span>
                    <strong>{loadingSummary ? "..." : summary.high_risk_total}</strong>
                  </div>
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">Cobertura de activos</span>
                    <strong>
                      {loadingSummary ? "..." : `${summary.coverage_pct}% (${summary.assets_registered} registrados)`}
                    </strong>
                  </div>
                  <div className="reports-export-kpi">
                    <span className="reports-export-kpi-label">SLA vencido / esta semana</span>
                    <strong>
                      {loadingSummary
                        ? "..."
                        : `${summary.priority_matrix?.counts?.today || 0} / ${summary.priority_matrix?.counts?.this_week || 0}`}
                    </strong>
                  </div>
                </div>

                <div className="reports-export-note">
                  <p>
                    El PDF {variantLabels[exportFilters.variant].toLowerCase()} incluirá portada premium, tabla de contenido, KPIs y gráficas basadas en los filtros actuales.
                  </p>
                  <p>
                    Hallazgos abiertos/triage/aceptados: <strong>{loadingSummary ? "..." : summary.open_total}</strong>
                  </p>
                  {!loadingSummary && summary.scan_tools?.length ? (
                    <p>
                      Herramientas: <strong>{summary.scan_tools.join(", ")}</strong>
                      {summary.scan_date_from && summary.scan_date_to
                        ? ` · Periodo de escaneo: ${summary.scan_date_from} a ${summary.scan_date_to}`
                        : ""}
                    </p>
                  ) : null}
                  {!loadingSummary && summary.trend ? (
                    <p>
                      Tendencia vs. periodo anterior:{" "}
                      <strong>
                        {summary.trend.findings_total_delta_pct === null
                          ? "sin datos previos"
                          : `${summary.trend.findings_total_delta_pct > 0 ? "+" : ""}${summary.trend.findings_total_delta_pct}% hallazgos totales`}
                      </strong>
                    </p>
                  ) : null}
                </div>

                <div className="reports-summary-grid">
                  <div className="reports-summary-card">
                    <h4>Severidad</h4>
                    <ul>
                      {Object.entries(severityLabels).map(([value, label]) => (
                        <li key={value}>
                          <span>{label}</span>
                          <strong>{summary.severity_counts?.[value] || 0}</strong>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div className="reports-summary-card">
                    <h4>Estado</h4>
                    <ul>
                      {Object.entries(statusLabels).map(([value, label]) => (
                        <li key={value}>
                          <span>{label}</span>
                          <strong>{summary.status_counts?.[value] || 0}</strong>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>

                <div className="reports-top-assets-card">
                  <h4>Activos con mayor exposición</h4>
                  {summary.top_assets?.length ? (
                    <div className="reports-top-assets-table">
                      <div className="reports-top-assets-row reports-top-assets-row--head">
                        <span>Activo</span>
                        <span>Hallazgos</span>
                        <span>Mayor severidad</span>
                      </div>
                      {summary.top_assets.map((asset) => (
                        <div key={`${asset.name}-${asset.total}`} className="reports-top-assets-row">
                          <span>{asset.name}</span>
                          <span>{asset.total}</span>
                          <span>{severityLabels[asset.max_severity] || asset.max_severity}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="reports-empty-note">No hay activos con hallazgos para los filtros seleccionados.</p>
                  )}
                </div>
              </div>
            ) : (
              <EmptyState
                icon="default"
                compact
                title="Selecciona un proyecto"
                description="Necesitas un proyecto activo para generar el PDF ejecutivo o técnico."
              />
            )}
          </article>
        </div>
      )}
    </section>
  );
}
