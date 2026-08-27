import { useEffect, useMemo, useState } from "react";
import { PageHeader } from "../components/ui/PageHeader";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch } from "../utils/api";
import { severityLabels, statusLabels } from "../utils/constants";
import "../Remediation.css";

const severityOrder = ["critical", "high", "medium", "low"];

function formatDate(value) {
  if (!value) {
    return "Sin fecha";
  }
  return new Intl.DateTimeFormat("es-CO", { dateStyle: "medium" }).format(new Date(value));
}

function KpiCard({ label, value, hint, tone = "neutral" }) {
  return (
    <article className={`remediation-kpi remediation-kpi--${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{hint}</small>
    </article>
  );
}

export default function RemediationPage() {
  const { projectId, projects } = useProject();
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionSearch, setActionSearch] = useState("");

  const currentProject = useMemo(
    () => projects.find((project) => String(project.id) === String(projectId)),
    [projects, projectId]
  );

  const visibleActions = useMemo(() => {
    const actions = summary?.next_actions || [];
    const query = actionSearch.trim().toLowerCase();
    if (!query) {
      return actions.slice(0, 10);
    }
    return actions.filter((item) => {
      const haystack = [
        item.title,
        item.severity,
        item.status,
        item.asset_name,
        item.asset_uri,
        item.owner,
        item.assignee,
        item.action,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [actionSearch, summary]);

  useEffect(() => {
    if (!projectId) {
      setSummary(null);
      return;
    }

    const controller = new AbortController();
    async function loadSummary() {
      try {
        setLoading(true);
        setError("");
        const response = await authFetch(`${API_BASE}/projects/${projectId}/remediation/control`, {
          signal: controller.signal,
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudo cargar el control de remediacion");
        }
        setSummary(await response.json());
      } catch (loadError) {
        if (loadError.name !== "AbortError") {
          setError(loadError.message || "No se pudo cargar el control de remediacion");
        }
      } finally {
        setLoading(false);
      }
    }

    loadSummary();
    return () => controller.abort();
  }, [projectId]);

  if (!projectId) {
    return (
      <section className="remediation-page">
        <PageHeader
          title="Control de remediacion"
          subtitle="Selecciona un proyecto para ver SLA, responsables y acciones de cierre."
          badge="SOC"
        />
        <div className="remediation-empty">No hay proyecto seleccionado.</div>
      </section>
    );
  }

  return (
    <section className="remediation-page">
      <PageHeader
        title="Control de remediacion"
        subtitle={`Seguimiento operativo para ${currentProject?.name || "el proyecto seleccionado"}`}
        badge="Remediation Control"
      />

      {loading ? <div className="remediation-empty">Cargando control de remediacion...</div> : null}
      {error ? <div className="remediation-error">{error}</div> : null}

      {summary ? (
        <>
          <div className="remediation-kpis">
            <KpiCard label="Abiertos" value={summary.kpis.open} hint="Pendientes de cierre" />
            <KpiCard label="Fuera de SLA" value={summary.kpis.overdue} hint="Requieren escalacion" tone="danger" />
            <KpiCard label="Vencen pronto" value={summary.kpis.due_soon} hint="Proximos 7 dias" tone="warning" />
            <KpiCard label="Sin asignar" value={summary.kpis.unassigned} hint="Falta responsable" tone="warning" />
            <KpiCard label="Criticos/altos" value={summary.kpis.high_risk_open} hint="Riesgo abierto" tone="danger" />
            <KpiCard label="Cumplimiento SLA" value={`${summary.kpis.sla_compliance}%`} hint="Abiertos dentro de plazo" tone="good" />
          </div>

          <div className="remediation-grid">
            <article className="remediation-panel remediation-panel--brief">
              <h2>Resumen ejecutivo</h2>
              <ul>
                {summary.executive_brief.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </article>

            <article className="remediation-panel">
              <h2>SLA por severidad</h2>
              <div className="remediation-sla-list">
                {summary.severity_sla
                  .slice()
                  .sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity))
                  .map((item) => (
                    <div className="remediation-sla-row" key={item.severity}>
                      <div>
                        <strong>{severityLabels[item.severity] || item.severity}</strong>
                        <span>{item.total} abiertos, SLA {item.sla_days} dias</span>
                      </div>
                      <div className="remediation-sla-meter" aria-label={`Cumplimiento ${item.compliance}%`}>
                        <span style={{ width: `${Math.max(0, Math.min(100, item.compliance))}%` }} />
                      </div>
                      <small>{item.overdue} vencidos</small>
                    </div>
                  ))}
              </div>
            </article>
          </div>

          <div className="remediation-grid remediation-grid--wide">
            <article className="remediation-panel">
              <h2>Responsables con mas exposicion</h2>
              <div className="remediation-table-wrap">
                <table className="remediation-table">
                  <thead>
                    <tr>
                      <th>Responsable</th>
                      <th>Total</th>
                      <th>Vencidos</th>
                      <th>Criticos</th>
                      <th>Altos</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.owners.map((owner) => (
                      <tr key={owner.owner}>
                        <td>{owner.owner}</td>
                        <td>{owner.total}</td>
                        <td>{owner.overdue}</td>
                        <td>{owner.critical}</td>
                        <td>{owner.high}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </article>

            <article className="remediation-panel remediation-panel--actions">
              <div className="remediation-panel-header">
                <div>
                  <h2>Proximas acciones</h2>
                  <p>
                    {actionSearch.trim()
                      ? `${visibleActions.length} resultados encontrados`
                      : `Mostrando las 10 mas criticas de ${summary.next_actions.length}`}
                  </p>
                </div>
                <input
                  className="remediation-search"
                  type="search"
                  placeholder="Buscar por hallazgo, activo, responsable..."
                  value={actionSearch}
                  onChange={(event) => setActionSearch(event.target.value)}
                />
              </div>
              <div className="remediation-actions">
                {visibleActions.map((item) => (
                  <div className="remediation-action" key={item.finding_id}>
                    <div>
                      <span className={`remediation-severity remediation-severity--${item.severity}`}>
                        {severityLabels[item.severity] || item.severity}
                      </span>
                      <strong>{item.title}</strong>
                      <p>{item.asset_name} - {item.asset_uri || "Sin URI"}</p>
                    </div>
                    <div className="remediation-action-meta">
                      <span>{statusLabels[item.status] || item.status}</span>
                      <span>Vence: {formatDate(item.due_at)}</span>
                      <span>{item.assignee || item.owner}</span>
                    </div>
                    <div className="remediation-action-next">{item.action}</div>
                  </div>
                ))}
                {summary.next_actions.length === 0 ? (
                  <div className="remediation-empty">No hay acciones urgentes para este proyecto.</div>
                ) : null}
                {summary.next_actions.length > 0 && visibleActions.length === 0 ? (
                  <div className="remediation-empty">No hay acciones que coincidan con la busqueda.</div>
                ) : null}
              </div>
            </article>
          </div>
        </>
      ) : null}
    </section>
  );
}
