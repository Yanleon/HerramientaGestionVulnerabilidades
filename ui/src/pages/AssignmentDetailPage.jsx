import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip, Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated, unwrapItems } from "../utils/api";
import { severityLabels, severityRank, statusLabels } from "../utils/constants";
import { buildChartTheme } from "../utils/chartTheme";
import "../Users.css";
import "../Findings.css";
import "../Assignments.css";

const slaDaysBySeverity = { critical: 7, high: 30, medium: 60, low: 90 };
const openStatuses = new Set(["open", "triaged", "accepted", "reopened"]);

function assetLabel(asset) {
  if (!asset) {
    return "Sin activo";
  }
  return asset.name || asset.uri || `Activo #${asset.id}`;
}

function formatDate(value) {
  if (!value) {
    return "Sin fecha";
  }
  return new Intl.DateTimeFormat("es-CO", { dateStyle: "medium" }).format(new Date(value));
}

function getDueAt(finding) {
  const severity = String(finding.severity || "").toLowerCase();
  const slaDays = slaDaysBySeverity[severity];
  if (!slaDays) {
    return null;
  }
  const start = new Date(finding.first_seen_at || finding.created_at);
  if (Number.isNaN(start.getTime())) {
    return null;
  }
  start.setDate(start.getDate() + slaDays);
  return start;
}

export default function AssignmentDetailPage() {
  const { userId } = useParams();
  const { user } = useAuth();
  const { orgId, projectId, currentRole } = useProject();
  const [members, setMembers] = useState([]);
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [chartFilter, setChartFilter] = useState(null);
  const chartTheme = useMemo(() => buildChartTheme(), []);

  const canAdminister = user?.is_superadmin || ["owner", "admin"].includes(currentRole);

  useEffect(() => {
    let cancelled = false;

    async function loadDetail() {
      if (!user || !orgId || !projectId || !userId) {
        return;
      }
      try {
        setLoading(true);
        setError("");
        const [memberResponse, findingItems, assetItems] = await Promise.all([
          authFetch(`${API_BASE}/orgs/${orgId}/members?limit=200`),
          fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
        ]);
        if (!memberResponse.ok) {
          const payload = await memberResponse.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudieron cargar los miembros");
        }
        const memberPayload = await memberResponse.json();
        if (!cancelled) {
          setMembers(unwrapItems(memberPayload));
          setFindings(findingItems.filter((finding) => Number(finding.assignee_user_id) === Number(userId)));
          setAssets(assetItems);
        }
      } catch (loadError) {
        if (!cancelled) {
          setError(loadError.message || "No se pudo cargar el detalle de asignacion");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadDetail();
    return () => {
      cancelled = true;
    };
  }, [orgId, projectId, user, userId]);

  const member = useMemo(
    () => members.find((item) => Number(item.user_id) === Number(userId)),
    [members, userId]
  );
  const assetById = useMemo(() => new Map(assets.map((asset) => [asset.id, asset])), [assets]);
  const assignedAssets = useMemo(() => {
    const map = new Map();
    findings.forEach((finding) => {
      const asset = assetById.get(finding.asset_id);
      if (!asset) {
        return;
      }
      const current = map.get(asset.id) || { asset, total: 0, open: 0, criticalHigh: 0 };
      current.total += 1;
      current.open += openStatuses.has(String(finding.status || "open")) ? 1 : 0;
      current.criticalHigh += ["critical", "high"].includes(finding.severity) ? 1 : 0;
      map.set(asset.id, current);
    });
    return Array.from(map.values()).sort((a, b) => b.criticalHigh - a.criticalHigh || b.open - a.open || b.total - a.total);
  }, [assetById, findings]);

  const slaSummary = useMemo(() => {
    const now = new Date();
    const actionable = findings.filter((finding) => slaDaysBySeverity[String(finding.severity || "").toLowerCase()] && openStatuses.has(String(finding.status || "open")));
    const overdue = actionable.filter((finding) => {
      const dueAt = getDueAt(finding);
      return dueAt && dueAt < now;
    });
    const dueSoon = actionable.filter((finding) => {
      const dueAt = getDueAt(finding);
      if (!dueAt || dueAt < now) {
        return false;
      }
      return Math.ceil((dueAt.getTime() - now.getTime()) / 86400000) <= 7;
    });
    return {
      actionable: actionable.length,
      overdue: overdue.length,
      dueSoon: dueSoon.length,
      compliance: actionable.length ? Math.round(((actionable.length - overdue.length) / actionable.length) * 100) : 100,
    };
  }, [findings]);

  const severityData = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((finding) => {
      const key = finding.severity || "info";
      counts[key] = (counts[key] || 0) + 1;
    });
    return Object.entries(counts).filter(([, value]) => value > 0).map(([key, value]) => ({ key, name: severityLabels[key] || key, value }));
  }, [findings]);

  const statusData = useMemo(() => {
    const counts = {};
    findings.forEach((finding) => {
      const key = finding.status || "open";
      counts[key] = (counts[key] || 0) + 1;
    });
    return Object.entries(counts).map(([key, value]) => ({ key, name: statusLabels[key] || key, value }));
  }, [findings]);

  const orderedFindings = useMemo(
    () => [...findings].sort((a, b) => (severityRank[a.severity] ?? 99) - (severityRank[b.severity] ?? 99)),
    [findings]
  );

  const filteredFindings = useMemo(() => {
    if (!chartFilter) {
      return orderedFindings;
    }
    return orderedFindings.filter((finding) => {
      if (chartFilter.type === "severity") {
        return String(finding.severity || "info") === chartFilter.value;
      }
      if (chartFilter.type === "status") {
        return String(finding.status || "open") === chartFilter.value;
      }
      return true;
    });
  }, [chartFilter, orderedFindings]);

  const filteredAssetRows = useMemo(() => {
    if (!chartFilter) {
      return assignedAssets;
    }
    const visibleAssetIds = new Set(filteredFindings.map((finding) => finding.asset_id));
    return assignedAssets.filter(({ asset }) => visibleAssetIds.has(asset.id));
  }, [assignedAssets, chartFilter, filteredFindings]);

  const activeFilterLabel = useMemo(() => {
    if (!chartFilter) {
      return "";
    }
    if (chartFilter.type === "severity") {
      return `Severidad: ${severityLabels[chartFilter.value] || chartFilter.value}`;
    }
    return `Estado: ${statusLabels[chartFilter.value] || chartFilter.value}`;
  }, [chartFilter]);

  if (!projectId) {
    return <EmptyState icon="findings" title="Selecciona un proyecto" description="Elige un proyecto para ver el detalle del responsable." />;
  }

  if (!canAdminister) {
    return <EmptyState icon="error" title="Acceso restringido" description="Solo administradores o propietarios pueden ver este detalle." />;
  }

  return (
    <section className="users-section assignment-detail">
      <div className="users-header">
        <div>
          <h2 className="users-title">
            <span className="users-title-icon">◎</span>
            Carga del responsable
          </h2>
          <p className="users-subtitle">{member?.email || `Usuario #${userId}`} · {member?.role || "rol no disponible"}</p>
        </div>
        <div className="users-header-actions">
          <span className="badge badge-accent">{findings.length} hallazgos</span>
          <span className="badge badge-info">{assignedAssets.length} activos</span>
        </div>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      {loading ? (
        <SkeletonTable rows={8} />
      ) : (
        <>
          <div className="users-kpi-grid assignment-detail-kpis">
            <div className="users-kpi-card"><span className="users-kpi-label">Hallazgos asignados</span><span className="users-kpi-value">{findings.length}</span></div>
            <div className="users-kpi-card"><span className="users-kpi-label">Activos afectados</span><span className="users-kpi-value">{assignedAssets.length}</span></div>
            <div className="users-kpi-card"><span className="users-kpi-label">Fuera de SLA</span><span className="users-kpi-value">{slaSummary.overdue}</span></div>
            <div className="users-kpi-card"><span className="users-kpi-label">Vencen pronto</span><span className="users-kpi-value">{slaSummary.dueSoon}</span></div>
            <div className="users-kpi-card"><span className="users-kpi-label">Cumplimiento SLA</span><span className="users-kpi-value">{slaSummary.compliance}%</span></div>
            <div className="users-kpi-card"><span className="users-kpi-label">Accionables SLA</span><span className="users-kpi-value">{slaSummary.actionable}</span></div>
          </div>

          <div className="assignment-detail-grid">
            <div className="users-card">
              <div className="users-card-header"><div><h3>Severidad</h3><p>Distribucion de hallazgos asignados.</p></div></div>
              <div className="assignment-chart">
                <ResponsiveContainer width="100%" height={240}>
                  <PieChart>
                    <Pie data={severityData} dataKey="value" nameKey="name" outerRadius={88} label>
                      {severityData.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={chartTheme.colors.severity[entry.key] || chartTheme.colors.accent}
                          opacity={!chartFilter || chartFilter.value === entry.key ? 1 : 0.32}
                          className="assignment-chart-cell"
                          onClick={() => setChartFilter((prev) => prev?.type === "severity" && prev.value === entry.key ? null : { type: "severity", value: entry.key })}
                        />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} labelStyle={chartTheme.tooltip.labelStyle} itemStyle={chartTheme.tooltip.itemStyle} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="users-card">
              <div className="users-card-header"><div><h3>Estado</h3><p>Progreso de remediacion del responsable.</p></div></div>
              <div className="assignment-chart">
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={statusData}>
                    <CartesianGrid strokeDasharray={chartTheme.grid.strokeDasharray} stroke={chartTheme.grid.stroke} />
                    <XAxis dataKey="name" tick={chartTheme.axis.tick} axisLine={chartTheme.axis.axisLine} />
                    <YAxis allowDecimals={false} tick={chartTheme.axis.tick} axisLine={false} />
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} labelStyle={chartTheme.tooltip.labelStyle} itemStyle={chartTheme.tooltip.itemStyle} />
                    <Bar
                      dataKey="value"
                      fill={chartTheme.colors.accent}
                      radius={[8, 8, 0, 0]}
                      className="assignment-chart-bar"
                      onClick={(data) => {
                        const key = data?.key;
                        if (!key) {
                          return;
                        }
                        setChartFilter((prev) => prev?.type === "status" && prev.value === key ? null : { type: "status", value: key });
                      }}
                    >
                      {statusData.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={chartTheme.colors.status[entry.key] || chartTheme.colors.accent}
                          opacity={!chartFilter || chartFilter.value === entry.key ? 1 : 0.32}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {chartFilter ? (
            <div className="assignment-active-filter">
              <span>{activeFilterLabel}</span>
              <strong>{filteredFindings.length} hallazgos</strong>
              <button className="btn btn-ghost btn-sm" type="button" onClick={() => setChartFilter(null)}>
                Limpiar filtro
              </button>
            </div>
          ) : null}

          <div className="users-card">
            <div className="users-card-header"><div><h3>Activos asignados</h3><p>Activos donde este responsable tiene hallazgos.</p></div></div>
            {filteredAssetRows.length === 0 ? (
              <EmptyState icon="assets" title="Sin activos" description="Este responsable no tiene activos asociados." />
            ) : (
              <div className="users-table-wrap">
                <table className="users-table">
                  <thead><tr><th>Activo</th><th>URI/IP</th><th>Hallazgos</th><th>Abiertos</th><th>Criticos/altos</th></tr></thead>
                  <tbody>
                    {filteredAssetRows.map(({ asset, total, open, criticalHigh }) => (
                      <tr key={asset.id} className="users-row">
                        <td><strong>{assetLabel(asset)}</strong><div className="users-user-id">Asset ID {asset.id}</div></td>
                        <td>{asset.uri || "—"}</td>
                        <td>{total}</td>
                        <td>{open}</td>
                        <td>{criticalHigh}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="users-card">
            <div className="users-card-header"><div><h3>Hallazgos asignados</h3><p>Detalle de vulnerabilidades bajo responsabilidad del usuario.</p></div></div>
            {filteredFindings.length === 0 ? (
              <EmptyState icon="findings" title="Sin hallazgos" description="Este responsable no tiene hallazgos asignados." />
            ) : (
              <div className="users-table-wrap">
                <table className="users-table">
                  <thead><tr><th>Hallazgo</th><th>Activo</th><th>Severidad</th><th>Estado</th><th>SLA</th></tr></thead>
                  <tbody>
                    {filteredFindings.map((finding) => {
                      const dueAt = getDueAt(finding);
                      const overdue = dueAt && dueAt < new Date() && openStatuses.has(String(finding.status || "open"));
                      return (
                        <tr key={finding.id} className="users-row">
                          <td><strong>{finding.title}</strong><div className="users-user-id">Finding ID {finding.id}</div></td>
                          <td>{assetLabel(assetById.get(finding.asset_id))}</td>
                          <td><span className={`badge badge-${finding.severity}`}>{severityLabels[finding.severity] || finding.severity}</span></td>
                          <td>{statusLabels[finding.status] || finding.status}</td>
                          <td><span className={`badge ${overdue ? "badge-critical" : "badge-low"}`}>{dueAt ? `${overdue ? "Vencido" : "Vence"} ${formatDate(dueAt)}` : "No aplica"}</span></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
