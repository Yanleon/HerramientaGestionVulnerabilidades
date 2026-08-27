import { useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated, unwrapItems } from "../utils/api";
import { roleColors, roleOptions, severityLabels, severityRank, statusLabels } from "../utils/constants";
import "../Users.css";
import "../Findings.css";

const assignableRoles = new Set(["analyst", "pentester", "remediator", "admin", "owner"]);
const openStatuses = new Set(["open", "triaged", "accepted", "reopened"]);

function roleLabel(role) {
  return roleOptions.find((option) => option.value === role)?.label || role || "Sin rol";
}

function assetLabel(asset) {
  if (!asset) {
    return "Sin activo";
  }
  return asset.name || asset.uri || `Activo #${asset.id}`;
}

export default function AssignmentsPage() {
  const { user } = useAuth();
  const { orgId, projectId, currentRole } = useProject();
  const [members, setMembers] = useState([]);
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [assigneeDrafts, setAssigneeDrafts] = useState({});
  const [roleDrafts, setRoleDrafts] = useState({});
  const [loading, setLoading] = useState(false);
  const [savingFindingId, setSavingFindingId] = useState(null);
  const [savingMemberId, setSavingMemberId] = useState(null);
  const [filter, setFilter] = useState({ search: "", assignee: "all", status: "open" });
  const [memberSearch, setMemberSearch] = useState("");
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);

  const canAdminister = user?.is_superadmin || ["owner", "admin"].includes(currentRole);

  useEffect(() => {
    let cancelled = false;

    async function loadAssignments() {
      if (!user || !orgId || !projectId) {
        setMembers([]);
        setFindings([]);
        setAssets([]);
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
        const memberItems = unwrapItems(memberPayload);

        if (!cancelled) {
          setMembers(memberItems);
          setFindings(findingItems);
          setAssets(assetItems);
          setAssigneeDrafts(Object.fromEntries(findingItems.map((finding) => [finding.id, finding.assignee_user_id || ""])));
          setRoleDrafts(Object.fromEntries(memberItems.map((member) => [member.id, member.role])));
        }
      } catch (loadError) {
        if (!cancelled) {
          setError(loadError.message || "No se pudieron cargar las asignaciones");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadAssignments();
    return () => {
      cancelled = true;
    };
  }, [orgId, projectId, reloadToken, user]);

  const assetById = useMemo(() => new Map(assets.map((asset) => [asset.id, asset])), [assets]);
  const memberByUserId = useMemo(() => new Map(members.map((member) => [Number(member.user_id), member])), [members]);
  const assignableMembers = useMemo(
    () => members.filter((member) => assignableRoles.has(member.role)),
    [members]
  );
  const operationalMembers = useMemo(
    () => members.filter((member) => !["owner", "admin"].includes(member.role)),
    [members]
  );

  const memberWorkloads = useMemo(() => {
    const workloads = new Map();
    for (const member of members) {
      workloads.set(Number(member.user_id), {
        findingsTotal: 0,
        openFindings: 0,
        criticalHigh: 0,
        assets: new Map(),
      });
    }

    for (const finding of findings) {
      const userId = Number(finding.assignee_user_id);
      if (!userId || !workloads.has(userId)) {
        continue;
      }
      const workload = workloads.get(userId);
      const asset = assetById.get(finding.asset_id);
      const status = String(finding.status || "open").toLowerCase();
      workload.findingsTotal += 1;
      workload.openFindings += openStatuses.has(status) ? 1 : 0;
      workload.criticalHigh += ["critical", "high"].includes(finding.severity) ? 1 : 0;
      if (asset) {
        workload.assets.set(asset.id, assetLabel(asset));
      }
    }

    return workloads;
  }, [assetById, findings, members]);

  const filteredOperationalMembers = useMemo(() => {
    const search = memberSearch.trim().toLowerCase();
    if (!search) {
      return operationalMembers;
    }
    return operationalMembers.filter((member) => {
      const workload = memberWorkloads.get(Number(member.user_id));
      const assetNames = workload ? Array.from(workload.assets.values()).join(" ") : "";
      const haystack = [member.email, roleLabel(member.role), assetNames]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(search);
    });
  }, [memberSearch, memberWorkloads, operationalMembers]);

  const assignmentStats = useMemo(() => {
    const openFindings = findings.filter((finding) => openStatuses.has(String(finding.status || "open")));
    return {
      open: openFindings.length,
      assigned: openFindings.filter((finding) => finding.assignee_user_id).length,
      unassigned: openFindings.filter((finding) => !finding.assignee_user_id).length,
      criticalHigh: openFindings.filter((finding) => ["critical", "high"].includes(finding.severity)).length,
    };
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const search = filter.search.trim().toLowerCase();
    return findings
      .filter((finding) => {
        const status = String(finding.status || "open").toLowerCase();
        if (filter.status === "open" && !openStatuses.has(status)) {
          return false;
        }
        if (filter.status !== "all" && filter.status !== "open" && status !== filter.status) {
          return false;
        }
        if (filter.assignee === "unassigned" && finding.assignee_user_id) {
          return false;
        }
        if (filter.assignee !== "all" && filter.assignee !== "unassigned" && String(finding.assignee_user_id || "") !== filter.assignee) {
          return false;
        }
        if (!search) {
          return true;
        }
        const asset = assetById.get(finding.asset_id);
        const assignee = memberByUserId.get(Number(finding.assignee_user_id));
        const haystack = [
          finding.title,
          finding.severity,
          statusLabels[status],
          assetLabel(asset),
          asset?.uri,
          assignee?.email,
          roleLabel(assignee?.role),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        return haystack.includes(search);
      })
      .sort((a, b) => {
        const severityDiff = (severityRank[a.severity] ?? 99) - (severityRank[b.severity] ?? 99);
        if (severityDiff !== 0) {
          return severityDiff;
        }
        return new Date(b.updated_at || b.created_at).getTime() - new Date(a.updated_at || a.created_at).getTime();
      });
  }, [assetById, filter, findings, memberByUserId]);

  async function saveMemberRole(member) {
    const nextRole = roleDrafts[member.id] || member.role;
    if (nextRole === member.role) {
      return;
    }
    try {
      setSavingMemberId(member.id);
      setError("");
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/members/${member.id}`, {
        method: "PATCH",
        body: JSON.stringify({ role: nextRole }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo actualizar el rol");
      }
      const updated = await response.json();
      setMembers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
    } catch (saveError) {
      setError(saveError.message || "No se pudo actualizar el rol");
    } finally {
      setSavingMemberId(null);
    }
  }

  async function saveAssignee(finding) {
    const nextAssignee = assigneeDrafts[finding.id];
    if (!nextAssignee || Number(nextAssignee) === Number(finding.assignee_user_id)) {
      return;
    }
    try {
      setSavingFindingId(finding.id);
      setError("");
      const response = await authFetch(`${API_BASE}/findings/${finding.id}`, {
        method: "PATCH",
        body: JSON.stringify({ assignee_user_id: Number(nextAssignee) }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo actualizar la asignacion");
      }
      const updated = await response.json();
      setFindings((prev) => prev.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)));
    } catch (saveError) {
      setError(saveError.message || "No se pudo actualizar la asignacion");
    } finally {
      setSavingFindingId(null);
    }
  }

  if (!projectId) {
    return (
      <EmptyState
        icon="findings"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto para administrar asignaciones de vulnerabilidades."
      />
    );
  }

  if (!canAdminister) {
    return (
      <EmptyState
        icon="error"
        title="Acceso restringido"
        description="Solo administradores o propietarios pueden gestionar asignaciones."
      />
    );
  }

  return (
    <section className="users-section findings-detail">
      <div className="users-header">
        <div>
          <h2 className="users-title">
            <span className="users-title-icon">✓</span>
            Asignaciones de vulnerabilidades
          </h2>
          <p className="users-subtitle">Administra responsables, Pentesters y Remediadores del proyecto.</p>
        </div>
        <div className="users-header-actions">
          <span className="badge badge-accent">{assignmentStats.open} abiertas</span>
          <button className="btn btn-ghost" type="button" onClick={() => setReloadToken((prev) => prev + 1)}>
            Recargar
          </button>
        </div>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      <div className="users-kpi-grid">
        <div className="users-kpi-card">
          <span className="users-kpi-label">Asignadas</span>
          <span className="users-kpi-value">{assignmentStats.assigned}</span>
        </div>
        <div className="users-kpi-card">
          <span className="users-kpi-label">Sin asignar</span>
          <span className="users-kpi-value">{assignmentStats.unassigned}</span>
        </div>
        <div className="users-kpi-card">
          <span className="users-kpi-label">Criticas/altas</span>
          <span className="users-kpi-value">{assignmentStats.criticalHigh}</span>
        </div>
      </div>

      <div className="users-card">
        <div className="users-card-header">
          <div>
            <h3>Roles operativos</h3>
            <p>Busca Pentesters o Remediadores, revisa su carga y cambia su rol operativo.</p>
          </div>
          <input
            className="form-input assignments-member-search"
            type="search"
            placeholder="Buscar pentester, remediador o activo"
            value={memberSearch}
            onChange={(event) => setMemberSearch(event.target.value)}
          />
        </div>
        <div className="assignments-role-summary">
          <div>
            <strong>{filteredOperationalMembers.length}</strong>
            <span>usuarios encontrados</span>
          </div>
          <div>
            <strong>{filteredOperationalMembers.reduce((total, member) => total + (memberWorkloads.get(Number(member.user_id))?.openFindings || 0), 0)}</strong>
            <span>hallazgos abiertos</span>
          </div>
          <div>
            <strong>{filteredOperationalMembers.reduce((total, member) => total + (memberWorkloads.get(Number(member.user_id))?.assets.size || 0), 0)}</strong>
            <span>activos vinculados</span>
          </div>
        </div>
        {loading ? (
          <SkeletonTable rows={3} />
        ) : filteredOperationalMembers.length === 0 ? (
          <EmptyState icon="team" title="Sin usuarios operativos" description="Agrega usuarios al cliente para convertirlos en Pentester o Remediador." />
        ) : (
          <div className="users-table-wrap">
            <table className="users-table">
              <thead>
                <tr>
                  <th>Usuario</th>
                  <th>Rol actual</th>
                  <th>Hallazgos</th>
                  <th>Activos</th>
                  <th>Cambiar rol</th>
                  <th>Accion</th>
                </tr>
              </thead>
              <tbody>
                {filteredOperationalMembers.map((member) => {
                  const colors = roleColors[member.role] || roleColors.member;
                  const workload = memberWorkloads.get(Number(member.user_id)) || {
                    findingsTotal: 0,
                    openFindings: 0,
                    criticalHigh: 0,
                    assets: new Map(),
                  };
                  const assetNames = Array.from(workload.assets.values());
                  return (
                    <tr key={member.id} className="users-row">
                      <td>
                        <strong>{member.email}</strong>
                        <div className="users-user-id">User ID {member.user_id}</div>
                      </td>
                      <td>
                        <span className="users-role-badge" style={{ color: colors.color, background: colors.bg }}>
                          {roleLabel(member.role)}
                        </span>
                      </td>
                      <td>
                        <strong>{workload.findingsTotal}</strong>
                        <div className="users-user-id">
                          {workload.openFindings} abiertos · {workload.criticalHigh} criticos/altos
                        </div>
                      </td>
                      <td>
                        <strong>{assetNames.length}</strong>
                        <div className="assignments-assets-list" title={assetNames.join("\n")}>
                          {assetNames.length ? assetNames.slice(0, 3).join(", ") : "Sin activos"}
                          {assetNames.length > 3 ? ` +${assetNames.length - 3}` : ""}
                        </div>
                      </td>
                      <td>
                        <select
                          className="form-select users-role-select"
                          value={roleDrafts[member.id] || member.role}
                          onChange={(event) => setRoleDrafts((prev) => ({ ...prev, [member.id]: event.target.value }))}
                        >
                          {roleOptions.map((role) => (
                            <option key={role.value} value={role.value}>{role.label}</option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <button
                          className="btn btn-primary"
                          type="button"
                          disabled={savingMemberId === member.id || (roleDrafts[member.id] || member.role) === member.role}
                          onClick={() => saveMemberRole(member)}
                        >
                          Guardar rol
                        </button>
                        <button
                          className="btn btn-secondary"
                          type="button"
                          onClick={() => window.open(`/assignments/${member.user_id}`, "_blank", "noopener,noreferrer")}
                        >
                          Ver carga
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="users-card">
        <div className="users-card-header users-card-header--split">
          <div>
            <h3>Vulnerabilidades asignadas</h3>
            <p>Reasigna vulnerabilidades a Pentesters o Remediadores segun el estado operativo.</p>
          </div>
          <div className="users-filters">
            <input
              className="form-input"
              type="search"
              placeholder="Buscar vulnerabilidad, activo o responsable"
              value={filter.search}
              onChange={(event) => setFilter((prev) => ({ ...prev, search: event.target.value }))}
            />
            <select
              className="form-select"
              value={filter.assignee}
              onChange={(event) => setFilter((prev) => ({ ...prev, assignee: event.target.value }))}
            >
              <option value="all">Todos los responsables</option>
              <option value="unassigned">Sin asignar</option>
              {assignableMembers.map((member) => (
                <option key={member.user_id} value={String(member.user_id)}>
                  {member.email} ({roleLabel(member.role)})
                </option>
              ))}
            </select>
            <select
              className="form-select"
              value={filter.status}
              onChange={(event) => setFilter((prev) => ({ ...prev, status: event.target.value }))}
            >
              <option value="open">Abiertas</option>
              <option value="all">Todas</option>
              <option value="fixed">Cerradas</option>
              <option value="false_positive">Falso positivo</option>
            </select>
          </div>
        </div>

        {loading ? (
          <SkeletonTable rows={8} />
        ) : filteredFindings.length === 0 ? (
          <EmptyState icon="findings" title="Sin resultados" description="No hay vulnerabilidades que coincidan con los filtros." />
        ) : (
          <div className="users-table-wrap">
            <table className="users-table">
              <thead>
                <tr>
                  <th>Vulnerabilidad</th>
                  <th>Activo</th>
                  <th>Severidad</th>
                  <th>Estado</th>
                  <th>Responsable actual</th>
                  <th>Asignar a</th>
                  <th>Accion</th>
                </tr>
              </thead>
              <tbody>
                {filteredFindings.map((finding) => {
                  const asset = assetById.get(finding.asset_id);
                  const assignee = memberByUserId.get(Number(finding.assignee_user_id));
                  const draftAssignee = assigneeDrafts[finding.id] || "";
                  return (
                    <tr key={finding.id} className="users-row">
                      <td>
                        <strong>{finding.title}</strong>
                        <div className="users-user-id">Finding ID {finding.id}</div>
                      </td>
                      <td>{assetLabel(asset)}</td>
                      <td>
                        <span className={`badge badge-${finding.severity}`}>
                          {severityLabels[finding.severity] || finding.severity}
                        </span>
                      </td>
                      <td>{statusLabels[finding.status] || finding.status}</td>
                      <td>{assignee ? `${assignee.email} (${roleLabel(assignee.role)})` : "Sin asignar"}</td>
                      <td>
                        <select
                          className="form-select users-role-select"
                          value={String(draftAssignee)}
                          onChange={(event) => setAssigneeDrafts((prev) => ({ ...prev, [finding.id]: event.target.value }))}
                        >
                          <option value="">Seleccionar responsable</option>
                          {assignableMembers.map((member) => (
                            <option key={member.user_id} value={String(member.user_id)}>
                              {member.email} ({roleLabel(member.role)})
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <button
                          className="btn btn-primary"
                          type="button"
                          disabled={savingFindingId === finding.id || !draftAssignee || Number(draftAssignee) === Number(finding.assignee_user_id)}
                          onClick={() => saveAssignee(finding)}
                        >
                          Guardar
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
