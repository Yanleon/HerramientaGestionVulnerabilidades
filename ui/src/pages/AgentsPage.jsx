import { useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, fetchAllPaginated } from "../utils/api";
import "../Assets.css";

function formatLastConnect(value) {
  if (!value) {
    return "Nunca";
  }
  return new Date(value).toLocaleString("es-CO");
}

export default function AgentsPage() {
  const { user } = useAuth();
  const { projectId } = useProject();
  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  useEffect(() => {
    let cancelled = false;

    async function load() {
      if (!user || !projectId) {
        if (!cancelled) {
          setAgents([]);
        }
        return;
      }
      try {
        setLoading(true);
        setError("");
        const data = await fetchAllPaginated(`${API_BASE}/agents?project_id=${projectId}`);
        if (!cancelled) {
          setAgents(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los agentes");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, [projectId, user, reloadToken]);

  const filteredAgents = useMemo(() => {
    const query = search.trim().toLowerCase();
    return agents.filter((agent) => {
      if (statusFilter !== "all" && (agent.status || "").toLowerCase() !== statusFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [agent.name, agent.platform, agent.ip, agent.asset_name, agent.asset_uri]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [agents, search, statusFilter]);

  if (!projectId) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para ver los agentes de Tenable."
      />
    );
  }

  return (
    <section className="assets">
      <div className="assets-header">
        <div>
          <div className="assets-title">
            <svg className="assets-title-icon" viewBox="0 0 24 24" aria-hidden="true">
              <rect x="4" y="4" width="16" height="16" rx="3" fill="none" stroke="currentColor" strokeWidth="1.5" />
              <circle cx="9" cy="10" r="1.3" fill="currentColor" />
              <circle cx="15" cy="10" r="1.3" fill="currentColor" />
              <path d="M8 15h8" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <h2 className="page-title">Agentes</h2>
          </div>
          <p className="page-description">Agentes de Tenable instalados y su estado de conexión en los activos del proyecto.</p>
        </div>
        <div className="assets-header-actions">
          <span className="badge badge-accent">{filteredAgents.length} visibles</span>
          <button className="btn btn-ghost" type="button" onClick={() => setReloadToken((prev) => prev + 1)}>
            Recargar
          </button>
        </div>
      </div>

      <div className="card assets-filters">
        <div className="form-group">
          <label className="form-label">Estado</label>
          <select className="form-select" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="all">Todos</option>
            <option value="on">Conectado</option>
            <option value="off">Desconectado</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Buscar</label>
          <input
            className="form-input"
            type="text"
            placeholder="nombre, plataforma, IP o activo"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>
      </div>

      {error ? (
        <EmptyState
          icon="error"
          title="No pudimos cargar los agentes"
          description={error}
          action={{ label: "Reintentar", onClick: () => setReloadToken((prev) => prev + 1) }}
        />
      ) : loading ? (
        <SkeletonTable rows={6} columns={6} />
      ) : filteredAgents.length === 0 ? (
        <EmptyState
          icon="search"
          title="Sin agentes"
          description="No se encontraron agentes con los filtros actuales, o el proyecto aún no tiene una sincronización de Tenable con este dato."
        />
      ) : (
        <div className="table-container">
          <table className="table assets-table">
            <thead>
              <tr>
                <th>Nombre</th>
                <th>Plataforma</th>
                <th>IP</th>
                <th>Versión</th>
                <th>Última conexión</th>
                <th>Estado</th>
                <th>Activo vinculado</th>
              </tr>
            </thead>
            <tbody>
              {filteredAgents.map((agent) => (
                <tr key={agent.id} className="assets-row">
                  <td>{agent.name || "—"}</td>
                  <td>{agent.platform || "—"}</td>
                  <td className="file-path">{agent.ip || "—"}</td>
                  <td>{agent.version || "—"}</td>
                  <td>{formatLastConnect(agent.last_connect)}</td>
                  <td>
                    <span className={`assets-data-state assets-data-state--${agent.status === "on" ? "good" : "bad"}`}>
                      {agent.status === "on" ? "Conectado" : "Desconectado"}
                    </span>
                  </td>
                  <td>{agent.asset_name || agent.asset_uri || "Sin vincular"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
