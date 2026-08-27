import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch } from "../utils/api";
import "../Users.css";

export default function AdminClientsPage() {
  const { user } = useAuth();
  const { fetchOrgs, fetchProjects, orgId, setOrgId, projectId, setProjectId } = useProject();
  const [clients, setClients] = useState([]);
  const [selectedClientId, setSelectedClientId] = useState("");
  const [clientProjects, setClientProjects] = useState([]);
  const [loading, setLoading] = useState(false);
  const [projectsLoading, setProjectsLoading] = useState(false);
  const [error, setError] = useState("");
  const [projectsError, setProjectsError] = useState("");
  const [search, setSearch] = useState("");
  const [editingId, setEditingId] = useState(null);
  const [editName, setEditName] = useState("");
  const [savingId, setSavingId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [deleteClientTarget, setDeleteClientTarget] = useState(null);
  const [deleteProjectTarget, setDeleteProjectTarget] = useState(null);
  const [reloadToken, setReloadToken] = useState(0);

  const handleRetry = useCallback(() => {
    setError("");
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function loadClients() {
      if (!user) {
        setClients([]);
        return;
      }
      try {
        setLoading(true);
        const response = await authFetch(`${API_BASE}/admin/orgs`);
        if (response.status === 403) {
          throw new Error("Se requiere rol de administrador");
        }
        if (!response.ok) {
          throw new Error("No se pudieron cargar los clientes");
        }
        const data = await response.json();
        if (!cancelled) {
          setClients(Array.isArray(data) ? data : []);
          setSelectedClientId((prev) => {
            if (prev && data.some((client) => String(client.id) === String(prev))) {
              return prev;
            }
            return data[0]?.id ? String(data[0].id) : "";
          });
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los clientes");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadClients();
    return () => {
      cancelled = true;
    };
  }, [user, reloadToken]);

  useEffect(() => {
    let cancelled = false;

    async function loadProjects() {
      if (!selectedClientId) {
        setClientProjects([]);
        return;
      }
      try {
        setProjectsLoading(true);
        setProjectsError("");
        const response = await authFetch(`${API_BASE}/orgs/${selectedClientId}/projects`);
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudieron cargar los proyectos");
        }
        const data = await response.json();
        if (!cancelled) {
          setClientProjects(Array.isArray(data) ? data : []);
        }
      } catch (err) {
        if (!cancelled) {
          setClientProjects([]);
          setProjectsError(err.message || "No se pudieron cargar los proyectos");
        }
      } finally {
        if (!cancelled) {
          setProjectsLoading(false);
        }
      }
    }

    loadProjects();
    return () => {
      cancelled = true;
    };
  }, [selectedClientId, reloadToken]);

  const filteredClients = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) {
      return clients;
    }
    return clients.filter((client) => client.name.toLowerCase().includes(term));
  }, [clients, search]);

  const selectedClient = useMemo(
    () => clients.find((client) => String(client.id) === String(selectedClientId)),
    [clients, selectedClientId]
  );

  function startEdit(client) {
    setEditingId(client.id);
    setEditName(client.name);
  }

  function cancelEdit() {
    setEditingId(null);
    setEditName("");
  }

  async function saveEdit(client) {
    const name = editName.trim();
    if (!name || name === client.name) {
      cancelEdit();
      return;
    }
    try {
      setSavingId(client.id);
      const response = await authFetch(`${API_BASE}/admin/orgs/${client.id}`, {
        method: "PATCH",
        body: JSON.stringify({ name }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo actualizar el cliente");
      }
      const updated = await response.json();
      setClients((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      cancelEdit();
      fetchOrgs();
    } catch (err) {
      setError(err.message || "No se pudo actualizar el cliente");
    } finally {
      setSavingId(null);
    }
  }

  async function deleteClient() {
    if (!deleteClientTarget) {
      return;
    }
    try {
      setDeletingId(`client-${deleteClientTarget.id}`);
      setError("");
      const response = await authFetch(`${API_BASE}/orgs/${deleteClientTarget.id}`, { method: "DELETE" });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo eliminar el cliente");
      }
      setClients((prev) => prev.filter((item) => item.id !== deleteClientTarget.id));
      setClientProjects([]);
      setSelectedClientId("");
      if (String(orgId) === String(deleteClientTarget.id)) {
        setOrgId("");
        setProjectId("");
      }
      fetchOrgs();
      setDeleteClientTarget(null);
    } catch (err) {
      setError(err.message || "No se pudo eliminar el cliente");
    } finally {
      setDeletingId(null);
    }
  }

  async function deleteProject() {
    if (!deleteProjectTarget) {
      return;
    }
    try {
      setDeletingId(`project-${deleteProjectTarget.id}`);
      setProjectsError("");
      const response = await authFetch(`${API_BASE}/projects/${deleteProjectTarget.id}`, { method: "DELETE" });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo eliminar el proyecto");
      }
      setClientProjects((prev) => prev.filter((item) => item.id !== deleteProjectTarget.id));
      if (String(projectId) === String(deleteProjectTarget.id)) {
        setProjectId("");
      }
      if (String(orgId) === String(deleteProjectTarget.organization_id)) {
        fetchProjects(orgId);
      }
      setDeleteProjectTarget(null);
    } catch (err) {
      setProjectsError(err.message || "No se pudo eliminar el proyecto");
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="users-section">
      <div className="users-header">
        <div>
          <h2 className="users-title">
            <span className="users-title-icon">🏢</span>
            Clientes globales
          </h2>
          <p className="users-subtitle">Administración centralizada de clientes (solo admin)</p>
        </div>
        <div className="users-header-actions">
          <button className="btn btn-ghost" type="button" onClick={handleRetry}>
            Recargar
          </button>
        </div>
      </div>

      <div className="users-filters">
        <div className="form-group users-filter-search">
          <label className="form-label">Buscar cliente</label>
          <input
            className="form-input"
            placeholder="Nombre del cliente"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>
      </div>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "var(--space-lg)" }}>
          {error}
        </div>
      )}

      {loading ? (
        <SkeletonTable rows={6} />
      ) : filteredClients.length === 0 ? (
        <EmptyState
          title="Sin clientes"
          description={error ? "No tienes permisos o no hay clientes disponibles." : "No hay clientes registrados."}
          actionLabel="Reintentar"
          onAction={handleRetry}
        />
      ) : (
        <div className="admin-clients-grid">
          <div className="users-table-wrap">
            <table className="users-table">
              <thead>
                <tr>
                  <th>Cliente</th>
                  <th style={{ width: "220px" }}>Acciones</th>
                </tr>
              </thead>
              <tbody>
                {filteredClients.map((client) => {
                  const isEditing = editingId === client.id;
                  const isSelected = String(selectedClientId) === String(client.id);
                  return (
                    <tr
                      key={client.id}
                      className={`users-row admin-client-row ${isSelected ? "admin-client-row--active" : ""}`}
                      onClick={() => setSelectedClientId(String(client.id))}
                    >
                      <td>
                        {isEditing ? (
                          <input
                            className="form-input"
                            value={editName}
                            onClick={(event) => event.stopPropagation()}
                            onChange={(event) => setEditName(event.target.value)}
                            autoFocus
                          />
                        ) : (
                          <div className="admin-client-name">
                            <strong>{client.name}</strong>
                            <span>ID {client.id} · {new Date(client.created_at).toLocaleDateString()}</span>
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="admin-client-actions">
                          {isEditing ? (
                            <>
                              <button
                                className="btn btn-primary"
                                type="button"
                                disabled={savingId === client.id || !editName.trim()}
                                onClick={(event) => {
                                  event.stopPropagation();
                                  saveEdit(client);
                                }}
                              >
                                Guardar
                              </button>
                              <button
                                className="btn btn-ghost"
                                type="button"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  cancelEdit();
                                }}
                              >
                                Cancelar
                              </button>
                            </>
                          ) : (
                            <>
                              <button
                                className="btn btn-ghost"
                                type="button"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  startEdit(client);
                                }}
                              >
                                Editar
                              </button>
                              <button
                                className="btn btn-danger"
                                type="button"
                                disabled={deletingId === `client-${client.id}`}
                                onClick={(event) => {
                                  event.stopPropagation();
                                  setDeleteClientTarget(client);
                                }}
                              >
                                Eliminar
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <section className="admin-client-detail">
            {selectedClient ? (
              <>
                <div className="admin-client-detail-header">
                  <div>
                    <h3>{selectedClient.name}</h3>
                    <p>Proyectos de este cliente</p>
                  </div>
                  <button
                    className="btn btn-danger"
                    type="button"
                    disabled={deletingId === `client-${selectedClient.id}`}
                    onClick={() => setDeleteClientTarget(selectedClient)}
                  >
                    Eliminar cliente
                  </button>
                </div>

                {projectsError && <div className="alert alert-error">{projectsError}</div>}

                {projectsLoading ? (
                  <SkeletonTable rows={4} />
                ) : clientProjects.length === 0 ? (
                  <div className="users-empty">
                    <p>Este cliente no tiene proyectos.</p>
                  </div>
                ) : (
                  <div className="users-table-wrap">
                    <table className="users-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Proyecto</th>
                          <th>Creado</th>
                          <th style={{ width: "120px" }}>Acciones</th>
                        </tr>
                      </thead>
                      <tbody>
                        {clientProjects.map((project) => (
                          <tr key={project.id} className="users-row">
                            <td>{project.id}</td>
                            <td>{project.name}</td>
                            <td>{new Date(project.created_at).toLocaleDateString()}</td>
                            <td>
                              <button
                                className="btn btn-danger"
                                type="button"
                                disabled={deletingId === `project-${project.id}`}
                                onClick={() => setDeleteProjectTarget(project)}
                              >
                                Eliminar
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : (
              <EmptyState title="Selecciona un cliente" description="Elige un cliente para ver sus proyectos." />
            )}
          </section>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteClientTarget)}
        title="Eliminar cliente"
        description={
          deleteClientTarget
            ? `Se eliminará "${deleteClientTarget.name}" junto con sus proyectos, activos, hallazgos y escaneos.`
            : ""
        }
        confirmLabel="Eliminar cliente"
        loading={deletingId === `client-${deleteClientTarget?.id}`}
        onCancel={() => setDeleteClientTarget(null)}
        onConfirm={deleteClient}
      />

      <ConfirmDialog
        open={Boolean(deleteProjectTarget)}
        title="Eliminar proyecto"
        description={
          deleteProjectTarget
            ? `Se eliminará "${deleteProjectTarget.name}" junto con sus activos, hallazgos y escaneos.`
            : ""
        }
        confirmLabel="Eliminar proyecto"
        loading={deletingId === `project-${deleteProjectTarget?.id}`}
        onCancel={() => setDeleteProjectTarget(null)}
        onConfirm={deleteProject}
      />
    </div>
  );
}
