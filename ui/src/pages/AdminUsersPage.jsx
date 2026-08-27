import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { useAuth } from "../context/AuthContext";
import { API_BASE, authFetch } from "../utils/api";
import "../Users.css";

export default function AdminUsersPage() {
  const { user } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [savingId, setSavingId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [resetTarget, setResetTarget] = useState(null);
  const [newPassword, setNewPassword] = useState("");
  const [editingId, setEditingId] = useState(null);
  const [editForm, setEditForm] = useState({
    full_name: "",
    title: "",
    profile_completed: true,
    is_superadmin: false,
  });
  const [reloadToken, setReloadToken] = useState(0);

  const handleRetry = useCallback(() => {
    setError("");
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function loadUsers() {
      if (!user) {
        setUsers([]);
        return;
      }
      try {
        setLoading(true);
        const response = await authFetch(`${API_BASE}/admin/users`);
        if (response.status === 403) {
          throw new Error("Se requiere rol de superadmin");
        }
        if (!response.ok) {
          throw new Error("No se pudieron cargar los usuarios");
        }
        const data = await response.json();
        if (!cancelled) {
          setUsers(Array.isArray(data) ? data : []);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los usuarios");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadUsers();
    return () => {
      cancelled = true;
    };
  }, [user, reloadToken]);

  const filteredUsers = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) {
      return users;
    }
    return users.filter((item) =>
      [item.email, item.full_name, item.title]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(term)
    );
  }, [users, search]);

  function startEdit(target) {
    setEditingId(target.id);
    setEditForm({
      full_name: target.full_name || "",
      title: target.title || "",
      profile_completed: Boolean(target.profile_completed),
      is_superadmin: Boolean(target.is_superadmin),
    });
  }

  function cancelEdit() {
    setEditingId(null);
    setEditForm({
      full_name: "",
      title: "",
      profile_completed: true,
      is_superadmin: false,
    });
  }

  async function saveEdit(target) {
    try {
      setSavingId(target.id);
      const response = await authFetch(`${API_BASE}/admin/users/${target.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          full_name: editForm.full_name.trim(),
          title: editForm.title.trim(),
          profile_completed: editForm.profile_completed,
          is_superadmin: editForm.is_superadmin,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo actualizar el usuario");
      }
      const updated = await response.json();
      setUsers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      cancelEdit();
    } catch (err) {
      setError(err.message || "No se pudo actualizar el usuario");
    } finally {
      setSavingId(null);
    }
  }

  async function handleResetPassword() {
    if (!resetTarget || !newPassword.trim()) {
      return;
    }
    try {
      setSavingId(resetTarget.id);
      const response = await authFetch(`${API_BASE}/admin/users/${resetTarget.id}/password`, {
        method: "PATCH",
        body: JSON.stringify({ new_password: newPassword.trim() }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo restablecer la contraseña");
      }
      setResetTarget(null);
      setNewPassword("");
    } catch (err) {
      setError(err.message || "No se pudo restablecer la contraseña");
    } finally {
      setSavingId(null);
    }
  }

  async function handleDeleteUser() {
    if (!deleteTarget) {
      return;
    }
    if (deleteTarget.id === user?.id) {
      setError("No puedes eliminar tu propio usuario");
      return;
    }
    try {
      setDeletingId(deleteTarget.id);
      setError("");
      const response = await authFetch(`${API_BASE}/admin/users/${deleteTarget.id}`, { method: "DELETE" });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo eliminar el usuario");
      }
      setUsers((prev) => prev.filter((item) => item.id !== deleteTarget.id));
      if (editingId === deleteTarget.id) {
        cancelEdit();
      }
      setDeleteTarget(null);
    } catch (err) {
      setError(err.message || "No se pudo eliminar el usuario");
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="users-section">
      <div className="users-header">
        <div>
          <h2 className="users-title">
            <span className="users-title-icon">🛡️</span>
            Usuarios globales
          </h2>
          <p className="users-subtitle">Administración global de usuarios (superadmin)</p>
        </div>
        <div className="users-header-actions">
          <button className="btn btn-ghost" type="button" onClick={handleRetry}>
            Recargar
          </button>
        </div>
      </div>

      <div className="users-filters">
        <div className="form-group users-filter-search">
          <label className="form-label">Buscar usuario</label>
          <input
            className="form-input"
            placeholder="Email, nombre, cargo"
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
      ) : filteredUsers.length === 0 ? (
        <EmptyState
          title="Sin usuarios"
          description={error ? "No tienes permisos o no hay usuarios disponibles." : "No hay usuarios registrados."}
          actionLabel="Reintentar"
          onAction={handleRetry}
        />
      ) : (
        <div className="users-table-wrap">
          <table className="users-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Email</th>
                <th>Nombre</th>
                <th>Cargo</th>
                <th>Perfil</th>
                <th>Rol</th>
                <th style={{ width: "300px" }}>Acciones</th>
              </tr>
            </thead>
            <tbody>
              {filteredUsers.map((item) => (
                <tr key={item.id}>
                  <td>{item.id}</td>
                  <td>{item.email}</td>
                  <td>
                    {editingId === item.id ? (
                      <input
                        className="form-input"
                        value={editForm.full_name}
                        onChange={(event) =>
                          setEditForm((prev) => ({ ...prev, full_name: event.target.value }))
                        }
                      />
                    ) : (
                      item.full_name || "—"
                    )}
                  </td>
                  <td>
                    {editingId === item.id ? (
                      <input
                        className="form-input"
                        value={editForm.title}
                        onChange={(event) =>
                          setEditForm((prev) => ({ ...prev, title: event.target.value }))
                        }
                      />
                    ) : (
                      item.title || "—"
                    )}
                  </td>
                  <td>
                    {editingId === item.id ? (
                      <select
                        className="form-select"
                        value={editForm.profile_completed ? "completed" : "pending"}
                        onChange={(event) =>
                          setEditForm((prev) => ({ ...prev, profile_completed: event.target.value === "completed" }))
                        }
                      >
                        <option value="completed">Completo</option>
                        <option value="pending">Pendiente</option>
                      </select>
                    ) : (
                      item.profile_completed ? "Completo" : "Pendiente"
                    )}
                  </td>
                  <td>
                    {editingId === item.id ? (
                      <label className="users-filter-toggle" style={{ paddingBottom: 0 }}>
                        <input
                          type="checkbox"
                          checked={editForm.is_superadmin}
                          onChange={(event) =>
                            setEditForm((prev) => ({ ...prev, is_superadmin: event.target.checked }))
                          }
                        />
                        Superadmin
                      </label>
                    ) : (
                      item.is_superadmin ? "Superadmin" : "Usuario"
                    )}
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: "var(--space-sm)", flexWrap: "wrap" }}>
                      {editingId === item.id ? (
                        <>
                          <button
                            className="btn btn-primary"
                            type="button"
                            onClick={() => saveEdit(item)}
                            disabled={savingId === item.id}
                          >
                            Guardar
                          </button>
                          <button className="btn btn-ghost" type="button" onClick={cancelEdit}>
                            Cancelar
                          </button>
                        </>
                      ) : (
                        <button className="btn btn-ghost" type="button" onClick={() => startEdit(item)}>
                          Editar
                        </button>
                      )}
                      <button
                        className="btn btn-danger"
                        type="button"
                        onClick={() => {
                          setResetTarget(item);
                          setNewPassword("");
                        }}
                        disabled={savingId === item.id}
                      >
                        Restablecer
                      </button>
                      <button
                        className="btn btn-danger"
                        type="button"
                        onClick={() => setDeleteTarget(item)}
                        disabled={deletingId === item.id || item.id === user?.id}
                      >
                        Eliminar
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Eliminar usuario"
        description={
          deleteTarget
            ? `Se eliminará ${deleteTarget.email}. Sus accesos y datos de sesión se quitarán, y sus hallazgos o comentarios quedarán sin asignar.`
            : ""
        }
        confirmLabel="Eliminar usuario"
        loading={deletingId === deleteTarget?.id}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleDeleteUser}
      />

      <ConfirmDialog
        open={Boolean(resetTarget)}
        title="Restablecer contraseña"
        description={resetTarget ? `Define una nueva contraseña para ${resetTarget.email}.` : ""}
        confirmLabel="Restablecer"
        tone="info"
        loading={savingId === resetTarget?.id}
        onCancel={() => {
          setResetTarget(null);
          setNewPassword("");
        }}
        onConfirm={handleResetPassword}
      >
        <div className="form-group">
          <label className="form-label">Nueva contraseña</label>
          <input
            className="form-input"
            type="password"
            placeholder="Mínimo 8 caracteres"
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            autoFocus
          />
        </div>
      </ConfirmDialog>
    </div>
  );
}
