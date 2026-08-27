import { useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import { useProject } from "../../context/ProjectContext";
import { useTheme } from "../../context/ThemeContext";
import { ThemeToggle } from "../common/ThemeToggle";
import "../../Sidebar.css";

const sectionRoutes = {
  dashboard: "/dashboard",
  misAsignadas: "/assigned-findings",
  asignaciones: "/assignments",
  vulnerabilidades: "/vulnerabilidades",
  hallazgos: "/findings",
  activos: "/assets",
  escaneos: "/scans",
  software: "/software",
  agentes: "/agentes",
  consola: "/consola",
  reportes: "/reports",
  remediacion: "/remediation",
  integraciones: "/integrations",
  diseno: "/design",
  equipo: "/team",
  auditoria: "/audit",
  adminClientes: "/admin/clients",
  adminUsuarios: "/admin/users",
  perfil: "/profile",
};

export function Sidebar({ sidebarOpen, sidebarMobileOpen, setSidebarMobileOpen, onLogout }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { user } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const {
    orgs,
    projects,
    orgId,
    projectId,
    setOrgId,
    setProjectId,
    createOrg,
    createProject,
    deleteOrg,
    deleteProject,
    currentRole,
  } = useProject();
  const [expandedClients, setExpandedClients] = useState({});
  const [showNewClientModal, setShowNewClientModal] = useState(false);
  const [showNewProjectModal, setShowNewProjectModal] = useState(false);
  const [newClientName, setNewClientName] = useState("");
  const [newProjectName, setNewProjectName] = useState("");
  const [actionError, setActionError] = useState("");
  const [menuGroupsOpen, setMenuGroupsOpen] = useState({ config: false, reportes: true });
  const profileIncomplete = user?.profile_completed === false;

  useEffect(() => {
    if (orgId) {
      setExpandedClients((prev) => ({ ...prev, [orgId]: true }));
    }
  }, [orgId]);

  useEffect(() => {
    if (location.pathname.startsWith("/integrations")
      || location.pathname.startsWith("/design")
      || location.pathname.startsWith("/team")
      || location.pathname.startsWith("/admin/clients")
      || location.pathname.startsWith("/admin/users")) {
      setMenuGroupsOpen((prev) => ({ ...prev, config: true }));
    }
    if (location.pathname.startsWith("/reports") || location.pathname.startsWith("/remediation") || location.pathname.startsWith("/audit")) {
      setMenuGroupsOpen((prev) => ({ ...prev, reportes: true }));
    }
  }, [location.pathname]);

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name,
    [orgs, orgId]
  );

  function toggleClientExpanded(orgIdValue) {
    setExpandedClients((prev) => ({ ...prev, [orgIdValue]: !prev[orgIdValue] }));
  }

  async function handleCreateOrg() {
    if (!newClientName.trim()) {
      return;
    }
    try {
      setActionError("");
      await createOrg(newClientName.trim());
      setNewClientName("");
    } catch (error) {
      console.error(error);
      setActionError(error.message || "No se pudo crear el cliente");
    }
  }

  async function handleCreateProject() {
    if (!orgId || !newProjectName.trim()) {
      return;
    }
    try {
      setActionError("");
      await createProject(orgId, newProjectName.trim());
      setNewProjectName("");
    } catch (error) {
      console.error(error);
      setActionError(error.message || "No se pudo crear el proyecto");
    }
  }

  async function handleDeleteOrg(org) {
    const confirmed = window.confirm(
      `Eliminar el cliente "${org.name}" tambien eliminara sus proyectos, activos, hallazgos y escaneos. Esta accion no se puede deshacer. ¿Continuar?`
    );
    if (!confirmed) {
      return;
    }
    try {
      setActionError("");
      await deleteOrg(org.id);
      handleNavigate("dashboard");
    } catch (error) {
      console.error(error);
      setActionError(error.message || "No se pudo eliminar el cliente");
    }
  }

  async function handleDeleteProject(project) {
    const confirmed = window.confirm(
      `Eliminar el proyecto "${project.name}" tambien eliminara sus activos, hallazgos y escaneos. Esta accion no se puede deshacer. ¿Continuar?`
    );
    if (!confirmed) {
      return;
    }
    try {
      setActionError("");
      await deleteProject(project.id);
      handleNavigate("dashboard");
    } catch (error) {
      console.error(error);
      setActionError(error.message || "No se pudo eliminar el proyecto");
    }
  }

  function handleNavigate(sectionOrRoute) {
    const route = sectionRoutes[sectionOrRoute] || sectionOrRoute;
    if (!route) {
      return;
    }
    if (profileIncomplete && route !== "/profile") {
      navigate("/profile");
      return;
    }
    navigate(route);
    if (window.innerWidth <= 768) {
      setSidebarMobileOpen(false);
    }
  }

  function isNavItemActive(itemKey) {
    if (itemKey === "vulnerabilidades") {
      return ["/vulnerabilidades", "/findings", "/assets", "/scans"].some((route) =>
        location.pathname.startsWith(route)
      );
    }
    const route = sectionRoutes[itemKey];
    if (!route) {
      return false;
    }
    if (route === "/dashboard") {
      return location.pathname === route;
    }
    return location.pathname.startsWith(route);
  }

  function shouldShowItem(item) {
    if (item.adminOnly && !user?.is_superadmin) {
      return false;
    }
    if (item.hiddenFor?.includes(currentRole)) {
      return false;
    }
    if (item.adminRolesOnly && !user?.is_superadmin && !["owner", "admin"].includes(currentRole)) {
      return false;
    }
    return true;
  }

  function renderNavButton(item) {
    const requiresProject = item.requiresProject !== false;
    const lockedByProject = requiresProject && !projectId;
    const activeRoute = isNavItemActive(item.key);
    return (
      <button
        key={item.key}
        type="button"
        className={`sidebar-link ${activeRoute ? "sidebar-link--active" : ""}`}
        onClick={() => handleNavigate(item.key)}
        disabled={(profileIncomplete && item.key !== "perfil") || lockedByProject}
        title={!sidebarOpen ? item.label : undefined}
      >
        <span className="sidebar-link-icon" dangerouslySetInnerHTML={{ __html: item.icon }} />
        {sidebarOpen && <span className="sidebar-link-label">{item.label}</span>}
        {lockedByProject && sidebarOpen && <span className="sidebar-link-lock">Bloqueado</span>}
        {profileIncomplete && item.key !== "perfil" && sidebarOpen && (
          <span className="sidebar-link-lock">Bloqueado</span>
        )}
      </button>
    );
  }

  const configItems = [
    {
      key: "adminClientes",
      label: "Clientes admin",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M3 7h18"/><path d="M3 12h18"/><path d="M3 17h18"/><path d="M7 4v16"/></svg>',
      requiresProject: false,
      adminOnly: true,
    },
    {
      key: "adminUsuarios",
      label: "Usuarios admin",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M16 21v-2a4 4 0 00-4-4H5a4 4 0 00-4-4v2"/><circle cx="8.5" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>',
      requiresProject: false,
      adminOnly: true,
    },
    {
      key: "diseno",
      label: "Diseño",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 3a9 9 0 1 0 9 9c0-.83-.34-1.58-.88-2.12A3 3 0 0 0 17 7h-1a2 2 0 0 1 0-4h-4Z"/><circle cx="7.5" cy="10.5" r="1"/><circle cx="12" cy="7.5" r="1"/><circle cx="16.5" cy="10.5" r="1"/></svg>',
      requiresProject: false,
      hiddenFor: ["analyst", "pentester", "remediator", "viewer", "member"],
    },
    {
      key: "integraciones",
      label: "Integraciones",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06A2 2 0 1 1 7.04 4.3l.06.06A1.65 1.65 0 0 0 8.92 4a1.65 1.65 0 0 0 1-1.51V2a2 2 0 0 1 4 0v.09A1.65 1.65 0 0 0 15 4.6a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9c.36.62.57 1.33.6 2.06"/></svg>',
    },
    {
      key: "equipo",
      label: "Equipo",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/></svg>',
      hiddenFor: ["analyst", "pentester", "remediator", "viewer", "member"],
    },
  ];

  const reportItems = [
    {
      key: "reportes",
      label: "Reportes",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h6"/></svg>',
    },
    {
      key: "remediacion",
      label: "Remediacion",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M9 12l2 2 4-5"/><path d="M21 12a9 9 0 1 1-5.3-8.2"/><path d="M21 3v6h-6"/></svg>',
    },
    {
      key: "auditoria",
      label: "Auditoría",
      icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
      hiddenFor: ["analyst", "pentester", "remediator", "viewer", "member"],
    },
  ];

  return (
    <>
      {sidebarMobileOpen && (
        <div className="sidebar-overlay" onClick={() => setSidebarMobileOpen(false)} />
      )}
      <aside
        className={`sidebar ${sidebarOpen ? "" : "sidebar--collapsed"} ${sidebarMobileOpen ? "sidebar--mobile-open" : ""}`}
      >
        <nav className="sidebar-nav sidebar-nav--primary">
          {[
            {
              key: "dashboard",
              label: "Inicio",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>',
              requiresProject: false,
            },
          ]
            .filter(shouldShowItem)
            .map(renderNavButton)}
        </nav>

        <div className="sidebar-section">
          <div className="sidebar-section-header">
            <span className="sidebar-section-title">{sidebarOpen ? "Clientes y proyectos" : ""}</span>
            <button
              className="sidebar-add-btn"
              type="button"
              title="Nuevo cliente"
              disabled={profileIncomplete}
              onClick={() => {
                if (profileIncomplete) {
                  handleNavigate("perfil");
                  return;
                }
                setNewClientName("");
                setShowNewClientModal(true);
              }}
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="12" y1="5" x2="12" y2="19" />
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>
          </div>

          <div className="sidebar-tree">
            {orgs.map((org) => {
              const isActive = String(orgId) === String(org.id);
              const isExpanded = expandedClients[org.id];
              const orgProjects = projects.filter(
                (project) => String(project.organization_id) === String(org.id)
              );

              return (
                <div key={org.id} className="sidebar-tree-client">
                  <div
                    className={`sidebar-tree-item sidebar-tree-item--client ${
                      isActive && !projectId ? "sidebar-tree-item--active" : ""
                    }`}
                    onClick={() => {
                      if (profileIncomplete) {
                        handleNavigate("perfil");
                        return;
                      }
                      setOrgId(String(org.id));
                      setProjectId("");
                      toggleClientExpanded(org.id);
                      handleNavigate("dashboard");
                    }}
                  >
                    <button
                      className="sidebar-tree-toggle"
                      type="button"
                      onClick={(event) => {
                        event.stopPropagation();
                        toggleClientExpanded(org.id);
                      }}
                    >
                      <svg
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        className={`sidebar-tree-arrow ${isExpanded ? "sidebar-tree-arrow--open" : ""}`}
                      >
                        <polyline points="9 18 15 12 9 6" />
                      </svg>
                    </button>
                    <span className="sidebar-tree-icon" aria-hidden="true">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M3 21h18" />
                        <path d="M5 21V7l7-4 7 4v14" />
                        <path d="M9 9h1" />
                        <path d="M14 9h1" />
                        <path d="M9 13h1" />
                        <path d="M14 13h1" />
                      </svg>
                    </span>
                    {sidebarOpen && <span className="sidebar-tree-name">{org.name}</span>}
                    {sidebarOpen && orgProjects.length > 0 && (
                      <span className="sidebar-tree-count">{orgProjects.length}</span>
                    )}
                    {sidebarOpen && !profileIncomplete && (
                      <button
                        className="sidebar-tree-delete"
                        type="button"
                        title="Eliminar cliente"
                        onClick={(event) => {
                          event.stopPropagation();
                          handleDeleteOrg(org);
                        }}
                      >
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                          <polyline points="3 6 5 6 21 6" />
                          <path d="M19 6l-1 14H6L5 6" />
                          <path d="M10 11v6" />
                          <path d="M14 11v6" />
                          <path d="M9 6V4h6v2" />
                        </svg>
                      </button>
                    )}
                  </div>

                  {isExpanded && sidebarOpen && (
                    <div className="sidebar-tree-projects">
                      {orgProjects.map((project) => {
                        const isProjectActive = String(projectId) === String(project.id);
                        return (
                          <div
                            key={project.id}
                            className={`sidebar-tree-item sidebar-tree-item--project ${
                              isProjectActive ? "sidebar-tree-item--active" : ""
                            }`}
                            onClick={() => {
                              if (profileIncomplete) {
                                handleNavigate("perfil");
                                return;
                              }
                              setOrgId(String(org.id));
                              setProjectId(String(project.id));
                              handleNavigate("dashboard");
                            }}
                          >
                            <span className="sidebar-tree-icon" aria-hidden="true">
                              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                <path d="M3 7h7l2 2h9v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" />
                              </svg>
                            </span>
                            <span className="sidebar-tree-name">{project.name}</span>
                            <button
                              className="sidebar-tree-delete"
                              type="button"
                              title="Eliminar proyecto"
                              onClick={(event) => {
                                event.stopPropagation();
                                handleDeleteProject(project);
                              }}
                            >
                              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                <polyline points="3 6 5 6 21 6" />
                                <path d="M19 6l-1 14H6L5 6" />
                                <path d="M10 11v6" />
                                <path d="M14 11v6" />
                                <path d="M9 6V4h6v2" />
                              </svg>
                            </button>
                          </div>
                        );
                      })}
                      <div
                        className="sidebar-tree-item sidebar-tree-item--add"
                        onClick={() => {
                          if (profileIncomplete) {
                            handleNavigate("perfil");
                            return;
                          }
                          setOrgId(String(org.id));
                          setNewProjectName("");
                          setShowNewProjectModal(true);
                        }}
                      >
                        <span className="sidebar-tree-icon">+</span>
                        {sidebarOpen && <span className="sidebar-tree-name">Nuevo proyecto</span>}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}

            {orgs.length === 0 && sidebarOpen && (
              <div className="sidebar-tree-empty">
                <p>Sin clientes aún</p>
              </div>
            )}

            {actionError && sidebarOpen && (
              <div className="sidebar-tree-error">{actionError}</div>
            )}
          </div>
        </div>

        <div className="sidebar-divider"></div>

        <nav className="sidebar-nav sidebar-nav--secondary">
          {[
            {
              key: "misAsignadas",
              label: "Mis asignadas",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>',
            },
            {
              key: "asignaciones",
              label: "Asignaciones",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="9" cy="7" r="4"/><path d="M2 21v-2a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v2"/><path d="M17 8l3 3 5-5"/></svg>',
              adminRolesOnly: true,
            },
          ]
            .filter(shouldShowItem)
            .map(renderNavButton)}

          {[
            {
              key: "vulnerabilidades",
              label: "Hallazgos",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 3l7 3v5c0 4.4-3 8.4-7 10-4-1.6-7-5.6-7-10V6l7-3Z"/><path d="M9 12h6"/></svg>',
              requiresProject: false,
            },
            {
              key: "software",
              label: "Software",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>',
            },
            {
              key: "agentes",
              label: "Agentes",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="9" cy="10" r="1" fill="currentColor" stroke="none"/><circle cx="15" cy="10" r="1" fill="currentColor" stroke="none"/><path d="M8 15h8"/></svg>',
            },
            {
              key: "consola",
              label: "Consola",
              icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l4 3-4 3M13 15h4"/></svg>',
            },
          ]
            .filter(shouldShowItem)
            .map(renderNavButton)}

          <div className="sidebar-nav-group">
            <button
              type="button"
              className={`sidebar-group-trigger ${menuGroupsOpen.config ? "sidebar-group-trigger--open" : ""}`}
              onClick={() => setMenuGroupsOpen((prev) => ({ ...prev, config: !prev.config }))}
            >
              <span
                className="sidebar-link-icon"
                dangerouslySetInnerHTML={{
                  __html: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06A2 2 0 1 1 7.04 4.3l.06.06A1.65 1.65 0 0 0 8.92 4a1.65 1.65 0 0 0 1-1.51V2a2 2 0 0 1 4 0v.09A1.65 1.65 0 0 0 15 4.6a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9c.36.62.57 1.33.6 2.06"/></svg>',
                }}
              />
              {sidebarOpen && <span className="sidebar-group-trigger-label">Configuracion</span>}
              {sidebarOpen && (
                <span className={`sidebar-group-trigger-arrow ${menuGroupsOpen.config ? "sidebar-group-trigger-arrow--open" : ""}`}>
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <polyline points="9 18 15 12 9 6" />
                  </svg>
                </span>
              )}
            </button>
            {sidebarOpen && menuGroupsOpen.config && (
              <div className="sidebar-subnav">
                {configItems.filter(shouldShowItem).map(renderNavButton)}
              </div>
            )}
          </div>

          <div className="sidebar-nav-group">
            <button
              type="button"
              className={`sidebar-group-trigger ${menuGroupsOpen.reportes ? "sidebar-group-trigger--open" : ""}`}
              onClick={() => setMenuGroupsOpen((prev) => ({ ...prev, reportes: !prev.reportes }))}
            >
              <span
                className="sidebar-link-icon"
                dangerouslySetInnerHTML={{
                  __html: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h6"/></svg>',
                }}
              />
              {sidebarOpen && <span className="sidebar-group-trigger-label">Reportes</span>}
              {sidebarOpen && (
                <span className={`sidebar-group-trigger-arrow ${menuGroupsOpen.reportes ? "sidebar-group-trigger-arrow--open" : ""}`}>
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <polyline points="9 18 15 12 9 6" />
                  </svg>
                </span>
              )}
            </button>
            {sidebarOpen && menuGroupsOpen.reportes && (
              <div className="sidebar-subnav">
                {reportItems.filter(shouldShowItem).map(renderNavButton)}
              </div>
            )}
          </div>
        </nav>

        <div className="sidebar-footer">
          <ThemeToggle theme={theme} onToggle={toggleTheme} />
          {onLogout && (
            <button
              type="button"
              className="theme-toggle-btn sidebar-logout-btn"
              onClick={onLogout}
              title="Cerrar sesión"
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                <polyline points="16 17 21 12 16 7" />
                <line x1="21" y1="12" x2="9" y2="12" />
              </svg>
              <span className="theme-toggle-label">Cerrar sesión</span>
            </button>
          )}
        </div>
      </aside>

      {showNewClientModal && (
        <div className="wizard-overlay" onClick={() => setShowNewClientModal(false)}>
          <div className="wizard-modal" onClick={(event) => event.stopPropagation()} style={{ maxWidth: "440px" }}>
            <div className="wizard-header">
              <h3>Nuevo cliente</h3>
              <button className="btn btn-ghost" type="button" onClick={() => setShowNewClientModal(false)}>✕</button>
            </div>
            <form
              className="sidebar-modal-body"
              onSubmit={(event) => {
                event.preventDefault();
                handleCreateOrg();
                setShowNewClientModal(false);
              }}
            >
              <div className="form-group">
                <label className="form-label">Nombre del cliente</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="Ej: Telefonica Colombia, Banco XYZ"
                  value={newClientName}
                  onChange={(event) => setNewClientName(event.target.value)}
                  required
                  autoFocus
                />
                <span className="form-hint">Nombre de la empresa o cliente</span>
              </div>
              <div className="sidebar-modal-footer">
                <button className="btn btn-ghost" type="button" onClick={() => setShowNewClientModal(false)}>
                  Cancelar
                </button>
                <button className="btn btn-primary" type="submit" disabled={!newClientName.trim()}>
                  Crear cliente
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showNewProjectModal && (
        <div className="wizard-overlay" onClick={() => setShowNewProjectModal(false)}>
          <div className="wizard-modal" onClick={(event) => event.stopPropagation()} style={{ maxWidth: "440px" }}>
            <div className="wizard-header">
              <h3>Nuevo proyecto</h3>
              <button className="btn btn-ghost" type="button" onClick={() => setShowNewProjectModal(false)}>✕</button>
            </div>
            <form
              className="sidebar-modal-body"
              onSubmit={(event) => {
                event.preventDefault();
                handleCreateProject();
                setShowNewProjectModal(false);
              }}
            >
              <div className="form-group">
                <label className="form-label">Cliente</label>
                <input
                  className="form-input"
                  type="text"
                  disabled
                  value={selectedOrgName || ""}
                />
              </div>
              <div className="form-group">
                <label className="form-label">Nombre del proyecto</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="Ej: Pentest Web Q1 2026"
                  value={newProjectName}
                  onChange={(event) => setNewProjectName(event.target.value)}
                  required
                  autoFocus
                />
                <span className="form-hint">Nombre del ejercicio o engagement</span>
              </div>
              <div className="sidebar-modal-footer">
                <button className="btn btn-ghost" type="button" onClick={() => setShowNewProjectModal(false)}>
                  Cancelar
                </button>
                <button className="btn btn-primary" type="submit" disabled={!orgId || !newProjectName.trim()}>
                  Crear proyecto
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
