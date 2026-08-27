import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Outlet, useNavigate } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { ShortcutsHelp } from "../common/ShortcutsHelp";
import { SaviaOwlMark } from "../common/SaviaBrand";
import { useGlobalShortcuts } from "../../hooks/useGlobalShortcuts";
import { useAuth } from "../../context/AuthContext";
import { useBranding } from "../../context/BrandingContext";
import { useProject } from "../../context/ProjectContext";

export function AppLayout({ children }) {
  const navigate = useNavigate();
  const { user, loading, logout } = useAuth();
  const { branding } = useBranding();
  const { orgs, projects, orgId, projectId, setOrgId, setProjectId } = useProject();
  const { showShortcutsHelp, setShowShortcutsHelp } = useGlobalShortcuts();
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [sidebarMobileOpen, setSidebarMobileOpen] = useState(false);
  const [showIdleWarning, setShowIdleWarning] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const idleWarningRef = useRef(false);
  const idleWarningTimeoutRef = useRef(null);
  const idleLogoutTimeoutRef = useRef(null);
  const profileMenuRef = useRef(null);

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name,
    [orgs, orgId]
  );
  const selectedProjectName = useMemo(
    () => projects.find((project) => String(project.id) === String(projectId))?.name,
    [projects, projectId]
  );

  const isAuthenticated = Boolean(user);
  const topbarBrandName = branding?.brand_name || selectedOrgName || "CYWEX Gestion de Vulnerabilidades";

  const handleLogout = useCallback(() => {
    logout();
    localStorage.removeItem("vi_selectedOrg");
    localStorage.removeItem("vi_selectedProject");
    setOrgId("");
    setProjectId("");
  }, [logout, setOrgId, setProjectId]);

  const handleIdleLogout = useCallback(() => {
    handleLogout();
  }, [handleLogout]);

  const resetIdleTimers = useCallback(() => {
    clearTimeout(idleWarningTimeoutRef.current);
    clearTimeout(idleLogoutTimeoutRef.current);
    idleWarningTimeoutRef.current = setTimeout(() => {
      setShowIdleWarning(true);
    }, 13 * 60 * 1000);
    idleLogoutTimeoutRef.current = setTimeout(() => {
      handleIdleLogout();
    }, 15 * 60 * 1000);
  }, [handleIdleLogout]);

  useEffect(() => {
    if (!isAuthenticated) {
      return undefined;
    }
    idleWarningRef.current = showIdleWarning;
    resetIdleTimers();
    const events = ["mousemove", "mousedown", "keydown", "scroll", "touchstart"];
    const resetTimer = () => {
      if (idleWarningRef.current) {
        return;
      }
      resetIdleTimers();
    };
    events.forEach((eventName) => {
      window.addEventListener(eventName, resetTimer, { passive: true });
    });
    const handleVisibility = () => {
      if (document.visibilityState === "visible") {
        resetTimer();
      }
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      clearTimeout(idleWarningTimeoutRef.current);
      clearTimeout(idleLogoutTimeoutRef.current);
      events.forEach((eventName) => {
        window.removeEventListener(eventName, resetTimer);
      });
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [isAuthenticated, resetIdleTimers, showIdleWarning]);

  useEffect(() => {
    const onEscape = () => {
      setShowShortcutsHelp(false);
      setProfileMenuOpen(false);
    };
    document.addEventListener("shortcut:escape", onEscape);
    return () => document.removeEventListener("shortcut:escape", onEscape);
  }, [setShowShortcutsHelp]);

  useEffect(() => {
    if (!profileMenuOpen) {
      return undefined;
    }
    const handleClickOutside = (event) => {
      if (profileMenuRef.current && !profileMenuRef.current.contains(event.target)) {
        setProfileMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [profileMenuOpen]);

  if (loading) {
    return (
      <div className="auth-loading">
        <div className="spinner" />
        <p>Verificando sesión...</p>
      </div>
    );
  }

  return (
    <div className="app app-shell">
      {isAuthenticated && (
        <header className="topbar topbar--modern">
          <div className="topbar-left topbar-left--modern">
            <button
              className="topbar-menu-btn"
              type="button"
              onClick={() => {
                if (window.innerWidth <= 768) {
                  setSidebarMobileOpen((prev) => !prev);
                } else {
                  setSidebarOpen((prev) => !prev);
                }
              }}
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="3" y1="12" x2="21" y2="12" />
                <line x1="3" y1="6" x2="21" y2="6" />
                <line x1="3" y1="18" x2="21" y2="18" />
              </svg>
            </button>
            <div className="topbar-logo">
              {branding?.logo_data_url ? (
                <img className="topbar-logo-image" src={branding.logo_data_url} alt={topbarBrandName} />
              ) : (
                <SaviaOwlMark size="sm" />
              )}
              <span className="topbar-logo-text">{topbarBrandName}</span>
            </div>
          </div>

          <div className="topbar-search" role="search">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" strokeWidth="1.6" />
              <path d="M20 20l-3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
            </svg>
            <input
              type="text"
              placeholder="Buscar por CVE, activo o responsable"
              aria-label="Buscar por CVE, activo o responsable"
            />
          </div>

          <div className="topbar-right">
            <div className="topbar-context topbar-context--chip">
              {orgId ? (
                <>
                  <span className="topbar-context-client">{selectedOrgName || "Cliente"}</span>
                  {projectId ? (
                    <>
                      <span className="topbar-context-sep">/</span>
                      <span className="topbar-context-project">{selectedProjectName || "Proyecto"}</span>
                    </>
                  ) : null}
                </>
              ) : (
                <span className="topbar-context-empty">Selecciona un cliente</span>
              )}
            </div>
            <button className="topbar-icon-btn" type="button" aria-label="Notificaciones">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
                <path d="M10 21a2 2 0 004 0" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              </svg>
            </button>
            <span className="topbar-user">{user?.email || "Usuario"}</span>
            <div className="topbar-profile" ref={profileMenuRef}>
              <button
                className="topbar-avatar"
                type="button"
                aria-label="Abrir opciones de perfil"
                onClick={() => setProfileMenuOpen((prev) => !prev)}
              >
                {(user?.email || "U").charAt(0).toUpperCase()}
              </button>
              {profileMenuOpen && (
                <div className="topbar-profile-menu">
                  <button
                    className="topbar-profile-item"
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      navigate("/profile");
                    }}
                  >
                    Perfil
                  </button>
                  <button
                    className="topbar-profile-item topbar-profile-item--danger"
                    type="button"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      handleLogout();
                    }}
                  >
                    Cerrar sesión
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>
      )}

      <Sidebar
        sidebarOpen={sidebarOpen}
        sidebarMobileOpen={sidebarMobileOpen}
        setSidebarMobileOpen={setSidebarMobileOpen}
        onLogout={handleLogout}
      />

      <div
        className={`app-layout ${isAuthenticated ? "" : "app-layout--no-topbar"} ${
          isAuthenticated && !sidebarOpen ? "app-layout--collapsed" : ""
        }`}
      >
        <main className={`main-content main-content--shell ${isAuthenticated ? "" : "main-content--full"}`}>
          {children || <Outlet />}
        </main>
      </div>

      {showIdleWarning && isAuthenticated && (
        <div className="wizard-overlay">
          <div className="wizard-modal" style={{ maxWidth: "420px" }}>
            <div className="wizard-header">
              <h3>Sesión por inactividad</h3>
            </div>
            <div className="wizard-body">
              <p className="wizard-instruction">
                Llevas 13 minutos sin actividad. Tu sesión se cerrará en 2 minutos si no confirmas.
              </p>
            </div>
            <div className="wizard-footer">
              <div className="wizard-footer-right">
                <button
                  className="btn btn-primary"
                  type="button"
                  onClick={() => {
                    setShowIdleWarning(false);
                    resetIdleTimers();
                  }}
                >
                  Seguir en sesión
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {showShortcutsHelp && (
        <ShortcutsHelp onClose={() => setShowShortcutsHelp(false)} />
      )}
    </div>
  );
}
