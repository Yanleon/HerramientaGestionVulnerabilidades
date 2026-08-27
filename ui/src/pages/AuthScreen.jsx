import { useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { API_BASE, authFetch } from "../utils/api";
import { SaviaBrand } from "../components/common/SaviaBrand";

function MailIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="M3 7l9 6 9-6" />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" />
    </svg>
  );
}

function BuildingIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="4" y="3" width="10" height="18" />
      <path d="M14 8h6v13" />
      <path d="M8 7h.01M8 11h.01M8 15h.01" />
    </svg>
  );
}

function EyeIcon({ hidden }) {
  return hidden ? (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3 3l18 18" />
      <path d="M10.6 5.1A10.7 10.7 0 0 1 12 5c7 0 10.5 7 10.5 7a13.2 13.2 0 0 1-3.1 4.1M6.6 6.6C3.5 8.6 1.5 12 1.5 12S5 19 12 19a10.6 10.6 0 0 0 4.1-.8" />
      <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
    </svg>
  ) : (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M1.5 12S5 5 12 5s10.5 7 10.5 7-3.5 7-10.5 7S1.5 12 1.5 12Z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

function SaviaIllustration() {
  return (
    <svg className="savia-illustration-svg" viewBox="0 0 220 220" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <circle cx="110" cy="110" r="96" fill="#EDE4FF" />
      <circle cx="110" cy="110" r="72" stroke="#C4B5FD" strokeWidth="1.5" strokeDasharray="4 6" />

      <rect x="34" y="120" width="34" height="54" rx="6" fill="#FFFFFF" stroke="#A78BFA" strokeWidth="2" />
      <circle cx="43" cy="132" r="2.4" fill="#7C3AED" />
      <circle cx="43" cy="142" r="2.4" fill="#C4B5FD" />
      <line x1="52" y1="130" x2="60" y2="130" stroke="#C4B5FD" strokeWidth="2" />
      <line x1="52" y1="140" x2="60" y2="140" stroke="#C4B5FD" strokeWidth="2" />

      <rect x="152" y="108" width="34" height="66" rx="6" fill="#FFFFFF" stroke="#A78BFA" strokeWidth="2" />
      <circle cx="161" cy="120" r="2.4" fill="#7C3AED" />
      <circle cx="161" cy="130" r="2.4" fill="#C4B5FD" />
      <line x1="170" y1="118" x2="178" y2="118" stroke="#C4B5FD" strokeWidth="2" />
      <line x1="170" y1="128" x2="178" y2="128" stroke="#C4B5FD" strokeWidth="2" />

      <path d="M110 46 L146 60 V96 C146 126 130 148 110 158 C90 148 74 126 74 96 V60 Z" fill="#FFFFFF" stroke="#7C3AED" strokeWidth="3" />
      <rect x="98" y="92" width="24" height="20" rx="4" fill="#7C3AED" />
      <path d="M102 92 V84 a8 8 0 0 1 16 0 v8" stroke="#7C3AED" strokeWidth="3" fill="none" />

      <rect x="96" y="168" width="6" height="14" rx="2" fill="#C4B5FD" />
      <rect x="107" y="162" width="6" height="20" rx="2" fill="#A78BFA" />
      <rect x="118" y="172" width="6" height="10" rx="2" fill="#DDD0FB" />

      <path d="M150 60 a20 20 0 0 1 0 -12" stroke="#A78BFA" strokeWidth="2" fill="none" strokeLinecap="round" />
      <path d="M155 62 a28 28 0 0 1 0 -16" stroke="#C4B5FD" strokeWidth="1.5" fill="none" strokeLinecap="round" />

      <circle cx="52" cy="70" r="3" fill="#A855F7" opacity="0.6" />
      <circle cx="176" cy="72" r="2.4" fill="#7C3AED" opacity="0.5" />
      <circle cx="60" cy="160" r="2.4" fill="#C4B5FD" />
      <circle cx="164" cy="164" r="3" fill="#A855F7" opacity="0.5" />
    </svg>
  );
}

export default function AuthScreen({ mode = "login", resetMode = false, forcePassword = false }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { user, setUser } = useAuth();
  const [authMode, setAuthMode] = useState(mode);
  const [authError, setAuthError] = useState("");
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [authForm, setAuthForm] = useState({ email: "", password: "", organization: "" });
  const [resetEmail, setResetEmail] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [resetNewPassword, setResetNewPassword] = useState("");
  const [resetStatus, setResetStatus] = useState("");
  const [resetModeEnabled, setResetModeEnabled] = useState(resetMode);
  const [forcePasswordMode, setForcePasswordMode] = useState(forcePassword);
  const [forcePasswordForm, setForcePasswordForm] = useState({
    email: "",
    current_password: "",
    new_password: "",
  });
  const [inviteToken, setInviteToken] = useState("");
  const [inviteInfo, setInviteInfo] = useState(null);
  const [inviteAcceptStatus, setInviteAcceptStatus] = useState("");
  const [showInviteField, setShowInviteField] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [platformBranding, setPlatformBranding] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function loadPlatformBranding() {
      try {
        const response = await fetch(`${API_BASE}/platform/branding`);
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (!cancelled) {
          setPlatformBranding(data);
        }
      } catch {
        // El login simplemente usa la marca SAVIA por defecto si esto falla.
      }
    }
    loadPlatformBranding();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!user) {
      return;
    }
    if (user.profile_completed === false) {
      navigate("/profile", { replace: true });
      return;
    }
    navigate("/dashboard", { replace: true });
  }, [user, navigate]);

  useEffect(() => {
    setAuthMode(mode);
    setResetModeEnabled(resetMode);
    setForcePasswordMode(forcePassword);
  }, [mode, resetMode, forcePassword]);

  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const invite = params.get("invite");
    if (invite) {
      setInviteToken(invite);
    }
  }, [location.search]);

  useEffect(() => {
    if (inviteToken) {
      setShowInviteField(true);
    }
  }, [inviteToken]);

  useEffect(() => {
    let cancelled = false;

    async function loadInviteInfo() {
      if (!inviteToken) {
        setInviteInfo(null);
        return;
      }
      try {
        const response = await authFetch(`${API_BASE}/invites/${inviteToken}`);
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (!cancelled) {
          setInviteInfo(data);
        }
      } catch {
        if (!cancelled) {
          setInviteInfo(null);
        }
      }
    }

    loadInviteInfo();
    return () => {
      cancelled = true;
    };
  }, [inviteToken]);

  async function handleAuthSubmit(event) {
    event.preventDefault();
    if (authSubmitting) {
      return;
    }
    setAuthError("");
    setAuthSubmitting(true);
    const endpoint = authMode === "register" ? "/auth/register" : "/auth/login";
    const payload =
      authMode === "register"
        ? authForm
        : { email: authForm.email, password: authForm.password };
    try {
      const response = await authFetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        if (errorPayload?.detail?.code === "password_expired") {
          setForcePasswordMode(true);
          setForcePasswordForm((prev) => ({
            ...prev,
            email: authForm.email,
            current_password: "",
            new_password: "",
          }));
          setAuthError(errorPayload?.detail?.message || "Debe actualizar su contraseña");
          return;
        }
        throw new Error(errorPayload.detail || "Autenticación fallida");
      }
      const data = await response.json();
      setUser(data.user || null);
      if (authMode === "login" && inviteToken) {
        try {
          const inviteResponse = await authFetch(`${API_BASE}/invites/${inviteToken}/accept`, {
            method: "POST",
            body: JSON.stringify({ email: authForm.email, password: authForm.password }),
          });
          if (inviteResponse.ok) {
            setInviteAcceptStatus("Invitación aceptada");
            setInviteToken("");
          } else {
            const invitePayload = await inviteResponse.json().catch(() => ({}));
            setInviteAcceptStatus(invitePayload.detail || "No se pudo aceptar la invitación");
          }
        } catch (inviteError) {
          setInviteAcceptStatus(inviteError.message || "No se pudo aceptar la invitación");
        }
      }
    } catch (err) {
      setAuthError(err.message || "Autenticación fallida");
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function handleForcePasswordChange(event) {
    event.preventDefault();
    setAuthError("");
    try {
      const response = await authFetch(`${API_BASE}/auth/rotate-password`, {
        method: "POST",
        body: JSON.stringify(forcePasswordForm),
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "No se pudo actualizar la contraseña");
      }
      const data = await response.json();
      setUser(data.user || null);
      setForcePasswordMode(false);
    } catch (err) {
      setAuthError(err.message || "No se pudo actualizar la contraseña");
    }
  }

  async function handleForgotPassword(event) {
    event.preventDefault();
    setResetStatus("");
    if (!resetEmail) {
      return;
    }
    try {
      const response = await authFetch(`${API_BASE}/auth/forgot-password`, {
        method: "POST",
        body: JSON.stringify({ email: resetEmail }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "No se pudo generar el token");
      }
      setResetStatus(data.message || "Revisa tu correo para el token de recuperación");
    } catch (err) {
      setResetStatus(err.message || "No se pudo generar el token");
    }
  }

  async function handleResetPassword(event) {
    event.preventDefault();
    setResetStatus("");
    if (!resetToken || !resetNewPassword) {
      return;
    }
    try {
      const response = await authFetch(`${API_BASE}/auth/reset-password`, {
        method: "POST",
        body: JSON.stringify({ token: resetToken, new_password: resetNewPassword }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "No se pudo restablecer la contraseña");
      }
      setUser(data.user || null);
      setResetModeEnabled(false);
      setResetToken("");
      setResetNewPassword("");
      setResetStatus("Contraseña restablecida");
    } catch (err) {
      setResetStatus(err.message || "No se pudo restablecer la contraseña");
    }
  }

  const showResetForms = useMemo(() => resetModeEnabled, [resetModeEnabled]);

  const authTitle = forcePasswordMode
    ? "Actualiza tu contraseña"
    : showResetForms
      ? "Recuperación de acceso"
      : authMode === "register"
        ? "Crear cuenta"
        : "Iniciar sesión";

  const authSubtitle = forcePasswordMode
    ? "Ingresa tu contraseña actual y define una nueva para continuar."
    : showResetForms
      ? "Genera un token de recuperación con tu correo registrado."
      : authMode === "register"
        ? "Crea tu cuenta para comenzar a gestionar tus proyectos."
        : "Usa tu cuenta corporativa o tus credenciales asignadas.";

  return (
    <section className="auth savia-login">
      <div className="savia-shell">
        <div className="savia-form-side">
          <SaviaBrand logoDataUrl={platformBranding?.logo_data_url || ""} name={platformBranding?.brand_name || ""} />

          <header className="savia-form-head">
            <h2 className="savia-sr-title">{authTitle}</h2>
            <p>{authSubtitle}</p>
          </header>

          {inviteToken && (
            <div className="invite-banner">
              <strong>Invitación detectada.</strong>{" "}
              {inviteInfo
                ? `Cliente ${inviteInfo.organization_id} · Rol ${inviteInfo.role}`
                : "Inicia sesión para aceptar la invitación."}
            </div>
          )}

          {forcePasswordMode ? (
            <form onSubmit={handleForcePasswordChange} className="force-password">
              <input className="form-input" type="email" value={forcePasswordForm.email} readOnly />
              <input
                className="form-input"
                type="password"
                placeholder="Contraseña actual"
                value={forcePasswordForm.current_password}
                onChange={(event) =>
                  setForcePasswordForm((prev) => ({
                    ...prev,
                    current_password: event.target.value,
                  }))
                }
                required
              />
              <input
                className="form-input"
                type="password"
                placeholder="Nueva contraseña"
                value={forcePasswordForm.new_password}
                onChange={(event) =>
                  setForcePasswordForm((prev) => ({
                    ...prev,
                    new_password: event.target.value,
                  }))
                }
                required
              />
              <button className="btn btn-primary" type="submit">Actualizar contraseña</button>
            </form>
          ) : showResetForms ? (
            <form onSubmit={handleForgotPassword} className="force-password">
              <input
                className="form-input"
                type="email"
                placeholder="Correo"
                value={resetEmail}
                onChange={(event) => setResetEmail(event.target.value)}
                required
              />
              <button className="btn btn-primary" type="submit">Generar token</button>
              {resetStatus ? <p className="status">{resetStatus}</p> : null}
            </form>
          ) : (
            <>
              <form onSubmit={handleAuthSubmit} className="savia-form">
                <label className="savia-field">
                  <span className="savia-field-icon">
                    <MailIcon />
                  </span>
                  <input
                    type="email"
                    placeholder="tu@empresa.com"
                    value={authForm.email}
                    onChange={(event) =>
                      setAuthForm({ ...authForm, email: event.target.value })
                    }
                    required
                  />
                </label>

                <label className="savia-field">
                  <span className="savia-field-icon">
                    <LockIcon />
                  </span>
                  <input
                    type={showPassword ? "text" : "password"}
                    placeholder="Contraseña"
                    value={authForm.password}
                    onChange={(event) =>
                      setAuthForm({ ...authForm, password: event.target.value })
                    }
                    required
                  />
                  <button
                    type="button"
                    className="savia-field-toggle"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? "Ocultar contraseña" : "Mostrar contraseña"}
                  >
                    <EyeIcon hidden={showPassword} />
                  </button>
                </label>

                {authMode === "register" && (
                  <label className="savia-field">
                    <span className="savia-field-icon">
                      <BuildingIcon />
                    </span>
                    <input
                      type="text"
                      placeholder="Cliente / organización"
                      value={authForm.organization}
                      onChange={(event) =>
                        setAuthForm({ ...authForm, organization: event.target.value })
                      }
                      required
                    />
                  </label>
                )}

                {authMode === "login" && (
                  <div className="savia-form-row">
                    <label className="savia-checkbox">
                      <input
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(event) => setRememberMe(event.target.checked)}
                      />
                      <span>Recordarme</span>
                    </label>
                    <button
                      type="button"
                      className="savia-link"
                      onClick={() => {
                        setResetModeEnabled(true);
                        setResetEmail(authForm.email);
                        setResetStatus("");
                      }}
                    >
                      ¿Olvidaste tu contraseña?
                    </button>
                  </div>
                )}

                <button className="savia-submit" type="submit" disabled={authSubmitting}>
                  {authSubmitting
                    ? "Validando..."
                    : authMode === "register"
                      ? "Registrarse"
                      : "Ingresar"}
                </button>
              </form>

              <p className="savia-switch">
                {authMode === "login" ? (
                  <>
                    ¿No tienes una cuenta?{" "}
                    <button type="button" className="savia-link" onClick={() => setAuthMode("register")}>
                      Regístrate
                    </button>
                  </>
                ) : (
                  <>
                    ¿Ya tienes una cuenta?{" "}
                    <button type="button" className="savia-link" onClick={() => setAuthMode("login")}>
                      Inicia sesión
                    </button>
                  </>
                )}
              </p>

              {authMode === "login" && (
                <div className="savia-invite">
                  <button
                    type="button"
                    className="savia-link savia-link-muted"
                    onClick={() => setShowInviteField((prev) => !prev)}
                  >
                    ¿Te invitaron a una organización?
                  </button>
                  {showInviteField ? (
                    <input
                      className="form-input"
                      type="text"
                      placeholder="Token de invitación"
                      value={inviteToken}
                      onChange={(event) => setInviteToken(event.target.value)}
                    />
                  ) : null}
                  {inviteAcceptStatus && <p className="status">{inviteAcceptStatus}</p>}
                </div>
              )}
            </>
          )}

          {showResetForms ? (
            <form onSubmit={handleResetPassword} className="force-password">
              <input
                className="form-input"
                type="text"
                placeholder="Token de recuperación"
                value={resetToken}
                onChange={(event) => setResetToken(event.target.value)}
                required
              />
              <input
                className="form-input"
                type="password"
                placeholder="Nueva contraseña"
                value={resetNewPassword}
                onChange={(event) => setResetNewPassword(event.target.value)}
                required
              />
              <button className="btn btn-primary" type="submit">Restablecer</button>
              <button
                type="button"
                className="link-button"
                onClick={() => {
                  setResetModeEnabled(false);
                  setResetToken("");
                  setResetNewPassword("");
                  setResetStatus("");
                }}
              >
                Volver
              </button>
              {resetStatus ? <p className="status">{resetStatus}</p> : null}
            </form>
          ) : null}

          {authError && <p className="status savia-status-error">{authError}</p>}
        </div>

        <aside className="savia-visual-side" aria-label="Información de la plataforma">
          <div className="savia-illustration">
            <SaviaIllustration />
          </div>
          <h1 className="savia-visual-title">
            {platformBranding?.side_title || (
              <>
                Mantén tu <span>infraestructura segura</span>
              </>
            )}
          </h1>
          <p className="savia-visual-copy">
            {platformBranding?.side_copy ||
              "Servicios de NG SOC, Detección de vulnerabilidades, Inteligencia de amenazas y protección de marca, aseguramiento mediante guías de hardening."}
          </p>
          <div className="savia-visual-footer">
            <span>{platformBranding?.footer_primary || "@wexler-sec"}</span>
            <span className="savia-dot" aria-hidden="true">•</span>
            <span>{platformBranding?.footer_secondary || "github.com/wexler"}</span>
          </div>
        </aside>
      </div>
    </section>
  );
}
