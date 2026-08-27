import { useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SaviaBrand } from "../components/common/SaviaBrand";
import { useAuth } from "../context/AuthContext";
import { useBranding } from "../context/BrandingContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch } from "../utils/api";
import "../Design.css";

const DEFAULT_ACCENT_COLOR = "#06b6d4";

function emptyForm() {
  return {
    brandName: "",
    description: "",
    websiteUrl: "",
    supportEmail: "",
    accentColor: "",
    logoDataUrl: "",
    faviconDataUrl: "",
  };
}

function emptyPlatformForm() {
  return {
    brandName: "",
    logoDataUrl: "",
    sideTitle: "",
    sideCopy: "",
    footerPrimary: "",
    footerSecondary: "",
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

function formatUpdatedAt(value) {
  if (!value) {
    return "Nunca";
  }
  return new Date(value).toLocaleString("es-CO");
}

export default function DesignPage() {
  const { user } = useAuth();
  const { orgId, orgs, currentRole } = useProject();
  const { branding, setBranding, refreshBranding, loadingBranding } = useBranding();
  const [form, setForm] = useState(emptyForm());
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [platformForm, setPlatformForm] = useState(emptyPlatformForm());
  const [platformUpdatedAt, setPlatformUpdatedAt] = useState(null);
  const [platformLoading, setPlatformLoading] = useState(false);
  const [platformSaving, setPlatformSaving] = useState(false);
  const [platformResetting, setPlatformResetting] = useState(false);
  const [platformError, setPlatformError] = useState("");
  const [platformSuccess, setPlatformSuccess] = useState("");

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name || "",
    [orgId, orgs]
  );

  useEffect(() => {
    setForm({
      brandName: branding?.brand_name || "",
      description: branding?.description || "",
      websiteUrl: branding?.website_url || "",
      supportEmail: branding?.support_email || "",
      accentColor: branding?.accent_color || "",
      logoDataUrl: branding?.logo_data_url || "",
      faviconDataUrl: branding?.favicon_data_url || "",
    });
  }, [branding]);

  const loadPlatformBranding = useMemo(
    () => async () => {
      if (!user?.is_superadmin) {
        return;
      }
      setPlatformLoading(true);
      try {
        const response = await authFetch(`${API_BASE}/platform/branding`);
        if (!response.ok) {
          throw new Error("No se pudo cargar la marca del login");
        }
        const data = await response.json();
        setPlatformForm({
          brandName: data.brand_name || "",
          logoDataUrl: data.logo_data_url || "",
          sideTitle: data.side_title || "",
          sideCopy: data.side_copy || "",
          footerPrimary: data.footer_primary || "",
          footerSecondary: data.footer_secondary || "",
        });
        setPlatformUpdatedAt(data.updated_at || null);
      } catch (err) {
        setPlatformError(err.message || "No se pudo cargar la marca del login");
      } finally {
        setPlatformLoading(false);
      }
    },
    [user?.is_superadmin]
  );

  useEffect(() => {
    loadPlatformBranding();
  }, [loadPlatformBranding]);

  async function handlePlatformImageChange(file) {
    if (!file) {
      return;
    }
    if (!file.type.startsWith("image/")) {
      setPlatformError("Solo se permiten archivos de imagen");
      return;
    }
    if (file.size > 1024 * 1024) {
      setPlatformError(`El archivo ${file.name} excede el tamaño permitido`);
      return;
    }
    try {
      const dataUrl = await fileToDataUrl(file);
      setPlatformForm((prev) => ({ ...prev, logoDataUrl: dataUrl }));
      setPlatformError("");
    } catch (err) {
      setPlatformError(err.message || "No se pudo cargar la imagen");
    }
  }

  async function handleSavePlatformBranding(event) {
    event.preventDefault();
    setPlatformSaving(true);
    setPlatformError("");
    setPlatformSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/platform/branding`, {
        method: "PUT",
        body: JSON.stringify({
          brand_name: platformForm.brandName,
          logo_data_url: platformForm.logoDataUrl,
          side_title: platformForm.sideTitle,
          side_copy: platformForm.sideCopy,
          footer_primary: platformForm.footerPrimary,
          footer_secondary: platformForm.footerSecondary,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo guardar la marca del login");
      }
      const data = await response.json();
      setPlatformUpdatedAt(data.updated_at || null);
      setPlatformSuccess("Marca del login guardada correctamente.");
    } catch (err) {
      setPlatformError(err.message || "No se pudo guardar la marca del login");
    } finally {
      setPlatformSaving(false);
    }
  }

  async function handleResetPlatformBranding() {
    if (!window.confirm("Esto restablecerá el nombre, logo y texto lateral del login a los valores por defecto de SAVIA. ¿Continuar?")) {
      return;
    }
    setPlatformResetting(true);
    setPlatformError("");
    setPlatformSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/platform/branding`, { method: "DELETE" });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo restablecer la marca del login");
      }
      const data = await response.json();
      setPlatformForm(emptyPlatformForm());
      setPlatformUpdatedAt(data.updated_at || null);
      setPlatformSuccess("Marca del login restablecida a los valores por defecto.");
    } catch (err) {
      setPlatformError(err.message || "No se pudo restablecer la marca del login");
    } finally {
      setPlatformResetting(false);
    }
  }

  const previewName = form.brandName.trim() || selectedOrgName || "Cliente";
  const previewAccent = form.accentColor || DEFAULT_ACCENT_COLOR;

  if (currentRole === "analyst") {
    return (
      <EmptyState
        icon="error"
        title="Acceso restringido"
        description="El rol Analista no tiene acceso a la configuración de diseño."
      />
    );
  }

  async function handleImageChange(field, file, maxBytes) {
    if (!file) {
      return;
    }
    if (!file.type.startsWith("image/")) {
      setError("Solo se permiten archivos de imagen");
      return;
    }
    if (file.size > maxBytes) {
      setError(`El archivo ${file.name} excede el tamaño permitido`);
      return;
    }
    try {
      const dataUrl = await fileToDataUrl(file);
      setForm((prev) => ({ ...prev, [field]: dataUrl }));
      setError("");
    } catch (err) {
      setError(err.message || "No se pudo cargar la imagen");
    }
  }

  async function handleSave(event) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/branding`, {
        method: "PUT",
        body: JSON.stringify({
          brand_name: form.brandName,
          description: form.description,
          website_url: form.websiteUrl,
          support_email: form.supportEmail,
          accent_color: form.accentColor,
          logo_data_url: form.logoDataUrl,
          favicon_data_url: form.faviconDataUrl,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo guardar el diseño del cliente");
      }
      const data = await response.json();
      setBranding(data);
      setSuccess("Diseño guardado correctamente.");
    } catch (err) {
      setError(err.message || "No se pudo guardar el diseño del cliente");
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    if (!orgId) {
      return;
    }
    if (!window.confirm("Esto restablecerá el diseño visual del cliente seleccionado. ¿Continuar?")) {
      return;
    }
    setResetting(true);
    setError("");
    setSuccess("");
    try {
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/branding`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo restablecer el diseño del cliente");
      }
      const data = await response.json();
      setBranding(data);
      setSuccess("Diseño restablecido a valores por defecto.");
    } catch (err) {
      setError(err.message || "No se pudo restablecer el diseño del cliente");
    } finally {
      setResetting(false);
    }
  }

  if (!orgId && !user?.is_superadmin) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un cliente"
        description="Elige un cliente en el panel lateral para personalizar su identidad visual."
      />
    );
  }

  return (
    <section className="design-section">
      <div className="design-header">
        <div>
          <h2 className="design-title">Diseño</h2>
          <p className="design-subtitle">
            Personaliza la identidad visual del cliente seleccionado con nombre visual, logo, favicon, color y datos de marca.
          </p>
        </div>
        <div className="design-header-actions">
          <button className="btn btn-ghost" type="button" onClick={refreshBranding} disabled={loadingBranding}>
            Recargar
          </button>
          <button className="btn btn-danger" type="button" onClick={handleReset} disabled={resetting || saving}>
            Restablecer
          </button>
        </div>
      </div>

      {error && <div className="design-banner design-banner--error">{error}</div>}
      {success && <div className="design-banner design-banner--success">{success}</div>}

      {!orgId ? (
        <EmptyState
          icon="default"
          title="Selecciona un cliente"
          description="Elige un cliente en el panel lateral para personalizar su identidad visual."
        />
      ) : (
      <div className="design-grid">
        <article className="card design-card design-preview-card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Preview</h3>
              <p className="card-subtitle">Así se verá el branding dentro de la plataforma.</p>
            </div>
          </div>

          <div className="design-preview-shell">
            <div className="design-preview-topbar">
              <div className="design-preview-brand" style={{ color: previewAccent }}>
                {form.logoDataUrl ? (
                  <img className="design-preview-logo" src={form.logoDataUrl} alt={previewName} />
                ) : (
                  <div className="design-preview-logo-fallback" style={{ borderColor: previewAccent }}>🔒</div>
                )}
                <div>
                  <strong>{previewName}</strong>
                  <p>{form.description || "Descripción breve del cliente o de la empresa."}</p>
                </div>
              </div>
              <div className="design-preview-favicon-wrap">
                <span>Favicon</span>
                {form.faviconDataUrl ? (
                  <img className="design-preview-favicon" src={form.faviconDataUrl} alt="favicon" />
                ) : (
                  <div className="design-preview-favicon design-preview-favicon--empty" />
                )}
              </div>
            </div>

            <div className="design-preview-body">
              <div className="design-preview-meta">
                <span className="design-preview-tag" style={{ borderColor: previewAccent, color: previewAccent }}>
                  {form.accentColor || DEFAULT_ACCENT_COLOR}
                </span>
                <span>{form.websiteUrl || "Sin sitio web"}</span>
                <span>{form.supportEmail || "Sin correo de soporte"}</span>
              </div>
              <p className="design-preview-note">Última actualización: {formatUpdatedAt(branding?.updated_at)}</p>
            </div>
          </div>
        </article>

        <article className="card design-card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Ajustes visuales</h3>
              <p className="card-subtitle">Se aplican al cliente `{selectedOrgName}` seleccionado actualmente.</p>
            </div>
          </div>

          <form className="design-form" onSubmit={handleSave}>
            <div className="design-form-grid">
              <div className="form-group">
                <label className="form-label">Nombre visual</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder={selectedOrgName || "Nombre de marca"}
                  value={form.brandName}
                  onChange={(event) => setForm((prev) => ({ ...prev, brandName: event.target.value }))}
                />
                <span className="form-hint">Si lo dejas vacío, se usa el nombre oficial del cliente.</span>
              </div>

              <div className="form-group">
                <label className="form-label">Color acento</label>
                <div className="design-color-row">
                  <input
                    className="design-color-picker"
                    type="color"
                    value={form.accentColor || DEFAULT_ACCENT_COLOR}
                    onChange={(event) => setForm((prev) => ({ ...prev, accentColor: event.target.value }))}
                  />
                  <input
                    className="form-input"
                    type="text"
                    placeholder="#06b6d4"
                    value={form.accentColor}
                    onChange={(event) => setForm((prev) => ({ ...prev, accentColor: event.target.value }))}
                  />
                </div>
              </div>

              <div className="form-group design-form-grid-full">
                <label className="form-label">Descripción</label>
                <textarea
                  className="form-textarea"
                  placeholder="Describe la empresa, unidad o propósito del cliente dentro de la plataforma"
                  value={form.description}
                  onChange={(event) => setForm((prev) => ({ ...prev, description: event.target.value }))}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Sitio web</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="https://empresa.com"
                  value={form.websiteUrl}
                  onChange={(event) => setForm((prev) => ({ ...prev, websiteUrl: event.target.value }))}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Correo de soporte</label>
                <input
                  className="form-input"
                  type="email"
                  placeholder="soporte@empresa.com"
                  value={form.supportEmail}
                  onChange={(event) => setForm((prev) => ({ ...prev, supportEmail: event.target.value }))}
                />
              </div>
            </div>

            <div className="design-assets-grid">
              <div className="design-upload-card">
                <div className="design-upload-header">
                  <div>
                    <strong>Logo</strong>
                    <p>PNG, JPG, WebP, GIF o SVG. Máximo 1 MB.</p>
                  </div>
                  <button
                    className="btn btn-ghost btn-sm"
                    type="button"
                    onClick={() => setForm((prev) => ({ ...prev, logoDataUrl: "" }))}
                  >
                    Limpiar
                  </button>
                </div>
                {form.logoDataUrl ? (
                  <img className="design-upload-preview design-upload-preview--logo" src={form.logoDataUrl} alt="Logo" />
                ) : (
                  <div className="design-upload-empty">Sin logo cargado</div>
                )}
                <label className="btn btn-secondary design-upload-btn">
                  Subir logo
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                    hidden
                    onChange={(event) => handleImageChange("logoDataUrl", event.target.files?.[0], 1024 * 1024)}
                  />
                </label>
              </div>

              <div className="design-upload-card">
                <div className="design-upload-header">
                  <div>
                    <strong>Favicon</strong>
                    <p>PNG, JPG, ICO o SVG. Máximo 256 KB.</p>
                  </div>
                  <button
                    className="btn btn-ghost btn-sm"
                    type="button"
                    onClick={() => setForm((prev) => ({ ...prev, faviconDataUrl: "" }))}
                  >
                    Limpiar
                  </button>
                </div>
                {form.faviconDataUrl ? (
                  <img className="design-upload-preview design-upload-preview--favicon" src={form.faviconDataUrl} alt="Favicon" />
                ) : (
                  <div className="design-upload-empty">Sin favicon cargado</div>
                )}
                <label className="btn btn-secondary design-upload-btn">
                  Subir favicon
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/svg+xml,image/x-icon,image/vnd.microsoft.icon"
                    hidden
                    onChange={(event) => handleImageChange("faviconDataUrl", event.target.files?.[0], 256 * 1024)}
                  />
                </label>
              </div>
            </div>

            <div className="design-actions">
              <button className={`btn btn-primary ${saving ? "btn-loading" : ""}`} type="submit" disabled={saving || resetting}>
                Guardar diseño
              </button>
              <button className="btn btn-secondary" type="button" onClick={refreshBranding} disabled={saving || resetting}>
                Volver a cargar
              </button>
            </div>
          </form>
        </article>
      </div>
      )}

      {user?.is_superadmin && (
        <div className="design-grid">
          <article className="card design-card design-preview-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Preview del login</h3>
                <p className="card-subtitle">Así se verá la marca en la pantalla de inicio de sesión.</p>
              </div>
            </div>

            <div className="design-preview-shell savia-login-preview">
              <SaviaBrand logoDataUrl={platformForm.logoDataUrl} name={platformForm.brandName} />
              <h4 className="design-preview-login-title">
                {platformForm.sideTitle || "Mantén tu infraestructura segura"}
              </h4>
              <p className="design-preview-note">
                {platformForm.sideCopy ||
                  "Servicios de NG SOC, Detección de vulnerabilidades, Inteligencia de amenazas y protección de marca, aseguramiento mediante guías de hardening."}
              </p>
              <p className="design-preview-note">
                {platformForm.footerPrimary || "@wexler-sec"} · {platformForm.footerSecondary || "github.com/wexler"}
              </p>
              <p className="design-preview-note">Última actualización: {formatUpdatedAt(platformUpdatedAt)}</p>
            </div>
          </article>

          <article className="card design-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Marca del inicio de sesión</h3>
                <p className="card-subtitle">
                  Aplica a la pantalla de login de <strong>toda la plataforma</strong>, antes de elegir un cliente. Solo superadmin puede editarla.
                </p>
              </div>
              <button className="btn btn-danger" type="button" onClick={handleResetPlatformBranding} disabled={platformResetting || platformSaving}>
                Restablecer
              </button>
            </div>

            {platformError && <div className="design-banner design-banner--error">{platformError}</div>}
            {platformSuccess && <div className="design-banner design-banner--success">{platformSuccess}</div>}

            <form className="design-form" onSubmit={handleSavePlatformBranding}>
              <div className="design-form-grid">
                <div className="form-group">
                  <label className="form-label">Nombre de marca</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="SAVIA"
                    value={platformForm.brandName}
                    onChange={(event) => setPlatformForm((prev) => ({ ...prev, brandName: event.target.value }))}
                  />
                  <span className="form-hint">Si lo dejas vacío, se usa el nombre y logo de SAVIA por defecto.</span>
                </div>

                <div className="form-group design-form-grid-full">
                  <label className="form-label">Título lateral</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Mantén tu infraestructura segura"
                    value={platformForm.sideTitle}
                    onChange={(event) => setPlatformForm((prev) => ({ ...prev, sideTitle: event.target.value }))}
                  />
                </div>

                <div className="form-group design-form-grid-full">
                  <label className="form-label">Texto lateral</label>
                  <textarea
                    className="form-textarea"
                    placeholder="Describe brevemente la plataforma para quien va a iniciar sesión"
                    value={platformForm.sideCopy}
                    onChange={(event) => setPlatformForm((prev) => ({ ...prev, sideCopy: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Pie de página · primario</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="@wexler-sec"
                    value={platformForm.footerPrimary}
                    onChange={(event) => setPlatformForm((prev) => ({ ...prev, footerPrimary: event.target.value }))}
                  />
                </div>

                <div className="form-group">
                  <label className="form-label">Pie de página · secundario</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="github.com/wexler"
                    value={platformForm.footerSecondary}
                    onChange={(event) => setPlatformForm((prev) => ({ ...prev, footerSecondary: event.target.value }))}
                  />
                </div>
              </div>

              <div className="design-assets-grid">
                <div className="design-upload-card">
                  <div className="design-upload-header">
                    <div>
                      <strong>Logo</strong>
                      <p>PNG, JPG, WebP, GIF o SVG. Máximo 1 MB.</p>
                    </div>
                    <button
                      className="btn btn-ghost btn-sm"
                      type="button"
                      onClick={() => setPlatformForm((prev) => ({ ...prev, logoDataUrl: "" }))}
                    >
                      Limpiar
                    </button>
                  </div>
                  {platformForm.logoDataUrl ? (
                    <img className="design-upload-preview design-upload-preview--logo" src={platformForm.logoDataUrl} alt="Logo" />
                  ) : (
                    <div className="design-upload-empty">Sin logo cargado</div>
                  )}
                  <label className="btn btn-secondary design-upload-btn">
                    Subir logo
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
                      hidden
                      onChange={(event) => handlePlatformImageChange(event.target.files?.[0])}
                    />
                  </label>
                </div>
              </div>

              <div className="design-actions">
                <button className={`btn btn-primary ${platformSaving ? "btn-loading" : ""}`} type="submit" disabled={platformSaving || platformResetting}>
                  Guardar marca del login
                </button>
                <button className="btn btn-secondary" type="button" onClick={loadPlatformBranding} disabled={platformSaving || platformResetting || platformLoading}>
                  Volver a cargar
                </button>
              </div>
            </form>
          </article>
        </div>
      )}
    </section>
  );
}
