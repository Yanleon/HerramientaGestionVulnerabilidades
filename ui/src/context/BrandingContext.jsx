import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useAuth } from "./AuthContext";
import { useProject } from "./ProjectContext";
import { API_BASE, authFetch } from "../utils/api";

const BrandingContext = createContext(null);

const DEFAULT_TITLE = "CYWEX Gestion de Vulnerabilidades";
const DEFAULT_DESCRIPTION = "Plataforma de gestión de vulnerabilidades para equipos de ciberseguridad.";

function emptyBranding() {
  return {
    org_id: null,
    organization_name: "",
    brand_name: "",
    description: "",
    website_url: "",
    support_email: "",
    accent_color: "",
    logo_data_url: null,
    favicon_data_url: null,
    updated_at: null,
  };
}

function getOrCreateDescriptionMeta() {
  let meta = document.querySelector('meta[name="description"]');
  if (!meta) {
    meta = document.createElement("meta");
    meta.setAttribute("name", "description");
    document.head.appendChild(meta);
  }
  return meta;
}

function getFaviconLink() {
  return document.getElementById("app-favicon") || document.querySelector('link[rel="icon"]');
}

function applyBrandingToDocument(branding, fallbackName = "") {
  const displayName = branding?.brand_name || fallbackName || "";
  document.title = displayName ? `${displayName} | CYWEX` : DEFAULT_TITLE;

  const descriptionMeta = getOrCreateDescriptionMeta();
  descriptionMeta.setAttribute("content", branding?.description || DEFAULT_DESCRIPTION);

  const root = document.documentElement;
  if (branding?.accent_color) {
    root.style.setProperty("--brand-accent", branding.accent_color);
  } else {
    root.style.removeProperty("--brand-accent");
  }

  const existingFavicon = getFaviconLink();
  if (branding?.favicon_data_url) {
    const favicon = existingFavicon || document.createElement("link");
    favicon.id = "app-favicon";
    favicon.setAttribute("rel", "icon");
    favicon.setAttribute("href", branding.favicon_data_url);
    if (!existingFavicon) {
      document.head.appendChild(favicon);
    }
  } else if (existingFavicon && existingFavicon.id === "app-favicon") {
    existingFavicon.remove();
  }
}

export function BrandingProvider({ children }) {
  const { user } = useAuth();
  const { orgId, orgs } = useProject();
  const [branding, setBranding] = useState(() => emptyBranding());
  const [loadingBranding, setLoadingBranding] = useState(false);

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name || "",
    [orgId, orgs]
  );

  const refreshBranding = useCallback(async () => {
    if (!user || !orgId) {
      setBranding(emptyBranding());
      setLoadingBranding(false);
      return null;
    }

    setLoadingBranding(true);
    try {
      const response = await authFetch(`${API_BASE}/orgs/${orgId}/branding`);
      if (!response.ok) {
        throw new Error("No se pudo cargar el diseño del cliente");
      }
      const data = await response.json();
      setBranding(data || emptyBranding());
      return data;
    } catch (error) {
      console.error(error);
      setBranding(emptyBranding());
      return null;
    } finally {
      setLoadingBranding(false);
    }
  }, [orgId, user]);

  useEffect(() => {
    refreshBranding();
  }, [refreshBranding]);

  useEffect(() => {
    applyBrandingToDocument(branding, selectedOrgName);
  }, [branding, selectedOrgName]);

  const value = useMemo(
    () => ({ branding, setBranding, loadingBranding, refreshBranding }),
    [branding, loadingBranding, refreshBranding]
  );

  return <BrandingContext.Provider value={value}>{children}</BrandingContext.Provider>;
}

export function useBranding() {
  const ctx = useContext(BrandingContext);
  if (!ctx) {
    throw new Error("useBranding must be used within BrandingProvider");
  }
  return ctx;
}
