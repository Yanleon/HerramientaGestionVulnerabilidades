import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { AssetsTableSkeleton } from "../components/assets/AssetsTableSkeleton";
import { useKeyboardShortcut } from "../hooks/useKeyboardShortcut";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated, unwrapItems } from "../utils/api";
import {
  EMPTY_ASSET_FORM,
  assetTypeLabels,
  envLabels,
  roleOptions,
  severityLabels,
} from "../utils/constants";
import { criticalityToBadge } from "../utils/formatters";
import "../Assets.css";

const TENABLE_TAG = "tenable";
const TENABLE_UUID_PREFIX = "tenable_uuid:";
const TENABLE_WAS_TAG = "tenable_was";
const TENABLE_WAS_ID_PREFIX = "tenable_was_id:";
const UUID_LIKE_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ASSET_VIEW_OPTIONS = [
  { value: "all", label: "Todos", description: "Vista completa del inventario" },
  { value: "hosts", label: "Hosts", description: "Servidores y endpoints con identidad técnica" },
  { value: "web", label: "Web / APIs", description: "Aplicaciones y superficies HTTP" },
  { value: "manual", label: "Manuales", description: "Repos, contenedores, rangos y cargas manuales" },
];
const ASSET_ORIGIN_OPTIONS = [
  { value: "all", label: "Todos" },
  { value: "tenable_vm", label: "Tenable VM" },
  { value: "tenable_was", label: "Tenable WAS" },
  { value: "manual", label: "Manual" },
];
const ASSET_STATUS_OPTIONS = [
  { value: "all", label: "Todos" },
  { value: "Correlacionado", label: "Correlacionado" },
  { value: "Parcial", label: "Parcial" },
  { value: "Incompleto", label: "Incompleto" },
  { value: "Catalogado", label: "Catalogado" },
  { value: "Básico", label: "Básico" },
];
const ASSET_OWNER_OPTIONS = [
  { value: "all", label: "Todos" },
  { value: "assigned", label: "Con responsable" },
  { value: "unassigned", label: "Sin responsable" },
];

function getRoleLabel(role) {
  return roleOptions.find((option) => option.value === role)?.label || role || "Sin rol";
}

const NON_ACTIONABLE_SEVERITIES = new Set(["info", "none", "unknown", ""]);

function isActionableSeverity(severity) {
  return !NON_ACTIONABLE_SEVERITIES.has((severity || "").trim().toLowerCase());
}

function parseSearchTerms(query) {
  return (query || "")
    .split(/[,;\n]+/)
    .map((term) => term.trim().toLowerCase())
    .filter(Boolean);
}

function getAssetTags(asset) {
  return Array.isArray(asset?.tags) ? asset.tags : [];
}

function isTenableAsset(asset) {
  return getAssetTags(asset).some(
    (tag) => tag === TENABLE_TAG || tag === TENABLE_WAS_TAG || tag.startsWith(TENABLE_UUID_PREFIX) || tag.startsWith(TENABLE_WAS_ID_PREFIX)
  );
}

function isTenableWasAsset(asset) {
  return getAssetTags(asset).some((tag) => tag === TENABLE_WAS_TAG || tag.startsWith(TENABLE_WAS_ID_PREFIX));
}

function getVisibleAssetTags(asset) {
  return getAssetTags(asset).filter(
    (tag) => tag !== TENABLE_TAG && tag !== TENABLE_WAS_TAG && !tag.startsWith(TENABLE_UUID_PREFIX) && !tag.startsWith(TENABLE_WAS_ID_PREFIX)
  );
}

function getTenableIds(asset) {
  return getAssetTags(asset)
    .filter((tag) => tag.startsWith(TENABLE_UUID_PREFIX))
    .map((tag) => tag.replace(TENABLE_UUID_PREFIX, ""));
}

function getAssetSourceLabel(asset) {
  if (isTenableWasAsset(asset)) {
    return "Tenable WAS";
  }
  return isTenableAsset(asset) ? "Tenable VM" : "Manual";
}

function getAssetOriginKey(asset) {
  if (isTenableWasAsset(asset)) {
    return "tenable_was";
  }
  return isTenableAsset(asset) ? "tenable_vm" : "manual";
}

function getAssetDisplayName(asset) {
  const name = (asset?.name || "").trim();
  if (!name) {
    return isTenableAsset(asset) ? "Host sin hostname" : "Activo sin nombre";
  }
  if (isTenableAsset(asset) && UUID_LIKE_PATTERN.test(name)) {
    return "Host sin hostname";
  }
  return name;
}

function isUnresolvedTenableUri(asset) {
  const uri = (asset?.uri || "").trim();
  if (!uri) {
    return false;
  }
  if (UUID_LIKE_PATTERN.test(uri)) {
    return true;
  }
  if (!isTenableAsset(asset)) {
    return false;
  }
  // Legacy synced hosts (before the sync stopped duplicating the hostname into the
  // IP field) end up with the same string in both `name` and `uri` when Tenable
  // never reported a real IP for that host — that duplicate isn't a real IP either.
  const name = (asset?.name || "").trim();
  return Boolean(name) && name.toLowerCase() === uri.toLowerCase();
}

function getAssetUriLabel(asset) {
  const uri = (asset?.uri || "").trim();
  if (!uri) {
    return "Sin IP/URI";
  }
  if (isUnresolvedTenableUri(asset)) {
    return "Sin IP";
  }
  return uri;
}

function hasReadableHostname(asset) {
  const name = (asset?.name || "").trim();
  return Boolean(name) && !UUID_LIKE_PATTERN.test(name);
}

function hasReadableUri(asset) {
  const uri = (asset?.uri || "").trim();
  return Boolean(uri) && !isUnresolvedTenableUri(asset);
}

function getAssetOwnerLabel(asset) {
  return asset?.owner_email || (isTenableAsset(asset) ? "No informado por Tenable" : "Sin responsable");
}

function getAssetEnvironmentLabel(asset) {
  if (asset?.environment) {
    return envLabels[asset.environment] || asset.environment;
  }
  return isTenableAsset(asset) ? "No informado" : "—";
}

function getAssetCriticalityLabel(asset) {
  return asset?.criticality || (isTenableAsset(asset) ? "Sin clasificar" : "—");
}

function getAssetContextTags(asset) {
  const tags = getVisibleAssetTags(asset);
  return isTenableAsset(asset) ? [getAssetSourceLabel(asset), ...tags] : tags;
}

function getAssetTenableDetails(asset) {
  return asset?.tenable_details && typeof asset.tenable_details === "object" ? asset.tenable_details : null;
}

function getAssetOsLabel(asset) {
  const details = getAssetTenableDetails(asset);
  const os = details?.operating_systems;
  return Array.isArray(os) && os.length ? os[0] : null;
}

function getAssetContextChips(asset) {
  const chips = [];
  if (asset?.environment) {
    chips.push(envLabels[asset.environment] || asset.environment);
  }
  if (asset?.criticality) {
    chips.push(`Criticidad ${asset.criticality}`);
  }
  const os = getAssetOsLabel(asset);
  if (os) {
    chips.push(os);
  }
  chips.push(...getVisibleAssetTags(asset));
  return chips;
}

function getAssetOperationalCategory(asset) {
  if (asset?.type === "web_app" || asset?.type === "api" || isTenableWasAsset(asset)) {
    return "web";
  }
  if (asset?.type === "host" || isTenableAsset(asset)) {
    return "hosts";
  }
  return "manual";
}

function getAssetDataStatus(asset) {
  const readableHostname = hasReadableHostname(asset);
  const readableUri = hasReadableUri(asset);
  const hasContext = Boolean(asset?.owner_email || asset?.environment || asset?.criticality || getVisibleAssetTags(asset).length);

  if (isTenableAsset(asset)) {
    if (readableHostname && readableUri) {
      return {
        label: "Correlacionado",
        tone: "good",
        description: "Hostname e IP identificados desde Tenable",
      };
    }
    if (readableUri) {
      return {
        label: "Parcial",
        tone: "warn",
        description: "Tenable reporta IP, pero no hostname confiable",
      };
    }
    if (readableHostname) {
      return {
        label: "Parcial",
        tone: "warn",
        description: "Tenable reporta hostname, pero no IP asociada",
      };
    }
    return {
      label: "Incompleto",
      tone: "bad",
      description: "Tenable no entregó identidad legible para este host",
    };
  }

  if (hasContext) {
    return {
      label: "Catalogado",
      tone: "good",
      description: "Activo manual con metadatos de contexto",
    };
  }

  return {
    label: "Básico",
    tone: "neutral",
    description: "Activo manual con información mínima",
  };
}

export default function AssetsPage() {
  const { user } = useAuth();
  const { orgId, projectId } = useProject();
  const [assets, setAssets] = useState([]);
  const [findings, setFindings] = useState([]);
  const [members, setMembers] = useState([]);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [assetSearch, setAssetSearch] = useState("");
  const [assetTypeFilter, setAssetTypeFilter] = useState("all");
  const [assetOriginFilter, setAssetOriginFilter] = useState("all");
  const [assetStatusFilter, setAssetStatusFilter] = useState("all");
  const [assetOwnerFilter, setAssetOwnerFilter] = useState("all");
  const [assetViewFilter, setAssetViewFilter] = useState("all");
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [showAssetModal, setShowAssetModal] = useState(false);
  const [assetEditTarget, setAssetEditTarget] = useState(null);
  const [assetForm, setAssetForm] = useState({ ...EMPTY_ASSET_FORM });
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [selectedAssetIds, setSelectedAssetIds] = useState(new Set());
  const [deletingAssets, setDeletingAssets] = useState(false);
  const [bulkOwnerEmail, setBulkOwnerEmail] = useState("");
  const [bulkAssigning, setBulkAssigning] = useState(false);
  const [bulkAssignResult, setBulkAssignResult] = useState("");

  const handleRetry = useCallback(() => {
    setError("");
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        if (!cancelled) {
          setAssetsLoading(true);
        }
        if (!user || !projectId) {
          if (!cancelled) {
            setAssets([]);
            setFindings([]);
            setAssetsLoading(false);
          }
          return;
        }
        const [findingsData, assetsData] = await Promise.all([
          fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
        ]);
        if (!cancelled) {
          setFindings(findingsData);
          setAssets(assetsData);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los datos");
        }
      } finally {
        if (!cancelled) {
          setAssetsLoading(false);
        }
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, [projectId, user, reloadToken]);

  useEffect(() => {
    let cancelled = false;

    async function loadMembers() {
      if (!orgId || !user) {
        if (!cancelled) {
          setMembers([]);
        }
        return;
      }
      try {
        const response = await authFetch(`${API_BASE}/orgs/${orgId}/members?limit=200`);
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (!cancelled) {
          setMembers(unwrapItems(data));
        }
      } catch {
        // El selector de responsable simplemente queda vacío si no se pueden cargar los miembros.
      }
    }

    loadMembers();
    return () => {
      cancelled = true;
    };
  }, [orgId, user]);

  useEffect(() => {
    const onEscape = () => {
      setShowAssetModal(false);
      setSelectedAsset(null);
    };
    document.addEventListener("shortcut:escape", onEscape);
    return () => document.removeEventListener("shortcut:escape", onEscape);
  }, []);

  const filteredAssets = useMemo(() => {
    const searchTerms = parseSearchTerms(assetSearch);
    return assets.filter((asset) => {
      if (assetTypeFilter !== "all" && asset.type !== assetTypeFilter) {
        return false;
      }
      if (assetOriginFilter !== "all" && getAssetOriginKey(asset) !== assetOriginFilter) {
        return false;
      }
      if (assetStatusFilter !== "all" && getAssetDataStatus(asset).label !== assetStatusFilter) {
        return false;
      }
      if (assetOwnerFilter !== "all") {
        const hasOwner = Boolean((asset?.owner_email || "").trim());
        if (assetOwnerFilter === "assigned" && !hasOwner) {
          return false;
        }
        if (assetOwnerFilter === "unassigned" && hasOwner) {
          return false;
        }
      }
      if (!searchTerms.length) {
        return true;
      }
      const tags = getVisibleAssetTags(asset);
      const haystack = [
        getAssetDisplayName(asset),
        getAssetUriLabel(asset),
        getAssetOwnerLabel(asset),
        getAssetEnvironmentLabel(asset),
        getAssetCriticalityLabel(asset),
        getAssetSourceLabel(asset),
        asset.type,
        ...tags,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return searchTerms.some((term) => haystack.includes(term));
    });
  }, [assets, assetSearch, assetTypeFilter, assetOriginFilter, assetStatusFilter, assetOwnerFilter]);

  const assetFiltersActive = useMemo(() => {
    return (
      assetTypeFilter !== "all" ||
      assetOriginFilter !== "all" ||
      assetStatusFilter !== "all" ||
      assetOwnerFilter !== "all" ||
      assetSearch.trim() !== ""
    );
  }, [assetTypeFilter, assetOriginFilter, assetStatusFilter, assetOwnerFilter, assetSearch]);

  const assetViewCounts = useMemo(() => {
    const counts = { all: filteredAssets.length, hosts: 0, web: 0, manual: 0 };
    filteredAssets.forEach((asset) => {
      const category = getAssetOperationalCategory(asset);
      counts[category] += 1;
    });
    return counts;
  }, [filteredAssets]);

  const visibleAssets = useMemo(() => {
    if (assetViewFilter === "all") {
      return filteredAssets;
    }
    return filteredAssets.filter((asset) => getAssetOperationalCategory(asset) === assetViewFilter);
  }, [filteredAssets, assetViewFilter]);

  const activeAssetView = useMemo(
    () => ASSET_VIEW_OPTIONS.find((option) => option.value === assetViewFilter) || ASSET_VIEW_OPTIONS[0],
    [assetViewFilter]
  );

  const selectedCount = selectedAssetIds.size;
  const allVisibleSelected = visibleAssets.length > 0 && visibleAssets.every((asset) => selectedAssetIds.has(asset.id));

  const selectVisibleAssets = useCallback(() => {
    setSelectedAssetIds(new Set(visibleAssets.map((asset) => asset.id)));
    setBulkAssignResult("");
  }, [visibleAssets]);

  const clearSelectedAssets = useCallback(() => {
    setSelectedAssetIds(new Set());
    setBulkOwnerEmail("");
    setBulkAssignResult("");
  }, []);

  const toggleSelectAllVisible = useCallback(() => {
    setSelectedAssetIds((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        visibleAssets.forEach((asset) => next.delete(asset.id));
        return next;
      }
      visibleAssets.forEach((asset) => next.add(asset.id));
      return next;
    });
    setBulkAssignResult("");
  }, [allVisibleSelected, visibleAssets]);

  const toggleSelectAsset = useCallback((assetId) => {
    setSelectedAssetIds((prev) => {
      const next = new Set(prev);
      if (next.has(assetId)) {
        next.delete(assetId);
      } else {
        next.add(assetId);
      }
      return next;
    });
    setBulkAssignResult("");
  }, []);

  const handleDeleteSelectedAssets = useCallback(async () => {
    if (!selectedCount || !projectId) {
      return;
    }
    if (!window.confirm(`¿Eliminar ${selectedCount} activo${selectedCount > 1 ? "s" : ""}? Los activos con hallazgos asociados no se pueden eliminar hasta borrar esos hallazgos primero.`)) {
      return;
    }
    setDeletingAssets(true);
    setError("");
    try {
      const response = await authFetch(`${API_BASE}/assets/bulk-delete`, {
        method: "POST",
        body: JSON.stringify({ project_id: Number(projectId), ids: Array.from(selectedAssetIds) }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudieron eliminar los activos");
      }
      const result = await response.json();
      const deletedIds = new Set(result.deleted_ids || []);
      if (deletedIds.size) {
        setAssets((prev) => prev.filter((asset) => !deletedIds.has(asset.id)));
        setSelectedAssetIds((prev) => {
          const next = new Set(prev);
          deletedIds.forEach((id) => next.delete(id));
          return next;
        });
        setSelectedAsset((prev) => (prev && deletedIds.has(prev.id) ? null : prev));
      }
      if (result.failed?.length) {
        setError(
          `${result.failed[0].detail}${result.failed.length > 1 ? ` (${result.failed.length} errores)` : ""}`
        );
      }
    } catch (err) {
      setError(err.message || "No se pudieron eliminar los activos");
    } finally {
      setDeletingAssets(false);
    }
  }, [selectedCount, selectedAssetIds, projectId]);

  const handleBulkAssignOwner = useCallback(async () => {
    if (!selectedCount || !bulkOwnerEmail) {
      return;
    }
    const assigneeMember = members.find((member) => member.email === bulkOwnerEmail);
    const assetIds = new Set(selectedAssetIds);
    const assetFindings = assigneeMember ? findings.filter((finding) => assetIds.has(finding.asset_id)) : [];
    const findingIdsToAssign = assetFindings
      .filter((finding) => isActionableSeverity(finding.severity))
      .map((finding) => finding.id);
    const confirmMessage = assigneeMember
      ? assetFindings.length === 0
        ? `¿Asignar ${selectedCount} activo${selectedCount > 1 ? "s" : ""} a ${bulkOwnerEmail}? Estos activos no tienen hallazgos registrados, así que no aparecerá nada nuevo en "Mis asignadas" de esa persona.`
        : `¿Asignar ${selectedCount} activo${selectedCount > 1 ? "s" : ""} a ${bulkOwnerEmail}? También se le asignarán ${findingIdsToAssign.length} hallazgo${findingIdsToAssign.length === 1 ? "" : "s"} de esos activos (se omiten los de severidad Info/sin severidad).`
      : `¿Asignar ${selectedCount} activo${selectedCount > 1 ? "s" : ""} a ${bulkOwnerEmail}?`;
    if (!window.confirm(confirmMessage)) {
      return;
    }
    setBulkAssigning(true);
    setBulkAssignResult("");
    setError("");
    const assetIdList = Array.from(selectedAssetIds);
    const failures = [];
    const updatedAssets = [];
    for (const id of assetIdList) {
      try {
        const response = await authFetch(`${API_BASE}/assets/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ owner_email: bulkOwnerEmail }),
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          failures.push(payload.detail || `No se pudo asignar el activo #${id}`);
          continue;
        }
        updatedAssets.push(await response.json());
      } catch (err) {
        failures.push(err.message || `No se pudo asignar el activo #${id}`);
      }
    }

    const updatedFindings = [];
    if (assigneeMember) {
      for (const findingId of findingIdsToAssign) {
        try {
          const response = await authFetch(`${API_BASE}/findings/${findingId}`, {
            method: "PATCH",
            body: JSON.stringify({ assignee_user_id: Number(assigneeMember.user_id) }),
          });
          if (!response.ok) {
            const payload = await response.json().catch(() => ({}));
            failures.push(payload.detail || `No se pudo asignar el hallazgo #${findingId}`);
            continue;
          }
          updatedFindings.push(await response.json());
        } catch (err) {
          failures.push(err.message || `No se pudo asignar el hallazgo #${findingId}`);
        }
      }
    }

    if (updatedAssets.length) {
      const updatedById = new Map(updatedAssets.map((item) => [item.id, item]));
      setAssets((prev) => prev.map((asset) => (updatedById.has(asset.id) ? { ...asset, ...updatedById.get(asset.id) } : asset)));
      setSelectedAsset((prev) => (prev && updatedById.has(prev.id) ? { ...prev, ...updatedById.get(prev.id) } : prev));
    }
    if (updatedFindings.length) {
      const updatedFindingsById = new Map(updatedFindings.map((item) => [item.id, item]));
      setFindings((prev) => prev.map((finding) => (updatedFindingsById.has(finding.id) ? { ...finding, ...updatedFindingsById.get(finding.id) } : finding)));
    }
    if (updatedAssets.length) {
      setSelectedAssetIds(new Set());
      setBulkOwnerEmail("");
      const skippedCount = assetFindings.length - findingIdsToAssign.length;
      const resultParts = [
        `${updatedAssets.length} activo${updatedAssets.length === 1 ? "" : "s"} asignado${updatedAssets.length === 1 ? "" : "s"} a ${bulkOwnerEmail}.`,
      ];
      if (assetFindings.length === 0) {
        resultParts.push("Estos activos no tienen hallazgos registrados, no había nada que asignar en Hallazgos.");
      } else {
        resultParts.push(`${updatedFindings.length} hallazgo${updatedFindings.length === 1 ? "" : "s"} asignado${updatedFindings.length === 1 ? "" : "s"}.`);
        if (skippedCount > 0) {
          resultParts.push(`${skippedCount} omitido${skippedCount === 1 ? "" : "s"} por ser de severidad Info o sin severidad.`);
        }
      }
      setBulkAssignResult(resultParts.join(" "));
    }
    if (failures.length) {
      setError(`${failures[0]}${failures.length > 1 ? ` (${failures.length} errores)` : ""}`);
    }
    setBulkAssigning(false);
  }, [bulkOwnerEmail, findings, members, selectedCount, selectedAssetIds]);

  async function handleCreateAsset(event) {
    event.preventDefault();
    if (!projectId) {
      return;
    }
    const payload = {
      project_id: Number(projectId),
      name: assetForm.name,
      uri: assetForm.uri,
      type: assetForm.type,
      owner_email: assetForm.ownerEmail,
      environment: assetForm.environment,
      criticality: assetForm.criticality,
      tags: assetForm.tags
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean),
    };
    const response = await authFetch(`${API_BASE}/assets`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (response.ok) {
      const data = await response.json();
      setAssets((prev) => [...prev, data]);
      setAssetForm({ ...EMPTY_ASSET_FORM });
      setShowAssetModal(false);
      setAssetEditTarget(null);
    }
  }

  async function handleUpdateAsset(event) {
    event.preventDefault();
    if (!assetEditTarget) {
      return;
    }
    const payload = {
      name: assetForm.name,
      uri: assetForm.uri,
      type: assetForm.type,
      owner_email: assetForm.ownerEmail,
      environment: assetForm.environment,
      criticality: assetForm.criticality,
      tags: assetForm.tags
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean),
    };
    const response = await authFetch(`${API_BASE}/assets/${assetEditTarget.id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    if (response.ok) {
      const data = await response.json();
      setAssets((prev) => prev.map((asset) => (asset.id === data.id ? data : asset)));
      setSelectedAsset((prev) => (prev?.id === data.id ? data : prev));
      setShowAssetModal(false);
      setAssetEditTarget(null);
      setAssetForm({ ...EMPTY_ASSET_FORM });
    }
  }

  function handleEditAsset(asset) {
    setAssetEditTarget(asset);
    setAssetForm({
      name: asset.name || "",
      type: asset.type || "web_app",
      uri: asset.uri || "",
      ownerEmail: asset.owner_email || "",
      environment: asset.environment || "prod",
      criticality: asset.criticality || "media",
      tags: Array.isArray(asset.tags) ? asset.tags.join(", ") : "",
    });
    setShowAssetModal(true);
  }

  async function handleDeleteAsset(assetId) {
    if (!assetId || !user) {
      return;
    }
    if (!window.confirm("¿Eliminar este activo?")) {
      return;
    }
    const response = await authFetch(`${API_BASE}/assets/${assetId}`, {
      method: "DELETE",
    });
    if (response.ok) {
      setAssets((prev) => prev.filter((asset) => asset.id !== assetId));
      setSelectedAsset((prev) => (prev?.id === assetId ? null : prev));
      return;
    }
    const errorPayload = await response.json().catch(() => ({}));
    setError(errorPayload.detail || "No se pudo eliminar el activo");
  }

  function openNewAssetModal() {
    setAssetEditTarget(null);
    setAssetForm({ ...EMPTY_ASSET_FORM });
    setShowAssetModal(true);
  }

  function closeAssetModal() {
    setShowAssetModal(false);
    setAssetEditTarget(null);
    setAssetForm({ ...EMPTY_ASSET_FORM });
  }

  function renderAssetTypeIcon(type) {
    switch (type) {
      case "web_app":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <path
              d="M3 12h18M12 3c2.5 2.6 2.5 14.4 0 18M12 3c-2.5 2.6-2.5 14.4 0 18"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
            />
          </svg>
        );
      case "api":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path
              d="M8 12h8M12 8v8"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
            />
            <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="1.5" />
          </svg>
        );
      case "repo":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path
              d="M7 4h10a2 2 0 0 1 2 2v12l-5-3-5 3-5-3V6a2 2 0 0 1 2-2Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinejoin="round"
            />
          </svg>
        );
      case "host":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <rect x="3" y="4" width="18" height="12" rx="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <path d="M8 20h8" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          </svg>
        );
      case "container":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <rect x="3" y="7" width="18" height="10" rx="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <path d="M7 7v10M12 7v10M17 7v10" fill="none" stroke="currentColor" strokeWidth="1.5" />
          </svg>
        );
      case "network_range":
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path
              d="M4 12a8 8 0 0 1 16 0"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
            />
            <circle cx="12" cy="12" r="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <path d="M12 14v5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          </svg>
        );
      default:
        return (
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="1.5" />
          </svg>
        );
    }
  }

  useKeyboardShortcut("n", () => openNewAssetModal(), {
    enabled: Boolean(projectId),
  });

  if (!projectId) {
    return (
      <EmptyState
        icon="assets"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para gestionar activos."
      />
    );
  }

  return (
    <section className={`assets ${selectedAsset ? "has-drawer" : ""}`}>
      <div className="assets-header">
        <div>
          <div className="assets-title">
            <svg className="assets-title-icon" viewBox="0 0 24 24" aria-hidden="true">
              <rect x="3" y="4" width="18" height="12" rx="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
              <path d="M8 20h8" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <h2 className="page-title">Activos</h2>
          </div>
          <p className="page-description">Inventario técnico del proyecto con identidad del activo, origen y calidad de datos.</p>
        </div>
        <div className="assets-header-actions">
          <span className="badge badge-accent">{visibleAssets.length} visibles</span>
          {selectedCount > 0 && (
            <span className="badge badge-info">{selectedCount} seleccionados</span>
          )}
          {visibleAssets.length > 0 && (
            <button
              className="btn btn-secondary"
              type="button"
              onClick={selectVisibleAssets}
              disabled={allVisibleSelected}
              title="Selecciona todos los activos visibles con los filtros actuales"
            >
              Seleccionar visibles
            </button>
          )}
          {selectedCount > 0 && (
            <button
              className="btn btn-danger"
              type="button"
              onClick={handleDeleteSelectedAssets}
              disabled={deletingAssets}
            >
              {deletingAssets ? "Borrando..." : "🗑️ Borrar seleccionados"}
            </button>
          )}
          <button
            className="btn btn-primary"
            type="button"
            onClick={openNewAssetModal}
            title="Nuevo activo (N)"
          >
            + Nuevo activo
            <kbd className="btn-shortcut-hint">N</kbd>
          </button>
        </div>
      </div>

      {bulkAssignResult && (
        <div className="assets-bulk-result">
          <span>{bulkAssignResult}</span>
          <button className="btn btn-ghost btn-sm" type="button" onClick={() => setBulkAssignResult("")}>✕</button>
        </div>
      )}

      {selectedCount > 0 && (
        <div className="card assets-bulk-panel">
          <div className="assets-bulk-info">
            <strong>{selectedCount} activo{selectedCount > 1 ? "s" : ""} seleccionado{selectedCount > 1 ? "s" : ""}</strong>
            <span>
              Asigna el mismo responsable a todos los seleccionados, tomándolo de los miembros del cliente. También le
              asigna los hallazgos de esos activos (se omiten los de severidad Info o sin severidad).
            </span>
          </div>
          <select
            className="form-select assets-bulk-select"
            value={bulkOwnerEmail}
            onChange={(event) => setBulkOwnerEmail(event.target.value)}
          >
            <option value="">Seleccionar responsable</option>
            {members.map((member) => (
              <option key={member.user_id} value={member.email}>
                {member.email} ({getRoleLabel(member.role)})
              </option>
            ))}
          </select>
          <button
            className="btn btn-primary"
            type="button"
            onClick={handleBulkAssignOwner}
            disabled={bulkAssigning || !bulkOwnerEmail}
          >
            {bulkAssigning ? "Asignando..." : "Asignar seleccionados"}
          </button>
          <button
            className="btn btn-ghost"
            type="button"
            onClick={clearSelectedAssets}
            disabled={bulkAssigning || deletingAssets}
          >
            Limpiar selección
          </button>
        </div>
      )}

      <div className="card assets-filters">
        <div className="form-group">
          <label className="form-label">Tipo</label>
          <select
            className="form-select"
            value={assetTypeFilter}
            onChange={(event) => setAssetTypeFilter(event.target.value)}
          >
            <option value="all">Todos</option>
            <option value="web_app">Web</option>
            <option value="api">API</option>
            <option value="repo">Repositorio</option>
            <option value="host">Host</option>
            <option value="container">Contenedor</option>
            <option value="network_range">Rango de red</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Origen</label>
          <select
            className="form-select"
            value={assetOriginFilter}
            onChange={(event) => setAssetOriginFilter(event.target.value)}
          >
            {ASSET_ORIGIN_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Estado de datos</label>
          <select
            className="form-select"
            value={assetStatusFilter}
            onChange={(event) => setAssetStatusFilter(event.target.value)}
          >
            {ASSET_STATUS_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Responsable</label>
          <select
            className="form-select"
            value={assetOwnerFilter}
            onChange={(event) => setAssetOwnerFilter(event.target.value)}
          >
            {ASSET_OWNER_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Buscar</label>
          <div className="search-input-wrapper">
            <input
              className="form-input"
              type="text"
              placeholder="ej: 192.168.0.1, 192.168.0.8, MARTIN1, JOSE322"
              value={assetSearch}
              onChange={(event) => setAssetSearch(event.target.value)}
              data-shortcut-search
            />
            <kbd className="search-shortcut-hint">/</kbd>
          </div>
          <span className="form-hint">Separa varias IPs o nombres con comas para buscarlos todos a la vez</span>
        </div>
      </div>

      <div className="assets-view-switcher" role="tablist" aria-label="Vista operativa de activos">
        {ASSET_VIEW_OPTIONS.map((option) => (
          <button
            key={option.value}
            type="button"
            className={`assets-view-chip ${assetViewFilter === option.value ? "assets-view-chip--active" : ""}`}
            onClick={() => setAssetViewFilter(option.value)}
          >
            <span>{option.label}</span>
            <strong>{assetViewCounts[option.value] ?? 0}</strong>
          </button>
        ))}
      </div>

      <div className="assets-view-summary">
        <strong>{activeAssetView.label}</strong>
        <span>{activeAssetView.description}</span>
      </div>

      {error ? (
        <EmptyState
          icon="error"
          title="No pudimos cargar los activos"
          description={`No logramos traer el inventario. ${error}`}
          action={{ label: "Reintentar", onClick: handleRetry }}
          secondaryAction={{ label: "Cerrar", onClick: () => setError("") }}
        />
      ) : assetsLoading ? (
        <AssetsTableSkeleton />
      ) : visibleAssets.length === 0 ? (
        assetFiltersActive ? (
          <EmptyState
            icon="search"
            title="Sin resultados"
            description="No se encontraron activos con los filtros actuales. Ajusta la vista, el tipo, origen, estado o responsable."
            action={{
              label: "Limpiar filtros",
              onClick: () => {
                setAssetTypeFilter("all");
                setAssetOriginFilter("all");
                setAssetStatusFilter("all");
                setAssetOwnerFilter("all");
                setAssetViewFilter("all");
                setAssetSearch("");
              },
            }}
          />
        ) : (
          <EmptyState
            icon="assets"
            title={`Sin activos en ${activeAssetView.label.toLowerCase()}`}
            description="Todavía no hay activos que caigan en esta vista operativa para el proyecto actual."
            action={{ label: "+ Nuevo activo", onClick: openNewAssetModal }}
          />
        )
      ) : (
        <div className="table-container">
          <table className="table assets-table">
            <thead>
              <tr>
                <th className="assets-select-cell">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={toggleSelectAllVisible}
                    aria-label="Seleccionar todos"
                  />
                </th>
                <th>Hostname</th>
                <th>Tipo</th>
                <th>IP / URI</th>
                <th>Origen</th>
                <th>Estado de datos</th>
                <th>Contexto</th>
              </tr>
            </thead>
            <tbody>
              {visibleAssets.map((asset) => {
                  const contextChips = getAssetContextChips(asset);
                  const displayName = getAssetDisplayName(asset);
                  const displayUri = getAssetUriLabel(asset);
                  const dataStatus = getAssetDataStatus(asset);
                  return (
                    <tr
                      key={asset.id}
                    className={`assets-row ${selectedAsset?.id === asset.id ? "assets-row--active" : ""} ${
                      selectedAssetIds.has(asset.id) ? "assets-row--selected" : ""
                    }`}
                    onClick={() => setSelectedAsset(asset)}
                    >
                      <td className="assets-select-cell" onClick={(event) => event.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={selectedAssetIds.has(asset.id)}
                          onChange={() => toggleSelectAsset(asset.id)}
                          aria-label={`Seleccionar activo ${displayName}`}
                        />
                      </td>
                      <td className="assets-name">
                        <span className="assets-name-icon">{renderAssetTypeIcon(asset.type)}</span>
                        <div className="assets-name-stack">
                          <span className="assets-name-text">{displayName}</span>
                          <span className="assets-name-meta">{getAssetSourceLabel(asset)}</span>
                        </div>
                      </td>
                      <td>
                        <span className="badge badge-accent">
                          {assetTypeLabels[asset.type] || asset.type}
                        </span>
                      </td>
                      <td className="assets-uri">
                        <span className="file-path" title={displayUri}>{displayUri}</span>
                      </td>
                      <td>
                        <span className={`assets-origin-chip ${isTenableAsset(asset) ? "assets-origin-chip--tenable" : "assets-origin-chip--manual"}`}>
                          {getAssetSourceLabel(asset)}
                        </span>
                      </td>
                      <td>
                        <span className={`assets-data-state assets-data-state--${dataStatus.tone}`} title={dataStatus.description}>
                          {dataStatus.label}
                        </span>
                      </td>
                      <td className="assets-tags">
                        {contextChips.length ? (
                          <>
                            {contextChips.slice(0, 3).map((tag) => (
                              <span key={`${asset.id}-${tag}`} className="assets-tag">
                                {tag}
                              </span>
                            ))}
                            {contextChips.length > 3 && (
                              <span className="assets-tag assets-tag--more">+{contextChips.length - 3}</span>
                            )}
                          </>
                        ) : (
                          <span className="assets-text-muted">Sin contexto</span>
                        )}
                      </td>
                    </tr>
                  );
              })}
            </tbody>
          </table>
        </div>
      )}

      {selectedAsset && (
        <aside className="assets-drawer">
          <div className="assets-drawer-header">
            <div>
              <span className="assets-drawer-type-icon">
                {renderAssetTypeIcon(selectedAsset.type)}
              </span>
              <h3 className="assets-drawer-title">{getAssetDisplayName(selectedAsset)}</h3>
              <span className={`badge badge-${criticalityToBadge(selectedAsset.criticality)}`}>
                {getAssetCriticalityLabel(selectedAsset)}
              </span>
            </div>
            <button className="btn btn-ghost btn-sm" type="button" onClick={() => setSelectedAsset(null)}>✕</button>
          </div>

          <div className="assets-drawer-body">
            <div className="assets-meta-grid">
              <div className="assets-meta-item">
                <span className="assets-meta-label">Tipo</span>
                <span className="badge badge-accent">
                  {assetTypeLabels[selectedAsset.type] || selectedAsset.type}
                </span>
              </div>
              <div className="assets-meta-item">
                <span className="assets-meta-label">Origen</span>
                <span className="assets-source-label">{getAssetSourceLabel(selectedAsset)}</span>
              </div>
              <div className="assets-meta-item">
                <span className="assets-meta-label">Estado de datos</span>
                <span className={`assets-data-state assets-data-state--${getAssetDataStatus(selectedAsset).tone}`}>
                  {getAssetDataStatus(selectedAsset).label}
                </span>
              </div>
              <div className="assets-meta-item">
                <span className="assets-meta-label">Entorno</span>
                {selectedAsset.environment ? (
                  <span className={`assets-env assets-env--${selectedAsset.environment}`}>
                    {getAssetEnvironmentLabel(selectedAsset)}
                  </span>
                ) : (
                  <span className="assets-text-muted">{getAssetEnvironmentLabel(selectedAsset)}</span>
                )}
              </div>
              <div className="assets-meta-item assets-meta-item--full">
                <span className="assets-meta-label">IP / URI</span>
                <span className="file-path">{getAssetUriLabel(selectedAsset)}</span>
              </div>
              <div className="assets-meta-item assets-meta-item--full">
                <span className="assets-meta-label">Responsable</span>
                <span>{getAssetOwnerLabel(selectedAsset)}</span>
              </div>
              <div className="assets-meta-item assets-meta-item--full">
                <span className="assets-meta-label">Tags</span>
                <div className="assets-tags">
                  {getAssetContextChips(selectedAsset).length > 0 ? (
                    getAssetContextChips(selectedAsset).map((tag) => (
                      <span key={tag} className="assets-tag">{tag}</span>
                    ))
                  ) : (
                    <span className="assets-text-muted">Sin contexto adicional</span>
                  )}
                </div>
              </div>
              {isTenableAsset(selectedAsset) && getTenableIds(selectedAsset).length > 0 ? (
                <div className="assets-meta-item assets-meta-item--full">
                  <span className="assets-meta-label">IDs Tenable</span>
                  <div className="assets-tags">
                    {getTenableIds(selectedAsset).map((id) => (
                      <span key={id} className="assets-tag assets-tag--technical">{id}</span>
                    ))}
                  </div>
                </div>
              ) : null}
              {(() => {
                const details = getAssetTenableDetails(selectedAsset);
                if (!details) {
                  return null;
                }
                const rows = [
                  ["Sistema operativo", Array.isArray(details.operating_systems) ? details.operating_systems.join(", ") : null],
                  ["Tipo de sistema", Array.isArray(details.system_types) ? details.system_types.join(", ") : null],
                  ["Agente Tenable", Array.isArray(details.agent_names) ? details.agent_names.join(", ") : null],
                  ["Red", details.network_name || null],
                  ["Dirección MAC", Array.isArray(details.mac_addresses) ? details.mac_addresses.join(", ") : null],
                  ["Última actividad", details.last_seen || null],
                ].filter(([, value]) => Boolean(value));
                if (rows.length === 0) {
                  return null;
                }
                return (
                  <>
                    <div className="assets-meta-item assets-meta-item--full assets-meta-section-title">
                      <span className="assets-meta-label">Detalles de Tenable</span>
                    </div>
                    {rows.map(([label, value]) => (
                      <div className="assets-meta-item" key={label}>
                        <span className="assets-meta-label">{label}</span>
                        <span>{value}</span>
                      </div>
                    ))}
                  </>
                );
              })()}
            </div>

            <div className="assets-findings-summary">
              <h4>Hallazgos vinculados</h4>
              {(() => {
                const assetFindings = findings.filter((finding) => finding.asset_id === selectedAsset.id);
                if (assetFindings.length === 0) {
                  return <p className="assets-text-muted">Sin hallazgos registrados</p>;
                }
                const bySeverity = {};
                assetFindings.forEach((finding) => {
                  const key = finding.severity || "info";
                  bySeverity[key] = (bySeverity[key] || 0) + 1;
                });
                return (
                  <div className="assets-findings-badges">
                    <span className="assets-findings-total">{assetFindings.length} total</span>
                    {Object.entries(bySeverity).map(([severity, count]) => (
                      <span key={severity} className={`badge badge-${severity}`}>
                        {count} {severityLabels[severity] || severity}
                      </span>
                    ))}
                  </div>
                );
              })()}
            </div>

            <div className="assets-drawer-actions">
              <button className="btn btn-secondary" type="button" onClick={() => handleEditAsset(selectedAsset)}>
                Editar activo
              </button>
              <button
                className="btn btn-danger"
                type="button"
                onClick={() => handleDeleteAsset(selectedAsset.id)}
              >
                Eliminar
              </button>
            </div>
          </div>
        </aside>
      )}

      {showAssetModal && (
        <div className="modal-overlay" onClick={closeAssetModal}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-header">
              <h3>{assetEditTarget ? "Editar activo" : "Nuevo activo"}</h3>
              <button className="btn btn-ghost" type="button" onClick={closeAssetModal}>✕</button>
            </div>
            <form className="modal-form" onSubmit={assetEditTarget ? handleUpdateAsset : handleCreateAsset}>
              <div className="form-group">
                <label className="form-label">Nombre del activo *</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="ej: api-produccion, web-corporativa"
                  value={assetForm.name}
                  onChange={(event) => setAssetForm({ ...assetForm, name: event.target.value })}
                  required
                />
              </div>
              <div className="form-group">
                <label className="form-label">Tipo *</label>
                <select
                  className="form-select"
                  value={assetForm.type}
                  onChange={(event) => setAssetForm({ ...assetForm, type: event.target.value })}
                >
                  <option value="web_app">Web App</option>
                  <option value="api">API</option>
                  <option value="repo">Repositorio</option>
                  <option value="host">Host</option>
                  <option value="container">Contenedor</option>
                  <option value="network_range">Rango de red</option>
                </select>
              </div>
              <div className="form-group full">
                <label className="form-label">URL/URI principal *</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="https://api.empresa.com o 192.168.1.0/24"
                  value={assetForm.uri}
                  onChange={(event) => setAssetForm({ ...assetForm, uri: event.target.value })}
                  required
                />
              </div>
              <div className="form-group full">
                <label className="form-label">Correo responsable *</label>
                <input
                  className="form-input"
                  type="email"
                  list="assets-owner-suggestions"
                  placeholder="responsable@empresa.com"
                  value={assetForm.ownerEmail}
                  onChange={(event) => setAssetForm({ ...assetForm, ownerEmail: event.target.value })}
                  required
                />
                <datalist id="assets-owner-suggestions">
                  {members.map((member) => (
                    <option key={member.user_id} value={member.email} />
                  ))}
                </datalist>
                <span className="form-hint">Escribe o elige un miembro ya registrado en el cliente</span>
              </div>
              <div className="form-group">
                <label className="form-label">Entorno</label>
                <select
                  className="form-select"
                  value={assetForm.environment}
                  onChange={(event) => setAssetForm({ ...assetForm, environment: event.target.value })}
                >
                  <option value="prod">Producción</option>
                  <option value="stage">Staging</option>
                  <option value="dev">Desarrollo</option>
                </select>
              </div>
              <div className="form-group">
                <label className="form-label">Criticidad</label>
                <select
                  className="form-select"
                  value={assetForm.criticality}
                  onChange={(event) => setAssetForm({ ...assetForm, criticality: event.target.value })}
                >
                  <option value="alta">Alta</option>
                  <option value="media">Media</option>
                  <option value="baja">Baja</option>
                </select>
              </div>
              <div className="form-group full">
                <label className="form-label">Tags</label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="frontend, legacy, cloud (separados por coma)"
                  value={assetForm.tags}
                  onChange={(event) => setAssetForm({ ...assetForm, tags: event.target.value })}
                />
                <span className="form-hint">Etiquetas para organizar y filtrar activos</span>
              </div>
              <div className="modal-form-actions full">
                <button className="btn btn-secondary" type="button" onClick={closeAssetModal}>
                  Cancelar
                </button>
                <button className="btn btn-primary" type="submit">
                  {assetEditTarget ? "Guardar cambios" : "Guardar activo"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </section>
  );
}
