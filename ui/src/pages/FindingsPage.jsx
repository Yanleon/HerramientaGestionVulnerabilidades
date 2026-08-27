import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { EmptyState } from "../components/common/EmptyState";
import { FindingsTableSkeleton } from "../components/findings/FindingsTableSkeleton";
import { useKeyboardShortcut } from "../hooks/useKeyboardShortcut";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated, unwrapItems } from "../utils/api";
import {
  envLabels,
  IMPORT_FIELDS,
  manualTemplates,
  roleOptions,
  severityLabels,
  severityRank,
  statusLabels,
  statusOptions,
} from "../utils/constants";
import {
  downloadImportTemplate,
  exportCSV,
  exportJSON,
  parseImportFile,
} from "../utils/importHelpers";
import { groupFindings } from "../utils/findingsHelpers";
import {
  AI_PROVIDER_OPTIONS,
  defaultModelForProvider,
  modelsForProvider,
  providerUsesModel,
} from "../utils/aiModels";
import {
  buildExecutionScript,
  buildRemediationPdfHtml,
  buildRemediationRunbook,
} from "../utils/remediationPdf";
import "../Findings.css";
import "../Import.css";

const TENABLE_TAG = "tenable";
const TENABLE_UUID_PREFIX = "tenable_uuid:";
const TENABLE_WAS_TAG = "tenable_was";
const TENABLE_WAS_ID_PREFIX = "tenable_was_id:";
const UUID_LIKE_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FINDING_VIEW_OPTIONS = [
  { value: "all", label: "Todos", description: "Vista completa del backlog" },
  { value: "hosts", label: "Hosts", description: "Hallazgos asociados a hosts y activos Tenable" },
  { value: "web", label: "Web / APIs", description: "Hallazgos sobre aplicaciones y superficies HTTP" },
  { value: "manual", label: "Manuales", description: "Hallazgos cargados manualmente o en activos no host" },
];
const SEVERITY_FILTER_OPTIONS = [
  { value: "critical", label: "Crítica" },
  { value: "high", label: "Alta" },
  { value: "medium", label: "Media" },
  { value: "low", label: "Baja" },
  { value: "info", label: "Info" },
];
const FINDING_STATE_OPTIONS = [
  { value: "open", label: "Abierto" },
  { value: "reopened", label: "Reabierto" },
  { value: "fixed", label: "Cerrado" },
  { value: "triaged", label: "Triado" },
  { value: "accepted", label: "Aceptado" },
  { value: "false_positive", label: "Falso positivo" },
];
const RISK_LEVEL_FILTER_OPTIONS = [
  { value: "critical", label: "Crítico" },
  { value: "high", label: "Alto" },
  { value: "medium", label: "Medio" },
  { value: "low", label: "Bajo" },
  { value: "info", label: "Info" },
];
const FINDING_DATE_FIELD_OPTIONS = [
  { value: "last_seen_at", label: "Última observación" },
  { value: "first_seen_at", label: "Primera observación" },
  { value: "fixed_at", label: "Fecha de cierre" },
];

function MultiSelectFilter({ label, options, selectedValues, onChange, allLabel = "Todos" }) {
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef(null);
  const triggerRef = useRef(null);

  useEffect(() => {
    if (!isOpen) {
      return undefined;
    }

    const handlePointerDown = (event) => {
      if (!containerRef.current?.contains(event.target)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (event) => {
      if (event.key === "Escape") {
        setIsOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("pointerdown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [isOpen]);

  const selectedOptions = options.filter((option) => selectedValues.includes(option.value));
  const summary = selectedOptions.length === 0
    ? allLabel
    : selectedOptions.length === 1
      ? selectedOptions[0].label
      : `${selectedOptions.length} opciones`;

  const toggleValue = (value) => {
    onChange(
      selectedValues.includes(value)
        ? selectedValues.filter((item) => item !== value)
        : [...selectedValues, value]
    );
  };

  return (
    <div
      ref={containerRef}
      className={`form-group findings-multiselect ${isOpen ? "findings-multiselect--open" : ""}`}
    >
      <span className="form-label">{label}</span>
      <button
        ref={triggerRef}
        className="form-select findings-multiselect-trigger"
        type="button"
        aria-haspopup="true"
        aria-expanded={isOpen}
        aria-label={`${label}: ${summary}`}
        onClick={() => setIsOpen((current) => !current)}
      >
        <span className="findings-multiselect-summary">{summary}</span>
        <svg
          className="findings-multiselect-chevron"
          viewBox="0 0 20 20"
          aria-hidden="true"
        >
          <path d="m5 7.5 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {isOpen && (
        <div className="findings-multiselect-menu" role="group" aria-label={`Opciones de ${label}`}>
          <label className="findings-multiselect-option findings-multiselect-option--all">
            <input
              type="checkbox"
              checked={selectedValues.length === 0}
              onChange={() => onChange([])}
            />
            <span>{allLabel}</span>
          </label>
          {options.map((option) => (
            <label className="findings-multiselect-option" key={option.value}>
              <input
                type="checkbox"
                checked={selectedValues.includes(option.value)}
                onChange={() => toggleValue(option.value)}
              />
              <span>{option.label}</span>
            </label>
          ))}
        </div>
      )}
    </div>
  );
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

function parseSearchTerms(query) {
  return (query || "")
    .split(/[,;\n]+/)
    .map((term) => term.trim().toLowerCase())
    .filter(Boolean);
}

function getVisibleAssetTags(asset) {
  return getAssetTags(asset).filter(
    (tag) => tag !== TENABLE_TAG && tag !== TENABLE_WAS_TAG && !tag.startsWith(TENABLE_UUID_PREFIX) && !tag.startsWith(TENABLE_WAS_ID_PREFIX)
  );
}

function getFindingSourceLabel(finding, asset, scanToolMap) {
  if (isTenableWasAsset(asset)) {
    return "Tenable WAS";
  }
  if (isTenableAsset(asset)) {
    return "Tenable VM";
  }
  if (finding?.rule_id === "manual") {
    return "Manual";
  }
  if (finding?.rule_id === "import") {
    return "Importación";
  }
  const scanIds = finding?.scan_ids?.length ? finding.scan_ids : [finding?.scan_id];
  const tool = scanIds?.map((scanId) => scanToolMap.get(scanId)).find(Boolean);
  if (!tool) {
    return "Manual";
  }
  const labels = {
    nuclei: "Nuclei",
    vulnapi: "VulnAPI",
    wapiti: "Wapiti",
    osv: "OSV",
    sarif: "SARIF",
    tenable_vm: "Tenable VM",
    tenable_was: "Tenable WAS",
  };
  return labels[tool] || tool;
}

function getFindingOperationalCategory(finding, asset) {
  if (asset?.type === "web_app" || asset?.type === "api" || isTenableWasAsset(asset)) {
    return "web";
  }
  if (asset?.type === "host" || isTenableAsset(asset)) {
    return "hosts";
  }
  if (finding?.rule_id === "manual" || finding?.rule_id === "import") {
    return "manual";
  }
  return "manual";
}

function getFindingDataStatus(asset) {
  const displayName = getAssetDisplayName(asset);
  const hasReadableUri = Boolean((asset?.uri || "").trim()) && !isUnresolvedTenableUri(asset);
  const hasReadableHostname = displayName !== "Host sin hostname" && displayName !== "Activo sin nombre";
  if (isTenableAsset(asset)) {
    if (hasReadableHostname && hasReadableUri) {
      return { label: "Correlacionado", tone: "good" };
    }
    if (hasReadableUri || hasReadableHostname) {
      return { label: "Parcial", tone: "warn" };
    }
    return { label: "Incompleto", tone: "bad" };
  }
  return { label: "Catalogado", tone: "neutral" };
}

function getFindingContextChips(asset) {
  const chips = [];
  if (asset?.owner_email) {
    chips.push(asset.owner_email);
  }
  if (asset?.environment) {
    chips.push(envLabels[asset.environment] || asset.environment);
  }
  if (asset?.criticality) {
    chips.push(`Criticidad ${asset.criticality}`);
  }
  chips.push(...getVisibleAssetTags(asset));
  return chips;
}

function getFindingStateValue(finding) {
  return String(finding?.source_state || finding?.status || "open").trim().toLowerCase();
}

function getFindingStateLabel(value) {
  const labels = {
    open: "Abierto",
    reopened: "Reabierto",
    fixed: "Cerrado",
    triaged: "Triado",
    accepted: "Aceptado",
    false_positive: "Falso positivo",
  };
  return labels[value] || value;
}

function getFindingDateValue(finding, field) {
  const value = finding?.[field] || finding?.last_seen_at || finding?.updated_at || finding?.created_at;
  if (!value) {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function getFindingAttackTactics(finding) {
  return Array.isArray(finding?.attack_tactics) ? finding.attack_tactics : [];
}

function getRoleLabel(role) {
  return roleOptions.find((option) => option.value === role)?.label || role || "Sin rol";
}

function normalizeRiskLabel(score) {
  if (score >= 3.5) {
    return { label: "Muy alto", tone: "critical" };
  }
  if (score >= 2.5) {
    return { label: "Alto", tone: "high" };
  }
  if (score >= 1.5) {
    return { label: "Medio", tone: "medium" };
  }
  return { label: "Bajo", tone: "low" };
}

function severityRiskValue(severity) {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[(severity || "info").toLowerCase()] ?? 0;
}

function cvssRiskValue(cvssScore) {
  const score = Number(cvssScore);
  if (!Number.isFinite(score) || score <= 0) {
    return 0;
  }
  if (score >= 9) {
    return 4;
  }
  if (score >= 7) {
    return 3;
  }
  if (score >= 4) {
    return 2;
  }
  return 1;
}

function assetCriticalityValue(asset) {
  const criticality = String(asset?.criticality || "").toLowerCase();
  if (["critica", "critical", "alta", "high"].includes(criticality)) {
    return 4;
  }
  if (["media", "medium", "moderada"].includes(criticality)) {
    return 2;
  }
  if (["baja", "low"].includes(criticality)) {
    return 1;
  }
  return 0;
}

function getFindingProbability(finding, asset) {
  const riskScore = Number(finding?.risk_score);
  const normalizedRiskScore = Number.isFinite(riskScore) ? Math.min(4, Math.max(0, riskScore / 25)) : 0;
  const attackConfidence = Number(finding?.attack_confidence);
  const attackSignal = Number.isFinite(attackConfidence) ? attackConfidence * 4 : 0;
  const signals = [finding?.title, finding?.description, finding?.references, asset?.uri]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  const exposureBoost = asset?.environment === "prod" || /^https?:\/\//i.test(asset?.uri || "") ? 0.5 : 0;
  const exploitBoost = /exploit|kev|metasploit|rce|remote code execution|public exploit/.test(signals) ? 0.6 : 0;
  const base = Math.max(cvssRiskValue(finding?.cvss_score), normalizedRiskScore, attackSignal, severityRiskValue(finding?.severity) - 0.5);
  const result = normalizeRiskLabel(Math.min(4, base + exposureBoost + exploitBoost));
  return { ...result, score: Math.round(Math.min(4, base + exposureBoost + exploitBoost) * 25) };
}

function getFindingImpact(finding, asset) {
  const base = Math.max(severityRiskValue(finding?.severity), cvssRiskValue(finding?.cvss_score));
  const criticalityBoost = assetCriticalityValue(asset) >= 4 ? 0.7 : assetCriticalityValue(asset) >= 2 ? 0.35 : 0;
  const result = normalizeRiskLabel(Math.min(4, base + criticalityBoost));
  return { ...result, score: Math.round(Math.min(4, base + criticalityBoost) * 25) };
}

// buildRemediationRunbook, buildExecutionScript and buildRemediationPdfHtml
// live in ../utils/remediationPdf.js so AssignedFindingsPage can reuse them.

export default function FindingsPage() {
  const { user } = useAuth();
  const { orgId, projectId, projects, currentRole } = useProject();
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [scans, setScans] = useState([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [scansLoading, setScansLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [severityFilters, setSeverityFilters] = useState([]);
  const [findingStateFilters, setFindingStateFilters] = useState([]);
  const [assetQueryFilter, setAssetQueryFilter] = useState("");
  const [ownerFilters, setOwnerFilters] = useState([]);
  const [findingViewFilter, setFindingViewFilter] = useState("all");
  const [findingDateField, setFindingDateField] = useState("last_seen_at");
  const [findingDateFrom, setFindingDateFrom] = useState("");
  const [findingDateTo, setFindingDateTo] = useState("");
  const [riskLevelFilters, setRiskLevelFilters] = useState([]);
  const [attackTacticFilters, setAttackTacticFilters] = useState([]);
  const [attackTechniqueFilter, setAttackTechniqueFilter] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [selectedFinding, setSelectedFinding] = useState(null);
  const drawerRef = useRef(null);
  const drawerBodyRef = useRef(null);
  const [selectedFindings, setSelectedFindings] = useState(new Set());
  const [deletingFindings, setDeletingFindings] = useState(false);
  const [bulkAssigneeId, setBulkAssigneeId] = useState("");
  const [bulkAssigning, setBulkAssigning] = useState(false);
  const [showRemediationScanDialog, setShowRemediationScanDialog] = useState(false);
  const [remediationScanLaunching, setRemediationScanLaunching] = useState(false);
  const [remediationScanError, setRemediationScanError] = useState("");
  const [remediationScanResult, setRemediationScanResult] = useState(null);
  const [selectedFindingStatus, setSelectedFindingStatus] = useState("open");
  const [selectedFindingSeverity, setSelectedFindingSeverity] = useState("medium");
  const [selectedFindingAssignee, setSelectedFindingAssignee] = useState("");
  const [findingComments, setFindingComments] = useState([]);
  const [newFindingComment, setNewFindingComment] = useState("");
  const [aiRemediations, setAiRemediations] = useState([]);
  const [aiRemediationsLoading, setAiRemediationsLoading] = useState(false);
  const [aiGenerating, setAiGenerating] = useState(false);
  const [aiReviewLoading, setAiReviewLoading] = useState(false);
  const [aiNotes, setAiNotes] = useState("");
  const [aiProvider, setAiProvider] = useState("auto");
  const [aiModel, setAiModel] = useState("");
  const [aiCustomModel, setAiCustomModel] = useState(false);
  const [showFindingModal, setShowFindingModal] = useState(false);
  const [showFindingTools, setShowFindingTools] = useState(false);
  const [showImportWizard, setShowImportWizard] = useState(false);
  const [importStep, setImportStep] = useState(1);
  const [importFile, setImportFile] = useState(null);
  const [importFormat, setImportFormat] = useState("auto");
  const [importRawData, setImportRawData] = useState([]);
  const [importColumnMap, setImportColumnMap] = useState({});
  const [importPreview, setImportPreview] = useState({ assets: [], findings: [] });
  const [importResult, setImportResult] = useState(null);
  const [importLoading, setImportLoading] = useState(false);
  const [importErrors, setImportErrors] = useState([]);
  const [importDefaultAssetId, setImportDefaultAssetId] = useState("");
  const [showCatalogModal, setShowCatalogModal] = useState(false);
  const [catalogTab, setCatalogTab] = useState("explore");
  const [vulnSearchQuery, setVulnSearchQuery] = useState("");
  const [vulnSearchResults, setVulnSearchResults] = useState([]);
  const [vulnSearchLoading, setVulnSearchLoading] = useState(false);
  const [showVulnDropdown, setShowVulnDropdown] = useState(false);
  const [selectedCatalogEntry, setSelectedCatalogEntry] = useState(null);
  const [catalogQuery, setCatalogQuery] = useState("");
  const [catalogResults, setCatalogResults] = useState([]);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [catalogStats, setCatalogStats] = useState(null);
  const [catalogDetail, setCatalogDetail] = useState(null);
  const [catalogImportFile, setCatalogImportFile] = useState(null);
  const [catalogImportLoading, setCatalogImportLoading] = useState(false);
  const [catalogImportResult, setCatalogImportResult] = useState(null);
  const [catalogImportError, setCatalogImportError] = useState("");
  const [catalogTemplateForm, setCatalogTemplateForm] = useState({
    name: "",
    cve_id: "",
    severity: "medium",
    base_score: "",
    cvss_vector: "",
    cwe_id: "",
    cwe_name: "",
    description: "",
    recommendation: "",
    references: "",
    exploit_available: false,
  });
  const [findingModalTab, setFindingModalTab] = useState("manual");
  const [findingTemplateQuery, setFindingTemplateQuery] = useState("");
  const [customTemplates, setCustomTemplates] = useState([]);
  const [templateForm, setTemplateForm] = useState({
    title: "",
    severity: "medium",
    cwe: "",
    owasp: "",
    description: "",
  });
  const [manualFindingForm, setManualFindingForm] = useState({
    asset_id: "",
    title: "",
    severity: "medium",
    status: "open",
    cwe: "",
    owasp: "",
    description: "",
    recommendation: "",
    references: "",
    rule_id: "manual",
    assignee_user_id: "",
  });
  const [members, setMembers] = useState([]);

  const handleRetry = useCallback(() => {
    setError("");
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        if (!cancelled) {
          setFindingsLoading(true);
          setAssetsLoading(true);
          setScansLoading(true);
        }
        if (!user || !projectId) {
          if (!cancelled) {
            setFindings([]);
            setAssets([]);
            setScans([]);
            setFindingsLoading(false);
            setAssetsLoading(false);
            setScansLoading(false);
          }
          return;
        }
        const [findingsData, assetsData, scansData] = await Promise.all([
          fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/scans?project_id=${projectId}`),
        ]);
        if (!cancelled) {
          setFindings(findingsData);
          setAssets(assetsData);
          setScans(scansData);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los datos");
        }
      } finally {
        if (!cancelled) {
          setFindingsLoading(false);
          setAssetsLoading(false);
          setScansLoading(false);
        }
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, [projectId, user, reloadToken]);

  useEffect(() => {
    setSelectedFindings((prev) => {
      if (!prev.size) {
        return prev;
      }
      const next = new Set();
      for (const finding of findings) {
        if (prev.has(finding.id)) {
          next.add(finding.id);
        }
      }
      return next;
    });
  }, [findings]);

  useEffect(() => {
    let cancelled = false;
    async function loadFindingComments() {
      if (!selectedFinding || !user) {
        return;
      }
      try {
        const response = await authFetch(
          `${API_BASE}/findings/${selectedFinding.id}/comments`
        );
        if (!response.ok) {
          throw new Error("No se pudieron cargar los comentarios");
        }
        const data = await response.json();
        if (!cancelled) {
          setFindingComments(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los comentarios");
        }
      }
    }
    loadFindingComments();
    return () => {
      cancelled = true;
    };
  }, [selectedFinding, user]);

  useEffect(() => {
    let cancelled = false;
    async function loadAiRemediations() {
      if (!selectedFinding || !user) {
        if (!cancelled) {
          setAiRemediations([]);
        }
        return;
      }
      try {
        if (!cancelled) {
          setAiRemediationsLoading(true);
        }
        const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}/ai-remediations?limit=10&offset=0`);
        if (!response.ok) {
          throw new Error("No se pudieron cargar las remediaciones IA");
        }
        const data = await response.json();
        if (!cancelled) {
          setAiRemediations(Array.isArray(data) ? data : []);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar las remediaciones IA");
          setAiRemediations([]);
        }
      } finally {
        if (!cancelled) {
          setAiRemediationsLoading(false);
        }
      }
    }
    loadAiRemediations();
    return () => {
      cancelled = true;
    };
  }, [selectedFinding, user]);

  useEffect(() => {
    let cancelled = false;
    async function loadTemplates() {
      if (!orgId || !user) {
        return;
      }
      try {
        const response = await authFetch(`${API_BASE}/templates?org_id=${orgId}`);
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (!cancelled) {
          setCustomTemplates(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar las plantillas");
        }
      }
    }
    loadTemplates();
    return () => {
      cancelled = true;
    };
  }, [orgId, user]);

  useEffect(() => {
    let cancelled = false;
    async function loadMembers() {
      if (!orgId || !user) {
        return;
      }
      try {
        const response = await authFetch(`${API_BASE}/orgs/${orgId}/members`);
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        if (!cancelled) {
          setMembers(unwrapItems(data));
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los miembros");
        }
      }
    }
    loadMembers();
    return () => {
      cancelled = true;
    };
  }, [orgId, user]);

  useEffect(() => {
    if (selectedFinding?.status) {
      setSelectedFindingStatus(selectedFinding.status);
    }
    if (selectedFinding?.severity) {
      setSelectedFindingSeverity(selectedFinding.severity);
    }
    if (selectedFinding?.assignee_user_id) {
      setSelectedFindingAssignee(String(selectedFinding.assignee_user_id));
    } else {
      setSelectedFindingAssignee("");
    }
  }, [selectedFinding]);

  useLayoutEffect(() => {
    if (!selectedFinding) {
      return;
    }

    const resetDrawerScroll = () => {
      if (drawerRef.current) {
        drawerRef.current.scrollTop = 0;
      }
      if (drawerBodyRef.current) {
        drawerBodyRef.current.scrollTop = 0;
      }
    };

    resetDrawerScroll();
    const frameId = requestAnimationFrame(resetDrawerScroll);
    return () => cancelAnimationFrame(frameId);
  }, [selectedFinding?.id]);

  useEffect(() => {
    const handle = setTimeout(() => {
      if (!user) {
        return;
      }
      fetchVulnSearch(vulnSearchQuery, setVulnSearchResults, setVulnSearchLoading);
    }, 300);
    return () => clearTimeout(handle);
  }, [vulnSearchQuery, user]);

  useEffect(() => {
    const handle = setTimeout(() => {
      if (!user || !showCatalogModal) {
        return;
      }
      fetchVulnSearch(catalogQuery, setCatalogResults, setCatalogLoading);
    }, 300);
    return () => clearTimeout(handle);
  }, [catalogQuery, showCatalogModal, user]);

  useEffect(() => {
    if (!showCatalogModal || !user) {
      return;
    }
    loadCatalogStats();
  }, [showCatalogModal, user]);

  useEffect(() => {
    const onEscape = () => {
      setShowFindingModal(false);
      setShowImportWizard(false);
      setShowCatalogModal(false);
      setShowFindingTools(false);
      setSelectedFinding(null);
      setShowVulnDropdown(false);
    };
    document.addEventListener("shortcut:escape", onEscape);
    return () => document.removeEventListener("shortcut:escape", onEscape);
  }, []);

  const assetMap = useMemo(() => new Map(assets.map((asset) => [asset.id, asset])), [assets]);
  const scanToolMap = useMemo(() => new Map(scans.map((scan) => [scan.id, scan.tool])), [scans]);
  const groupedFindings = useMemo(() => {
    return groupFindings(findings).sort((a, b) => {
      const rankDiff = (severityRank[a.severity] ?? 99) - (severityRank[b.severity] ?? 99);
      if (rankDiff !== 0) {
        return rankDiff;
      }
      return b.occurrences - a.occurrences;
    });
  }, [findings]);

  const filteredFindings = useMemo(() => {
    return groupedFindings.filter((finding) => {
      const asset = assetMap.get(finding.asset_id);
      if (severityFilters.length > 0 && !severityFilters.includes(String(finding.severity || "").toLowerCase())) {
        return false;
      }
      if (findingStateFilters.length > 0 && !findingStateFilters.includes(getFindingStateValue(finding))) {
        return false;
      }
      if (assetQueryFilter.trim()) {
        const query = assetQueryFilter.trim().toLowerCase();
        const assetText = [getAssetDisplayName(asset), getAssetUriLabel(asset)]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!assetText.includes(query)) {
          return false;
        }
      }
      if (ownerFilters.length > 0) {
        const owner = asset?.owner_email || "";
        if (!ownerFilters.includes(owner)) {
          return false;
        }
      }
      if (riskLevelFilters.length > 0) {
        const riskLevel = String(finding.risk_level || "").toLowerCase();
        if (!riskLevelFilters.includes(riskLevel)) {
          return false;
        }
      }
      if (attackTacticFilters.length > 0) {
        const tactics = getFindingAttackTactics(finding).map((item) => String(item).toLowerCase());
        if (!attackTacticFilters.some((selectedTactic) => tactics.includes(selectedTactic.toLowerCase()))) {
          return false;
        }
      }
      if (attackTechniqueFilter.trim()) {
        const query = attackTechniqueFilter.trim().toLowerCase();
        const techniqueText = [finding.attack_primary_technique_id, finding.attack_primary_technique_name]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!techniqueText.includes(query)) {
          return false;
        }
      }
      if (findingDateFrom || findingDateTo) {
        const date = getFindingDateValue(finding, findingDateField);
        if (!date) {
          return false;
        }
        if (findingDateFrom) {
          const from = new Date(`${findingDateFrom}T00:00:00`);
          if (date < from) {
            return false;
          }
        }
        if (findingDateTo) {
          const to = new Date(`${findingDateTo}T23:59:59`);
          if (date > to) {
            return false;
          }
        }
      }
      const findingSearchTerms = parseSearchTerms(findingSearch);
      if (findingSearchTerms.length) {
        const haystack = [
          finding.title,
          finding.rule_id,
          finding.owasp,
          finding.cwe,
          finding.attack_primary_technique_id,
          finding.attack_primary_technique_name,
          getFindingAttackTactics(finding).join(" "),
          finding.risk_level,
          getFindingProbability(finding, asset).label,
          getFindingImpact(finding, asset).label,
          getFindingStateLabel(getFindingStateValue(finding)),
          getAssetDisplayName(asset),
          getAssetUriLabel(asset),
          asset?.owner_email,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!findingSearchTerms.some((term) => haystack.includes(term))) {
          return false;
        }
      }
      return true;
    });
  }, [
    groupedFindings,
    severityFilters,
    findingStateFilters,
    assetQueryFilter,
    ownerFilters,
    riskLevelFilters,
    attackTacticFilters,
    attackTechniqueFilter,
    findingDateFrom,
    findingDateTo,
    findingDateField,
    findingSearch,
    assetMap,
  ]);

  const attackTacticOptions = useMemo(() => {
    const options = new Set();
    for (const finding of groupedFindings) {
      getFindingAttackTactics(finding).forEach((tactic) => {
        if (tactic) {
          options.add(String(tactic));
        }
      });
    }
    return Array.from(options)
      .sort((a, b) => a.localeCompare(b))
      .map((value) => ({ value, label: value }));
  }, [groupedFindings]);

  const ownerFilterOptions = useMemo(() => {
    return Array.from(new Set(assets.map((asset) => asset.owner_email).filter(Boolean)))
      .sort((a, b) => a.localeCompare(b))
      .map((value) => ({ value, label: value }));
  }, [assets]);

  const findingViewCounts = useMemo(() => {
    const counts = { all: filteredFindings.length, hosts: 0, web: 0, manual: 0 };
    filteredFindings.forEach((finding) => {
      const asset = assetMap.get(finding.asset_id);
      counts[getFindingOperationalCategory(finding, asset)] += 1;
    });
    return counts;
  }, [filteredFindings, assetMap]);

  const visibleFindings = useMemo(() => {
    if (findingViewFilter === "all") {
      return filteredFindings;
    }
    return filteredFindings.filter((finding) => {
      const asset = assetMap.get(finding.asset_id);
      return getFindingOperationalCategory(finding, asset) === findingViewFilter;
    });
  }, [filteredFindings, findingViewFilter, assetMap]);

  const activeFindingView = useMemo(
    () => FINDING_VIEW_OPTIONS.find((option) => option.value === findingViewFilter) || FINDING_VIEW_OPTIONS[0],
    [findingViewFilter]
  );

  const selectedFindingGroups = useMemo(
    () => groupedFindings.filter((finding) => selectedFindings.has(finding.id)),
    [groupedFindings, selectedFindings]
  );
  const remediationScanPreview = useMemo(() => {
    const targetsByAsset = new Map();
    const pluginIds = new Set();
    let incompatibleCount = 0;
    selectedFindingGroups.forEach((finding) => {
      const asset = assetMap.get(finding.asset_id);
      const pluginId = String(finding.rule_id || "").trim();
      const sourceTarget = String(finding.source_target || "").trim();
      const tags = getAssetTags(asset);
      const hasTenableIdentity = tags.some(
        (tag) => typeof tag === "string" && tag.startsWith(TENABLE_UUID_PREFIX)
      );
      const isCompatible = Boolean(
        asset?.type === "host"
        && finding.source_tool === "tenable_vm"
        && /^[1-9][0-9]*$/.test(pluginId)
        && sourceTarget
        && hasTenableIdentity
        && !isTenableWasAsset(asset)
      );
      if (!isCompatible) {
        incompatibleCount += 1;
        return;
      }
      if (!targetsByAsset.has(asset.id)) {
        targetsByAsset.set(asset.id, `${getAssetDisplayName(asset)} · ${sourceTarget}`);
      }
      pluginIds.add(pluginId);
    });
    return {
      targets: Array.from(targetsByAsset.values()),
      pluginIds: Array.from(pluginIds),
      incompatibleCount,
    };
  }, [assetMap, selectedFindingGroups]);

  const selectedCount = selectedFindings.size;
  const canLaunchRemediationScan = Boolean(user?.is_superadmin || ["owner", "admin"].includes(currentRole));
  const allSelected = visibleFindings.length > 0 && visibleFindings.every((finding) => selectedFindings.has(finding.id));

  const toggleSelectAll = useCallback(() => {
    setSelectedFindings((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        visibleFindings.forEach((finding) => next.delete(finding.id));
        return next;
      }
      visibleFindings.forEach((finding) => next.add(finding.id));
      return next;
    });
  }, [allSelected, visibleFindings]);

  const selectVisibleFindings = useCallback(() => {
    setSelectedFindings(new Set(visibleFindings.map((finding) => finding.id)));
  }, [visibleFindings]);

  const clearSelectedFindings = useCallback(() => {
    setSelectedFindings(new Set());
    setBulkAssigneeId("");
  }, []);

  const toggleSelectFinding = useCallback((findingId) => {
    setSelectedFindings((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) {
        next.delete(findingId);
      } else {
        next.add(findingId);
      }
      return next;
    });
  }, []);

  const handleDeleteSelected = useCallback(async () => {
    if (!selectedCount || !projectId) {
      return;
    }
    if (!window.confirm(`¿Eliminar ${selectedCount} hallazgo${selectedCount > 1 ? "s" : ""}?`)) {
      return;
    }
    setDeletingFindings(true);
    setError("");
    try {
      const response = await authFetch(`${API_BASE}/findings/bulk-delete`, {
        method: "POST",
        body: JSON.stringify({ project_id: Number(projectId), ids: Array.from(selectedFindings) }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudieron eliminar los hallazgos");
      }
      const result = await response.json();
      const deletedIds = new Set(result.deleted_ids || []);
      if (deletedIds.size) {
        setFindings((prev) => prev.filter((finding) => !deletedIds.has(finding.id)));
        setSelectedFindings((prev) => {
          const next = new Set(prev);
          deletedIds.forEach((id) => next.delete(id));
          return next;
        });
        if (selectedFinding && deletedIds.has(selectedFinding.id)) {
          setSelectedFinding(null);
        }
      }
      if (result.failed?.length) {
        setError(
          `${result.failed[0].detail}${result.failed.length > 1 ? ` (${result.failed.length} errores)` : ""}`
        );
      }
    } catch (err) {
      setError(err.message || "No se pudieron eliminar los hallazgos");
    } finally {
      setDeletingFindings(false);
    }
  }, [selectedCount, selectedFindings, selectedFinding, projectId]);

  const handleBulkAssignSelected = useCallback(async () => {
    if (!selectedCount || !bulkAssigneeId) {
      return;
    }
    const assignee = members.find((member) => String(member.user_id) === String(bulkAssigneeId));
    if (!window.confirm(`Asignar ${selectedCount} hallazgo${selectedCount > 1 ? "s" : ""} a ${assignee?.email || "el responsable seleccionado"}?`)) {
      return;
    }

    setBulkAssigning(true);
    setError("");
    const ids = Array.from(selectedFindings);
    const failures = [];
    const updatedItems = [];
    for (const id of ids) {
      try {
        const response = await authFetch(`${API_BASE}/findings/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ assignee_user_id: Number(bulkAssigneeId) }),
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          failures.push(payload.detail || `No se pudo asignar el hallazgo #${id}`);
          continue;
        }
        updatedItems.push(await response.json());
      } catch (err) {
        failures.push(err.message || `No se pudo asignar el hallazgo #${id}`);
      }
    }

    if (updatedItems.length) {
      const updatedById = new Map(updatedItems.map((item) => [item.id, item]));
      setFindings((prev) => prev.map((finding) => updatedById.has(finding.id) ? { ...finding, ...updatedById.get(finding.id) } : finding));
      setSelectedFinding((prev) => prev && updatedById.has(prev.id) ? { ...prev, ...updatedById.get(prev.id) } : prev);
      setSelectedFindings(new Set());
      setBulkAssigneeId("");
    }
    if (failures.length) {
      setError(`${failures[0]}${failures.length > 1 ? ` (${failures.length} errores)` : ""}`);
    }
    setBulkAssigning(false);
  }, [bulkAssigneeId, members, selectedCount, selectedFindings]);

  const handleLaunchRemediationScan = useCallback(async () => {
    const findingIds = selectedFindingGroups.map((finding) => finding.id);
    if (!projectId || findingIds.length === 0) {
      setRemediationScanError("Selecciona al menos un hallazgo para ejecutar el scan.");
      return;
    }
    if (findingIds.length > 100) {
      setRemediationScanError("Puedes ejecutar hasta 100 hallazgos por scan dirigido.");
      return;
    }
    if (remediationScanPreview.incompatibleCount > 0) {
      setRemediationScanError(
        `La selección incluye ${remediationScanPreview.incompatibleCount} hallazgo${remediationScanPreview.incompatibleCount === 1 ? "" : "s"} sin origen Tenable VM, plugin ID u objetivo verificable.`
      );
      return;
    }

    setRemediationScanLaunching(true);
    setRemediationScanError("");
    try {
      const response = await authFetch(
        `${API_BASE}/projects/${projectId}/integrations/tenable-vm/remediation-scans`,
        {
          method: "POST",
          body: JSON.stringify({ finding_ids: findingIds }),
        }
      );
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = typeof payload.detail === "string"
          ? payload.detail
          : "No se pudo crear el scan dirigido en Tenable.";
        throw new Error(detail);
      }

      setRemediationScanResult(payload);
      setShowRemediationScanDialog(false);
      setSelectedFindings(new Set());
      setBulkAssigneeId("");
    } catch (err) {
      setRemediationScanError(err.message || "No se pudo crear el scan dirigido en Tenable.");
    } finally {
      setRemediationScanLaunching(false);
    }
  }, [projectId, remediationScanPreview.incompatibleCount, selectedFindingGroups]);

  const findingsFiltersActive = useMemo(() => {
    return (
      findingViewFilter !== "all" ||
      severityFilters.length > 0 ||
      findingStateFilters.length > 0 ||
      assetQueryFilter.trim() !== "" ||
      ownerFilters.length > 0 ||
      riskLevelFilters.length > 0 ||
      attackTacticFilters.length > 0 ||
      attackTechniqueFilter.trim() !== "" ||
      findingDateFrom !== "" ||
      findingDateTo !== "" ||
      findingDateField !== "last_seen_at" ||
      findingSearch.trim() !== ""
    );
  }, [
    findingViewFilter,
    severityFilters,
    findingStateFilters,
    assetQueryFilter,
    ownerFilters,
    riskLevelFilters,
    attackTacticFilters,
    attackTechniqueFilter,
    findingDateFrom,
    findingDateTo,
    findingDateField,
    findingSearch,
  ]);

  const allTemplates = useMemo(() => {
    return [
      ...manualTemplates,
      ...customTemplates.map((item) => ({ ...item, group: "Personalizadas" })),
    ];
  }, [customTemplates]);

  const filteredTemplates = useMemo(() => {
    const query = findingTemplateQuery.trim().toLowerCase();
    if (!query) {
      return allTemplates;
    }
    return allTemplates.filter((template) => {
      return [template.title, template.cwe, template.owasp, template.group]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(query);
    });
  }, [findingTemplateQuery, allTemplates]);

  useKeyboardShortcut("n", () => setShowFindingModal(true), {
    enabled: Boolean(projectId),
  });
  useKeyboardShortcut("i", () => {
    setShowImportWizard(true);
    setImportStep(1);
  }, {
    enabled: Boolean(projectId),
  });
  useKeyboardShortcut("e", () => {
    const exportBtn = document.querySelector("[data-shortcut-export]");
    if (exportBtn) exportBtn.click();
  }, {
    enabled: Boolean(projectId),
  });

  async function handleFindingStatusSave() {
    if (!selectedFinding || !user) {
      return;
    }
    const ids = selectedFinding.ids?.length ? selectedFinding.ids : [selectedFinding.id];
    try {
      await Promise.all(
        ids.map((id) =>
          authFetch(`${API_BASE}/findings/${id}`, {
            method: "PATCH",
            body: JSON.stringify({
              status: selectedFindingStatus,
              severity: selectedFindingSeverity,
            }),
          })
        )
      );
      setFindings((prev) =>
        prev.map((finding) =>
          ids.includes(finding.id)
            ? { ...finding, status: selectedFindingStatus, severity: selectedFindingSeverity }
            : finding
        )
      );
      setSelectedFinding((prev) => (
        prev ? { ...prev, status: selectedFindingStatus, severity: selectedFindingSeverity } : prev
      ));
    } catch (err) {
      setError(err.message || "No se pudo actualizar el hallazgo");
    }
  }

  async function handleFindingAssigneeSave() {
    if (!selectedFinding || !user) {
      return;
    }
    const assigneeId = selectedFindingAssignee ? Number(selectedFindingAssignee) : null;
    const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}`, {
      method: "PATCH",
      body: JSON.stringify({ assignee_user_id: assigneeId }),
    });
    if (response.ok) {
      const data = await response.json();
      setFindings((prev) =>
        prev.map((finding) => (finding.id === data.id ? { ...finding, ...data } : finding))
      );
      setSelectedFinding((prev) => (prev ? { ...prev, assignee_user_id: data.assignee_user_id } : prev));
      return;
    }
    const errorPayload = await response.json().catch(() => ({}));
    setError(errorPayload.detail || "No se pudo asignar el hallazgo");
  }

  async function handleFindingCommentSubmit(event) {
    event.preventDefault();
    if (!selectedFinding || !user || !newFindingComment.trim()) {
      return;
    }
    const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}/comments`, {
      method: "POST",
      body: JSON.stringify({ message: newFindingComment.trim() }),
    });
    if (response.ok) {
      const data = await response.json();
      setFindingComments((prev) => [...prev, data]);
      setNewFindingComment("");
      return;
    }
    const errorPayload = await response.json().catch(() => ({}));
    setError(errorPayload.detail || "No se pudo agregar el comentario");
  }

  async function handleGenerateAiRemediation() {
    if (!selectedFinding || !user) {
      return;
    }
    setAiGenerating(true);
    setError("");
    try {
      const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}/ai-remediations/generate`, {
        method: "POST",
        body: JSON.stringify({
          notes: aiNotes.trim() || undefined,
          provider: aiProvider || undefined,
          model: providerUsesModel(aiProvider) ? (aiModel.trim() || undefined) : undefined,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo generar la recomendacion IA");
      }
      const data = await response.json();
      setAiRemediations((prev) => [data, ...prev]);
      setAiNotes("");
    } catch (err) {
      setError(err.message || "No se pudo generar la recomendacion IA");
    } finally {
      setAiGenerating(false);
    }
  }

  async function handleRegenerateAiRemediation(recommendationId) {
    if (!selectedFinding || !user) {
      return;
    }
    setAiGenerating(true);
    setError("");
    try {
      const response = await authFetch(`${API_BASE}/ai-remediations/${recommendationId}/regenerate`, {
        method: "POST",
        body: JSON.stringify({
          notes: aiNotes.trim() || undefined,
          provider: aiProvider || undefined,
          model: providerUsesModel(aiProvider) ? (aiModel.trim() || undefined) : undefined,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo regenerar la recomendacion IA");
      }
      const data = await response.json();
      setAiRemediations((prev) => [data, ...prev]);
      setAiNotes("");
    } catch (err) {
      setError(err.message || "No se pudo regenerar la recomendacion IA");
    } finally {
      setAiGenerating(false);
    }
  }

  async function handleReviewAiRemediation(recommendationId, status) {
    if (!selectedFinding || !user) {
      return;
    }
    setAiReviewLoading(true);
    setError("");
    try {
      const response = await authFetch(`${API_BASE}/ai-remediations/${recommendationId}/review`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo revisar la recomendacion IA");
      }
      const data = await response.json();
      setAiRemediations((prev) => prev.map((item) => (item.id === data.id ? data : item)));
    } catch (err) {
      setError(err.message || "No se pudo revisar la recomendacion IA");
    } finally {
      setAiReviewLoading(false);
    }
  }

  function handleExportAiRemediationPdf(recommendation) {
    if (!selectedFinding) {
      return;
    }
    const asset = assetMap.get(selectedFinding.asset_id);
    const html = buildRemediationPdfHtml({
      finding: selectedFinding,
      recommendation,
      asset,
      assetName: getAssetDisplayName(asset),
      assetUri: getAssetUriLabel(asset),
    });
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const pdfWindow = window.open(objectUrl, "_blank", "width=1024,height=768");
    if (!pdfWindow) {
      setError("El navegador bloqueo la ventana del PDF. Habilita popups e intenta de nuevo.");
      URL.revokeObjectURL(objectUrl);
      return;
    }

    const triggerPrint = () => {
      try {
        pdfWindow.focus();
        pdfWindow.print();
      } catch {
        setError("No se pudo abrir el dialogo de impresion para exportar PDF.");
      } finally {
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 2000);
      }
    };

    pdfWindow.addEventListener("load", () => {
      window.setTimeout(triggerPrint, 180);
    }, { once: true });
  }

  function handleAiProviderChange(nextProvider) {
    const nextModel = providerUsesModel(nextProvider) ? defaultModelForProvider(nextProvider) : "";
    setAiProvider(nextProvider);
    setAiCustomModel(false);
    setAiModel(nextModel);
  }

  function handleAiModelSelect(nextValue) {
    if (nextValue === "__custom__") {
      setAiCustomModel(true);
      setAiModel("");
      return;
    }
    setAiCustomModel(false);
    setAiModel(nextValue);
  }

  async function handleManualFindingSubmit(event) {
    event.preventDefault();
    if (!manualFindingForm.asset_id || !manualFindingForm.title || !manualFindingForm.severity) {
      setError("Completa activo, titulo y severidad");
      return;
    }
    const payload = {
      asset_id: Number(manualFindingForm.asset_id),
      title: manualFindingForm.title,
      severity: manualFindingForm.severity,
      status: manualFindingForm.status,
      cwe: manualFindingForm.cwe || undefined,
      owasp: manualFindingForm.owasp || undefined,
      description: manualFindingForm.description || undefined,
      recommendation: manualFindingForm.recommendation || undefined,
      references: manualFindingForm.references || undefined,
      rule_id: manualFindingForm.rule_id || "manual",
      assignee_user_id: manualFindingForm.assignee_user_id
        ? Number(manualFindingForm.assignee_user_id)
        : undefined,
    };
    const response = await authFetch(`${API_BASE}/findings/manual`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (response.ok) {
      const data = await response.json();
      setFindings((prev) => [...prev, data]);
      setShowFindingModal(false);
      setManualFindingForm({
        asset_id: "",
        title: "",
        severity: "medium",
        status: "open",
        cwe: "",
        owasp: "",
        description: "",
        recommendation: "",
        references: "",
        rule_id: "manual",
        assignee_user_id: "",
      });
      return;
    }
    const errorPayload = await response.json().catch(() => ({}));
    setError(errorPayload.detail || "No se pudo crear el hallazgo manual");
  }

  async function handleTemplateCreate(event) {
    event.preventDefault();
    if (!orgId || !templateForm.title || !templateForm.severity) {
      setError("Completa titulo y severidad para la plantilla");
      return;
    }
    const payload = {
      org_id: Number(orgId),
      title: templateForm.title,
      severity: templateForm.severity,
      cwe: templateForm.cwe || undefined,
      owasp: templateForm.owasp || undefined,
      description: templateForm.description || undefined,
    };
    const response = await authFetch(`${API_BASE}/templates`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (response.ok) {
      const data = await response.json();
      setCustomTemplates((prev) => [data, ...prev]);
      setTemplateForm({ title: "", severity: "medium", cwe: "", owasp: "", description: "" });
      return;
    }
    const errorPayload = await response.json().catch(() => ({}));
    setError(errorPayload.detail || "No se pudo crear la plantilla");
  }

  function applyTemplate(template) {
    setManualFindingForm((prev) => ({
      ...prev,
      title: template.title,
      severity: template.severity,
      cwe: template.cwe || "",
      owasp: template.owasp || "",
      description: template.description || "",
      rule_id: template.cwe || template.owasp || "manual",
    }));
    setFindingModalTab("manual");
  }

  function generatePreview() {
    const errors = [];
    const assetMapLocal = new Map();
    const findingsList = [];
    const mappedFields = Object.values(importColumnMap);
    if (!mappedFields.includes("title")) errors.push('El campo "Titulo" es obligatorio');
    if (!mappedFields.includes("severity")) errors.push('El campo "Severidad" es obligatorio');
    const hasAssetNameMapped = mappedFields.includes("asset_name");
    if (errors.length > 0) {
      setImportErrors(errors);
      return;
    }

    const reverseMap = {};
    Object.entries(importColumnMap).forEach(([fileCol, sysField]) => {
      reverseMap[sysField] = fileCol;
    });

    importRawData.forEach((row, index) => {
      const getValue = (field) => {
        const col = reverseMap[field];
        return col ? String(row[col] || "").trim() : IMPORT_FIELDS[field]?.default || "";
      };

      let assetName = getValue("asset_name");
      let assetUri = getValue("asset_uri") || assetName;
      if (!hasAssetNameMapped) {
        if (importDefaultAssetId) {
          const existingAsset = assets.find(
            (asset) => String(asset.id) === String(importDefaultAssetId)
          );
          assetName = existingAsset?.name || "Importacion";
          assetUri = existingAsset?.uri || assetName;
        } else {
          const today = new Date().toISOString().split("T")[0];
          assetName = `Importacion ${today}`;
          assetUri = assetName;
        }
      }
      const assetKey = `${assetName}||${assetUri}`;
      let severity = getValue("severity").toLowerCase();
      const numericScore = Number.parseFloat(severity);
      if (!Number.isNaN(numericScore)) {
        if (numericScore >= 9.0) severity = "critical";
        else if (numericScore >= 7.0) severity = "high";
        else if (numericScore >= 4.0) severity = "medium";
        else if (numericScore > 0) severity = "low";
        else severity = "info";
      }
      const sevNormalize = {
        critica: "critical",
        alta: "high",
        media: "medium",
        baja: "low",
        informativa: "info",
        critical: "critical",
        high: "high",
        medium: "medium",
        low: "low",
        info: "info",
      };
      severity = sevNormalize[severity] || "medium";

      if (assetName && !assetMapLocal.has(assetKey)) {
        const existingAsset = assets.find(
          (asset) => asset.name === assetName && (asset.uri === assetUri || !assetUri)
        );
        assetMapLocal.set(assetKey, {
          name: assetName,
          uri: assetUri,
          type: getValue("asset_type") || "web_app",
          owner_email: getValue("owner_email") || "",
          exists: Boolean(existingAsset) || Boolean(importDefaultAssetId),
          existingId: importDefaultAssetId ? Number(importDefaultAssetId) : existingAsset?.id || null,
        });
      }

      findingsList.push({
        _row: index + 1,
        title: getValue("title"),
        severity,
        status: getValue("status") || "open",
        description: getValue("description"),
        cwe: getValue("cwe"),
        owasp_category: getValue("owasp_category"),
        cvss_score: getValue("cvss_score"),
        occurrences: Number(getValue("occurrences")) || 1,
        tags: getValue("tags"),
        pentester_email: getValue("pentester_email"),
        _assetKey: assetKey,
        _assetName: assetName,
      });
    });

    const invalidRows = findingsList.filter((finding) => !finding.title);
    if (invalidRows.length > 0) {
      errors.push(`${invalidRows.length} filas sin titulo (seran omitidas)`);
    }

    setImportErrors(errors);
    setImportPreview({
      assets: Array.from(assetMapLocal.values()),
      findings: findingsList.filter((finding) => finding.title),
    });
  }

  async function executeImportFallback() {
    const results = { assetsCreated: 0, assetsReused: 0, findingsCreated: 0, errors: [] };
    const assetIdMap = new Map();
    for (const asset of importPreview.assets) {
      if (asset.exists && asset.existingId) {
        assetIdMap.set(`${asset.name}||${asset.uri}`, asset.existingId);
        results.assetsReused += 1;
        continue;
      }
      try {
        const resp = await authFetch(`${API_BASE}/assets`, {
          method: "POST",
          body: JSON.stringify({
            project_id: projectId,
            name: asset.name,
            uri: asset.uri,
            type: asset.type,
            owner_email: asset.owner_email || "",
            environment: "prod",
            criticality: "media",
          }),
        });
        if (!resp.ok) {
          throw new Error(await resp.text());
        }
        const newAsset = await resp.json();
        assetIdMap.set(`${asset.name}||${asset.uri}`, newAsset.id);
        results.assetsCreated += 1;
      } catch (err) {
        results.errors.push(`Error creando activo "${asset.name}": ${err.message}`);
      }
    }

    for (const finding of importPreview.findings) {
      const assetId = assetIdMap.get(finding._assetKey);
      if (!assetId) {
        results.errors.push(`Fila ${finding._row}: No se pudo vincular al activo "${finding._assetName}"`);
        continue;
      }
      try {
        const resp = await authFetch(`${API_BASE}/findings/manual`, {
          method: "POST",
          body: JSON.stringify({
            asset_id: assetId,
            title: finding.title,
            severity: finding.severity,
            status: finding.status,
            description: finding.description,
            cwe: finding.cwe,
            owasp: finding.owasp_category,
          }),
        });
        if (!resp.ok) {
          throw new Error(await resp.text());
        }
        results.findingsCreated += 1;
      } catch (err) {
        results.errors.push(`Fila ${finding._row}: Error creando "${finding.title}": ${err.message}`);
      }
    }
    return results;
  }

  async function reloadAssetsAndFindings() {
    if (!projectId) {
      return;
    }
    try {
      const [assetsData, findingsData] = await Promise.all([
        fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
        fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
      ]);
      setAssets(assetsData);
      setFindings(findingsData);
    } catch (err) {
      setError(err.message || "No se pudieron actualizar los datos");
    }
  }

  async function executeImport() {
    setImportLoading(true);
    try {
      const payload = {
        project_id: Number(projectId),
        assets: importPreview.assets.map((asset) => ({
          name: asset.name,
          uri: asset.uri,
          type: asset.type,
          owner_email: asset.owner_email,
          environment: "prod",
          criticality: "media",
        })),
        findings: importPreview.findings.map((finding) => ({
          title: finding.title,
          severity: finding.severity,
          status: finding.status,
          description: finding.description,
          cwe: finding.cwe,
          owasp: finding.owasp_category,
          cvss_score: finding.cvss_score ? Number(finding.cvss_score) : null,
          asset_ref: finding._assetName,
          pentester_email: finding.pentester_email,
          occurrences: finding.occurrences,
          tags: finding.tags ? finding.tags.split(",").map((tag) => tag.trim()) : [],
        })),
      };

      const response = await authFetch(`${API_BASE}/import/bulk`, {
        method: "POST",
        body: JSON.stringify(payload),
      });

      let results;
      if (!response.ok) {
        results = await executeImportFallback();
      } else {
        const data = await response.json();
        results = {
          assetsCreated: data.assets_created,
          assetsReused: data.assets_reused,
          findingsCreated: data.findings_created,
          errors: data.errors || [],
        };
      }

      setImportResult(results);
      setImportStep(4);
      reloadAssetsAndFindings();
    } catch (err) {
      setImportResult({
        assetsCreated: 0,
        assetsReused: 0,
        findingsCreated: 0,
        errors: [`Error general: ${err.message}`],
      });
      setImportStep(4);
    } finally {
      setImportLoading(false);
    }
  }

  function resetImportWizard() {
    setShowImportWizard(false);
    setImportStep(1);
    setImportFile(null);
    setImportRawData([]);
    setImportColumnMap({});
    setImportPreview({ assets: [], findings: [] });
    setImportResult(null);
    setImportErrors([]);
    setImportDefaultAssetId("");
  }

  async function fetchVulnSearch(query, setResults, setLoading) {
    if (!query.trim()) {
      setResults([]);
      return;
    }
    setLoading(true);
    try {
      const response = await authFetch(
        `${API_BASE}/vulndb/search?q=${encodeURIComponent(query)}&limit=15`
      );
      if (!response.ok) {
        setResults([]);
        return;
      }
      const data = await response.json();
      setResults(unwrapItems(data));
    } catch (err) {
      setResults([]);
      setError(err.message || "No se pudo buscar en el catalogo");
    } finally {
      setLoading(false);
    }
  }

  async function handleCatalogSelect(entryId) {
    try {
      const response = await authFetch(`${API_BASE}/vulndb/${entryId}`);
      if (!response.ok) {
        return;
      }
      const entry = await response.json();
      setCatalogDetail(entry);
      if (showFindingModal) {
        setSelectedCatalogEntry(entry);
        setVulnSearchQuery(entry.cve_id || entry.name || "");
        setShowVulnDropdown(false);
        const extraDetails = [
          entry.recommendation ? `Recomendacion: ${entry.recommendation}` : "",
          entry.references ? `Referencias:\n${entry.references}` : "",
        ]
          .filter(Boolean)
          .join("\n\n");
        setManualFindingForm((prev) => ({
          ...prev,
          title: entry.name || prev.title,
          severity: entry.severity || prev.severity,
          cwe: entry.cwe_name || entry.cwe_id || prev.cwe,
          owasp: prev.owasp,
          description: [entry.description || "", extraDetails].filter(Boolean).join("\n\n"),
          recommendation: entry.recommendation || prev.recommendation,
          references: entry.references || prev.references,
          rule_id: entry.cve_id || prev.rule_id,
        }));
      }
    } catch (err) {
      setError(err.message || "No se pudo cargar la vulnerabilidad");
    }
  }

  async function loadCatalogStats() {
    try {
      const response = await authFetch(`${API_BASE}/vulndb/stats`);
      if (!response.ok) {
        return;
      }
      const data = await response.json();
      setCatalogStats(data);
    } catch (err) {
      setError(err.message || "No se pudieron cargar las metricas del catalogo");
    }
  }

  async function handleCatalogImport() {
    if (!catalogImportFile) {
      return;
    }
    setCatalogImportLoading(true);
    setCatalogImportError("");
    setCatalogImportResult(null);
    try {
      const formData = new FormData();
      formData.append("file", catalogImportFile);
      const response = await authFetch(`${API_BASE}/vulndb/import`, {
        method: "POST",
        body: formData,
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "Error importando catalogo");
      }
      const data = await response.json();
      setCatalogImportResult(data);
      loadCatalogStats();
    } catch (err) {
      setCatalogImportError(err.message || "Error importando catalogo");
    } finally {
      setCatalogImportLoading(false);
    }
  }

  async function handleCatalogTemplateSubmit(event) {
    event.preventDefault();
    if (!catalogTemplateForm.name) {
      return;
    }
    try {
      const response = await authFetch(`${API_BASE}/vulndb`, {
        method: "POST",
        body: JSON.stringify({
          ...catalogTemplateForm,
          base_score: catalogTemplateForm.base_score
            ? Number(catalogTemplateForm.base_score)
            : null,
          cwe_id: catalogTemplateForm.cwe_id ? Number(catalogTemplateForm.cwe_id) : null,
          source: "manual",
          is_template: true,
        }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo crear la plantilla");
      }
      setCatalogTemplateForm({
        name: "",
        cve_id: "",
        severity: "medium",
        base_score: "",
        cvss_vector: "",
        cwe_id: "",
        cwe_name: "",
        description: "",
        recommendation: "",
        references: "",
        exploit_available: false,
      });
      loadCatalogStats();
    } catch (err) {
      setError(err.message || "No se pudo crear la plantilla");
    }
  }

  function resetCatalogModal() {
    setShowCatalogModal(false);
    setCatalogTab("explore");
    setCatalogQuery("");
    setCatalogResults([]);
    setCatalogDetail(null);
    setCatalogImportFile(null);
    setCatalogImportResult(null);
    setCatalogImportError("");
  }

  function handleExport(format) {
    setShowFindingTools(false);
    if (!projectId) {
      return;
    }
    const exportData = visibleFindings.map((finding) => {
      const asset = assets.find((item) => item.id === finding.asset_id);
      return {
        title: finding.title,
        severity: finding.severity,
        status: finding.status,
        description: finding.description || "",
        cwe: finding.cwe || "",
        owasp_category: finding.owasp || "",
        cvss_score: finding.cvss_score || "",
        asset_name: asset?.name || "",
        asset_uri: asset?.uri || "",
        asset_type: asset?.type || "",
        owner_email: asset?.owner_email || "",
        pentester_email: "",
        occurrences: finding.occurrences || 1,
        tags: "",
        created_at: "",
        updated_at: "",
      };
    });
    const projectName =
      projects.find((project) => String(project.id) === String(projectId))?.name || "proyecto";
    const timestamp = new Date().toISOString().split("T")[0];
    const filename = `vulninventory_${projectName}_${timestamp}`;
    if (format === "csv") {
      exportCSV(exportData, filename);
    } else if (format === "json") {
      exportJSON(exportData, filename);
    }
  }

  if (!projectId) {
    return (
      <EmptyState
        icon="findings"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para acceder a hallazgos."
      />
    );
  }

  return (
    <section className={`findings-detail ${selectedFinding ? "has-drawer" : ""}`}>
      <div className="findings-header">
        <div>
          <div className="findings-title-row">
            <svg className="findings-title-icon" viewBox="0 0 24 24" aria-hidden="true">
              <path
                d="M12 3l7 3v5c0 4.4-3 8.4-7 10-4-1.6-7-5.6-7-10V6l7-3Z"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinejoin="round"
              />
              <path
                d="M9.5 12.5 11 14l3.5-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <h2 className="findings-title-heading">Hallazgos</h2>
          </div>
          <p className="findings-subtitle">Backlog técnico del proyecto con origen, categoría operativa y contexto por activo.</p>
        </div>
        <div className="findings-header-actions">
          <span className="badge badge-accent">{visibleFindings.length} visibles</span>
          {selectedCount > 0 && (
            <span className="badge badge-info">{selectedCount} seleccionados</span>
          )}
          {visibleFindings.length > 0 && (
            <button
              className="btn btn-secondary"
              type="button"
              onClick={selectVisibleFindings}
              disabled={allSelected}
              title="Selecciona todos los hallazgos visibles con los filtros actuales"
            >
              Seleccionar visibles
            </button>
          )}
          <button
            className="btn btn-secondary findings-run-scan"
            type="button"
            onClick={() => {
              setRemediationScanError("");
              setRemediationScanResult(null);
              setShowRemediationScanDialog(true);
            }}
            disabled={selectedCount === 0 || remediationScanLaunching || !canLaunchRemediationScan}
            title={
              !canLaunchRemediationScan
                ? "Se requiere rol owner o admin para ejecutar scans en Tenable"
                : selectedCount === 0
                  ? "Selecciona uno o más hallazgos"
                  : "Crear y lanzar un Remediation Scan en Tenable"
            }
          >
            <svg viewBox="0 0 20 20" aria-hidden="true">
              <circle cx="10" cy="10" r="7" fill="none" stroke="currentColor" strokeWidth="1.4" />
              <path d="m8.2 6.7 5 3.3-5 3.3V6.7Z" fill="currentColor" />
            </svg>
            {remediationScanLaunching ? "Lanzando..." : "Ejecutar scan"}
          </button>
          {selectedCount > 0 && (
            <button
              className="btn btn-danger"
              type="button"
              onClick={handleDeleteSelected}
              disabled={deletingFindings || remediationScanLaunching}
            >
              🗑️ Borrar
            </button>
          )}
          <button
            className="btn btn-primary"
            type="button"
            onClick={() => setShowFindingModal(true)}
            title="Nuevo hallazgo (N)"
          >
            + Nuevo hallazgo
            <kbd className="btn-shortcut-hint">N</kbd>
          </button>
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => setShowFindingTools((prev) => !prev)}
            title="Herramientas"
            data-shortcut-export
          >
            🧰 Herramientas
            <kbd className="btn-shortcut-hint">E</kbd>
          </button>
        </div>
      </div>

      {remediationScanResult && (
        <div className="findings-scan-feedback" role="status">
          <div>
            <strong>Scan de remediación lanzado en Tenable</strong>
            <span>
              Scan #{remediationScanResult.remote_scan_id} · {remediationScanResult.targets?.length || 0} objetivo
              {(remediationScanResult.targets?.length || 0) === 1 ? "" : "s"} · {remediationScanResult.plugin_ids?.length || 0} plugin
              {(remediationScanResult.plugin_ids?.length || 0) === 1 ? "" : "s"} · Scanner {remediationScanResult.scanner_name}
            </span>
          </div>
          <button className="btn btn-ghost" type="button" onClick={() => setRemediationScanResult(null)}>
            Cerrar
          </button>
        </div>
      )}

      {selectedCount > 0 && (
        <div className="card findings-bulk-panel">
          <div className="findings-bulk-info">
            <strong>{selectedCount} hallazgo{selectedCount > 1 ? "s" : ""} seleccionado{selectedCount > 1 ? "s" : ""}</strong>
            <span>Busca una IP/activo, usa “Seleccionar visibles” y asigna todos al mismo responsable.</span>
          </div>
          <select
            className="form-select findings-bulk-select"
            value={bulkAssigneeId}
            onChange={(event) => setBulkAssigneeId(event.target.value)}
          >
            <option value="">Seleccionar responsable</option>
            {members.map((member) => (
              <option key={member.user_id} value={String(member.user_id)}>
                {member.email} ({getRoleLabel(member.role)})
              </option>
            ))}
          </select>
          <button
            className="btn btn-primary"
            type="button"
            onClick={handleBulkAssignSelected}
            disabled={bulkAssigning || !bulkAssigneeId}
          >
            {bulkAssigning ? "Asignando..." : "Asignar seleccionados"}
          </button>
          <button
            className="btn btn-ghost"
            type="button"
            onClick={clearSelectedFindings}
            disabled={bulkAssigning || remediationScanLaunching}
          >
            Limpiar seleccion
          </button>
        </div>
      )}

      {showFindingTools && (
        <div className="card findings-tools-panel">
          <button className="btn btn-secondary" type="button" onClick={() => handleExport("csv")}>
            📄 Exportar CSV
          </button>
          <button className="btn btn-secondary" type="button" onClick={() => handleExport("json")}>
            📋 Exportar JSON
          </button>
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => {
              setShowImportWizard(true);
              setImportStep(1);
              setShowFindingTools(false);
            }}
          >
            📥 Importar
          </button>
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => {
              setShowCatalogModal(true);
              setShowFindingTools(false);
            }}
          >
            📚 Catálogo
          </button>
        </div>
      )}

      <div className="card findings-filters">
        <MultiSelectFilter
          label="Severidad"
          options={SEVERITY_FILTER_OPTIONS}
          selectedValues={severityFilters}
          onChange={setSeverityFilters}
          allLabel="Todas"
        />
        <MultiSelectFilter
          label="Estado"
          options={FINDING_STATE_OPTIONS}
          selectedValues={findingStateFilters}
          onChange={setFindingStateFilters}
        />
        <div className="form-group">
          <label className="form-label">Activo / IP</label>
          <input
            className="form-input"
            type="text"
            placeholder="Buscar por hostname, nombre o IP"
            value={assetQueryFilter}
            onChange={(event) => setAssetQueryFilter(event.target.value)}
          />
        </div>
        <MultiSelectFilter
          label="Responsable"
          options={ownerFilterOptions}
          selectedValues={ownerFilters}
          onChange={setOwnerFilters}
        />
        <MultiSelectFilter
          label="Riesgo ATT&CK"
          options={RISK_LEVEL_FILTER_OPTIONS}
          selectedValues={riskLevelFilters}
          onChange={setRiskLevelFilters}
        />
        <MultiSelectFilter
          label="Táctica ATT&CK"
          options={attackTacticOptions}
          selectedValues={attackTacticFilters}
          onChange={setAttackTacticFilters}
          allLabel="Todas"
        />
        <div className="form-group">
          <label className="form-label">Técnica ATT&CK</label>
          <input
            className="form-input"
            type="text"
            placeholder="Ej: T1190 o Exploit Public-Facing"
            value={attackTechniqueFilter}
            onChange={(event) => setAttackTechniqueFilter(event.target.value)}
          />
        </div>
        <div className="form-group">
          <label className="form-label">Fecha por</label>
          <select className="form-select" value={findingDateField} onChange={(event) => setFindingDateField(event.target.value)}>
            {FINDING_DATE_FIELD_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Desde</label>
          <input className="form-input" type="date" value={findingDateFrom} onChange={(event) => setFindingDateFrom(event.target.value)} />
        </div>
        <div className="form-group">
          <label className="form-label">Hasta</label>
          <input className="form-input" type="date" value={findingDateTo} onChange={(event) => setFindingDateTo(event.target.value)} />
        </div>
        <div className="form-group findings-search">
          <label className="form-label">Buscar</label>
          <div className="findings-search-input search-input-wrapper">
            <svg className="findings-search-icon" viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" strokeWidth="1.5" />
              <path d="M20 20l-3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <input
              className="form-input"
              type="text"
              placeholder="título, regla, activo, responsable (separa varios con comas)"
              value={findingSearch}
              onChange={(event) => setFindingSearch(event.target.value)}
              data-shortcut-search
            />
            <kbd className="search-shortcut-hint">/</kbd>
          </div>
        </div>
      </div>

      <div className="findings-view-switcher" role="tablist" aria-label="Vista operativa de hallazgos">
        {FINDING_VIEW_OPTIONS.map((option) => (
          <button
            key={option.value}
            type="button"
            className={`findings-view-chip ${findingViewFilter === option.value ? "findings-view-chip--active" : ""}`}
            onClick={() => setFindingViewFilter(option.value)}
          >
            <span>{option.label}</span>
            <strong>{findingViewCounts[option.value] ?? 0}</strong>
          </button>
        ))}
      </div>

      <div className="findings-view-summary">
        <strong>{activeFindingView.label}</strong>
        <span>{activeFindingView.description}</span>
      </div>

      {error ? (
        <EmptyState
          icon="error"
          title="No pudimos cargar los hallazgos"
          description={`Reintenta la consulta del proyecto. ${error}`}
          action={{ label: "Reintentar", onClick: handleRetry }}
          secondaryAction={{ label: "Cerrar", onClick: () => setError("") }}
        />
      ) : findingsLoading ? (
        <FindingsTableSkeleton />
      ) : visibleFindings.length === 0 ? (
        findingsFiltersActive ? (
          <EmptyState
            icon="search"
            title="Sin resultados"
            description="No se encontraron hallazgos con los filtros seleccionados. Prueba ajustando la vista o los criterios de búsqueda."
            action={{
              label: "Limpiar filtros",
              onClick: () => {
                setSeverityFilters([]);
                setFindingStateFilters([]);
                setAssetQueryFilter("");
                setOwnerFilters([]);
                setRiskLevelFilters([]);
                setAttackTacticFilters([]);
                setAttackTechniqueFilter("");
                setFindingViewFilter("all");
                setFindingDateField("last_seen_at");
                setFindingDateFrom("");
                setFindingDateTo("");
                setFindingSearch("");
              },
            }}
          />
        ) : (
          <EmptyState
            icon="findings"
            title="No hay hallazgos"
            description="Este proyecto aún no tiene hallazgos registrados. Crea uno manualmente, importa desde un archivo, o ejecuta un escaneo."
            action={{ label: "+ Nuevo hallazgo", onClick: () => setShowFindingModal(true) }}
            secondaryAction={{ label: "Importar", onClick: () => { setShowImportWizard(true); setImportStep(1); } }}
          />
        )
      ) : (
        <div className="table-container findings-table-wrap">
          <table className="table findings-table">
            <thead>
              <tr>
                <th className="findings-select-cell">
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={toggleSelectAll}
                    aria-label="Seleccionar todos"
                  />
                </th>
                <th>Severidad</th>
                <th>Probabilidad</th>
                <th>Impacto</th>
                <th>Hallazgo</th>
                <th>Activo</th>
                <th>IP / URI</th>
                <th>Origen</th>
                <th>Estado de datos</th>
                <th>Estado</th>
                <th>Contexto</th>
                <th>Ocurrencias</th>
              </tr>
            </thead>
            <tbody>
              {visibleFindings.map((finding) => {
                const asset = assetMap.get(finding.asset_id);
                const contextChips = getFindingContextChips(asset);
                const dataStatus = getFindingDataStatus(asset);
                const sourceLabel = getFindingSourceLabel(finding, asset, scanToolMap);
                const attackTechniqueId = finding.attack_primary_technique_id;
                const probability = getFindingProbability(finding, asset);
                const impact = getFindingImpact(finding, asset);
                return (
                <tr
                  key={finding.id}
                  className={`findings-row ${selectedFinding?.id === finding.id ? "findings-row--active" : ""} ${
                    selectedFindings.has(finding.id) ? "findings-row--selected" : ""
                  }`}
                  onClick={() => setSelectedFinding(finding)}
                >
                  <td className="findings-select-cell" onClick={(event) => event.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selectedFindings.has(finding.id)}
                      onChange={() => toggleSelectFinding(finding.id)}
                      aria-label={`Seleccionar hallazgo ${finding.title}`}
                    />
                  </td>
                  <td>
                    <span className={`badge badge-${finding.severity}`}>
                      {severityLabels[finding.severity] || finding.severity}
                    </span>
                  </td>
                  <td>
                    <span className={`findings-risk-chip findings-risk-chip--${probability.tone}`} title={`Probabilidad estimada ${probability.score}%`}>
                      {probability.label}
                    </span>
                  </td>
                  <td>
                    <span className={`findings-risk-chip findings-risk-chip--${impact.tone}`} title={`Impacto estimado ${impact.score}%`}>
                      {impact.label}
                    </span>
                  </td>
                  <td className="findings-title-cell">
                    <div className="findings-title">
                      <span className="findings-title-text">{finding.title}</span>
                      {finding.cwe && (
                        <span className="cve-id">{finding.cwe}</span>
                      )}
                      {!finding.cwe && attackTechniqueId && (
                        <span className="cve-id">{attackTechniqueId}</span>
                      )}
                    </div>
                  </td>
                  <td>
                    <span className="findings-asset-name">
                      {getAssetDisplayName(asset) || finding.asset_id}
                    </span>
                  </td>
                  <td className="findings-uri-cell">
                    <span className="file-path" title={getAssetUriLabel(asset)}>{getAssetUriLabel(asset)}</span>
                  </td>
                  <td>
                    <span className={`findings-origin-chip ${sourceLabel.startsWith("Tenable") ? "findings-origin-chip--tenable" : "findings-origin-chip--manual"}`}>
                      {sourceLabel}
                    </span>
                  </td>
                  <td>
                    <span className={`findings-data-state findings-data-state--${dataStatus.tone}`}>
                      {dataStatus.label}
                    </span>
                  </td>
                  <td>
                    <span className={`findings-status findings-status--${getFindingStateValue(finding).replace("_", "-")}`}>
                      {getFindingStateLabel(getFindingStateValue(finding))}
                    </span>
                  </td>
                  <td className="findings-context-cell">
                    {contextChips.length ? (
                      <div className="findings-context-tags">
                        {contextChips.slice(0, 2).map((chip) => (
                          <span key={`${finding.id}-${chip}`} className="findings-context-tag">{chip}</span>
                        ))}
                        {contextChips.length > 2 ? (
                          <span className="findings-context-tag findings-context-tag--more">+{contextChips.length - 2}</span>
                        ) : null}
                      </div>
                    ) : (
                      <span className="findings-text-muted">Sin contexto</span>
                    )}
                  </td>
                  <td className="findings-occurrences">{finding.occurrences}</td>
                </tr>
              )})}
            </tbody>
          </table>
        </div>
      )}

      {selectedFinding && typeof document !== "undefined" && createPortal(
        <aside key={selectedFinding.id} className="findings-drawer" ref={drawerRef}>
          <div className="findings-drawer-header">
            <div>
              <span className={`badge badge-${selectedFinding.severity}`}>
                {severityLabels[selectedFinding.severity] || selectedFinding.severity}
              </span>
              <h3 className="findings-drawer-title">{selectedFinding.title}</h3>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => setSelectedFinding(null)}>✕</button>
          </div>

          <div className="findings-drawer-body" ref={drawerBodyRef}>
            {selectedFinding.description && (
              <p className="findings-description">{selectedFinding.description}</p>
            )}
            {(selectedFinding.recommendation || selectedFinding.references) && (
              <div className="findings-recommendations">
                {selectedFinding.recommendation && (
                  <div className="findings-recommendation-block">
                    <span className="findings-meta-label">Recomendación</span>
                    <p>{selectedFinding.recommendation}</p>
                  </div>
                )}
                {selectedFinding.references && (
                  <div className="findings-recommendation-block">
                    <span className="findings-meta-label">Referencias</span>
                    <pre className="findings-references">{selectedFinding.references}</pre>
                  </div>
                )}
              </div>
            )}

            <div className="findings-ai-panel">
              <div className="findings-ai-header">
                <h4>Remediacion IA</h4>
                <span className="findings-ai-meta">
                  {aiRemediations.length ? `${aiRemediations.length} version(es)` : "Sin versiones"}
                </span>
              </div>
              <div className="findings-ai-controls">
                <textarea
                  className="form-textarea"
                  rows={2}
                  placeholder="Notas opcionales (contexto tecnico, ventana de cambio, limitaciones)"
                  value={aiNotes}
                  onChange={(event) => setAiNotes(event.target.value)}
                />
                <div className="findings-ai-inputs">
                  <select className="form-select" value={aiProvider} onChange={(event) => handleAiProviderChange(event.target.value)}>
                    {AI_PROVIDER_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>{`Proveedor: ${option.label}`}</option>
                    ))}
                  </select>
                  {!providerUsesModel(aiProvider) ? (
                    <input className="form-input" type="text" value="No aplica para este proveedor" disabled />
                  ) : (
                    <>
                      <select
                        className="form-select"
                        value={aiCustomModel ? "__custom__" : (aiModel || "")}
                        onChange={(event) => handleAiModelSelect(event.target.value)}
                      >
                        <option value="">Modelo por defecto</option>
                        {modelsForProvider(aiProvider).map((item) => (
                          <option key={item} value={item}>{item}</option>
                        ))}
                        <option value="__custom__">Personalizado...</option>
                      </select>
                      {aiCustomModel && (
                        <input
                          className="form-input"
                          type="text"
                          placeholder="Modelo personalizado"
                          value={aiModel}
                          onChange={(event) => setAiModel(event.target.value)}
                        />
                      )}
                    </>
                  )}
                  <button
                    className="btn btn-primary btn-sm"
                    type="button"
                    onClick={handleGenerateAiRemediation}
                    disabled={aiGenerating}
                  >
                    {aiGenerating ? "Generando..." : "Generar"}
                  </button>
                </div>
              </div>

              {aiRemediationsLoading ? (
                <p className="comment-empty">Cargando recomendaciones IA...</p>
              ) : aiRemediations.length === 0 ? (
                <p className="comment-empty">Aun no hay remediaciones IA para este hallazgo.</p>
              ) : (
                <div className="findings-ai-list">
                  {aiRemediations.slice(0, 3).map((recommendation) => (
                    <article key={recommendation.id} className="findings-ai-card">
                      <div className="findings-ai-card-header">
                        <span className="findings-meta-label">v{recommendation.version_number}</span>
                        <span className={`findings-status findings-status--${String(recommendation.status || "proposed").replace("_", "-")}`}>
                          {recommendation.status}
                        </span>
                      </div>
                      <p className="findings-ai-summary">{recommendation.summary}</p>
                      <ul className="findings-ai-actions">
                        {recommendation.patch_actions?.slice(0, 2).map((item, idx) => (
                          <li key={`${recommendation.id}-patch-${idx}`}>{item}</li>
                        ))}
                      </ul>
                      <details className="findings-ai-details">
                        <summary>Ver metodologia avanzada</summary>
                        <div className="findings-ai-runbook">
                          {buildRemediationRunbook(recommendation).map((section) => (
                            <section key={`${recommendation.id}-${section.key}`} className="findings-ai-runbook-section">
                              <span className="findings-meta-label">{section.label}</span>
                              <ol className="findings-ai-steps">
                                {section.items.map((item, idx) => (
                                  <li key={`${recommendation.id}-${section.key}-${idx}`}>{item}</li>
                                ))}
                              </ol>
                            </section>
                          ))}

                          {recommendation.evidence_sources?.length ? (
                            <section className="findings-ai-runbook-section">
                              <span className="findings-meta-label">Fuentes usadas por IA</span>
                              <ul className="findings-ai-steps">
                                {recommendation.evidence_sources.map((item, idx) => (
                                  <li key={`${recommendation.id}-evidence-${idx}`}>{item}</li>
                                ))}
                              </ul>
                            </section>
                          ) : null}

                          <section className="findings-ai-runbook-section">
                            <span className="findings-meta-label">Script base (revisar antes de ejecutar)</span>
                            <pre className="findings-references findings-ai-script-code">{buildExecutionScript({ finding: selectedFinding, recommendation, asset: assetMap.get(selectedFinding.asset_id) })}</pre>
                          </section>
                        </div>
                      </details>
                      <div className="findings-ai-card-footer">
                        <span className="findings-ai-meta">
                          {recommendation.generation_method}
                          {recommendation.llm_model ? ` · ${recommendation.llm_model}` : ""}
                        </span>
                        <span className="findings-ai-meta">
                          Confianza {Math.round((recommendation.confidence || 0) * 100)}%
                        </span>
                      </div>
                      <div className="findings-ai-buttons">
                        <button
                          className="btn btn-secondary btn-sm"
                          type="button"
                          onClick={() => handleExportAiRemediationPdf(recommendation)}
                        >
                          Exportar PDF
                        </button>
                        <button
                          className="btn btn-secondary btn-sm"
                          type="button"
                          onClick={() => handleRegenerateAiRemediation(recommendation.id)}
                          disabled={aiGenerating}
                        >
                          Regenerar
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          type="button"
                          onClick={() => handleReviewAiRemediation(recommendation.id, "approved")}
                          disabled={aiReviewLoading}
                        >
                          Aprobar
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          type="button"
                          onClick={() => handleReviewAiRemediation(recommendation.id, "rejected")}
                          disabled={aiReviewLoading}
                        >
                          Rechazar
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </div>

            <div className="findings-meta-grid">
              <div className="findings-meta-item">
                <span className="findings-meta-label">Origen</span>
                <span className={`findings-origin-chip ${getFindingSourceLabel(selectedFinding, assetMap.get(selectedFinding.asset_id), scanToolMap).startsWith("Tenable") ? "findings-origin-chip--tenable" : "findings-origin-chip--manual"}`}>
                  {getFindingSourceLabel(selectedFinding, assetMap.get(selectedFinding.asset_id), scanToolMap)}
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Estado de datos</span>
                <span className={`findings-data-state findings-data-state--${getFindingDataStatus(assetMap.get(selectedFinding.asset_id)).tone}`}>
                  {getFindingDataStatus(assetMap.get(selectedFinding.asset_id)).label}
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">OWASP</span>
                <span className="cve-id">{selectedFinding.owasp || "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">CWE</span>
                <span className="cve-id">{selectedFinding.cwe || "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">ATT&CK</span>
                <span className="cve-id">{selectedFinding.attack_primary_technique_id || "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Tecnica</span>
                <span>{selectedFinding.attack_primary_technique_name || "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Tacticas</span>
                <span>{selectedFinding.attack_tactics?.length ? selectedFinding.attack_tactics.join(", ") : "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Confianza ATT&CK</span>
                <span>{selectedFinding.attack_confidence != null ? `${Math.round(selectedFinding.attack_confidence * 100)}%` : "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Mitigaciones ATT&CK</span>
                <span>
                  {selectedFinding.attack_mitigations?.length
                    ? selectedFinding.attack_mitigations.slice(0, 3).join(", ")
                    : "—"}
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Riesgo compuesto</span>
                {selectedFinding.risk_score != null ? (
                  <span className={`badge badge-${selectedFinding.risk_level || "info"}`}>
                    {(selectedFinding.risk_level || "info").toUpperCase()} · {selectedFinding.risk_score}
                  </span>
                ) : (
                  <span>—</span>
                )}
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Probabilidad</span>
                <span className={`findings-risk-chip findings-risk-chip--${getFindingProbability(selectedFinding, assetMap.get(selectedFinding.asset_id)).tone}`}>
                  {getFindingProbability(selectedFinding, assetMap.get(selectedFinding.asset_id)).label} · {getFindingProbability(selectedFinding, assetMap.get(selectedFinding.asset_id)).score}%
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Impacto</span>
                <span className={`findings-risk-chip findings-risk-chip--${getFindingImpact(selectedFinding, assetMap.get(selectedFinding.asset_id)).tone}`}>
                  {getFindingImpact(selectedFinding, assetMap.get(selectedFinding.asset_id)).label} · {getFindingImpact(selectedFinding, assetMap.get(selectedFinding.asset_id)).score}%
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Activo</span>
                <span>{getAssetDisplayName(assetMap.get(selectedFinding.asset_id)) || "—"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">URI</span>
                <span className="file-path">{getAssetUriLabel(assetMap.get(selectedFinding.asset_id))}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Ocurrencias</span>
                <span className="findings-occurrences">{selectedFinding.occurrences}</span>
              </div>
            </div>

            <div className="findings-actions">
              <div className="findings-action-row">
                <div className="form-group">
                  <label className="form-label">Estado</label>
                  <select className="form-select" value={selectedFindingStatus}
                    onChange={(event) => setSelectedFindingStatus(event.target.value)}>
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {statusLabels[status] || status}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Severidad</label>
                  <select
                    className="form-select"
                    value={selectedFindingSeverity}
                    onChange={(event) => setSelectedFindingSeverity(event.target.value)}
                  >
                    {["critical", "high", "medium", "low", "info"].map((severity) => (
                      <option key={severity} value={severity}>
                        {severityLabels[severity] || severity}
                      </option>
                    ))}
                  </select>
                </div>
                <button className="btn btn-primary btn-sm" onClick={handleFindingStatusSave}>
                  Guardar
                </button>
              </div>
              <div className="findings-action-row">
                <div className="form-group">
                  <label className="form-label">Responsable</label>
                  <select className="form-select" value={selectedFindingAssignee}
                    onChange={(event) => setSelectedFindingAssignee(event.target.value)}>
                    <option value="">Sin asignar</option>
                    {members.map((member) => (
                      <option key={member.user_id} value={String(member.user_id)}>
                        {member.email} ({getRoleLabel(member.role)})
                      </option>
                    ))}
                  </select>
                </div>
                <button className="btn btn-secondary btn-sm" onClick={handleFindingAssigneeSave}>
                  Asignar
                </button>
              </div>
            </div>

            <div className="findings-comments">
              <h4>Comentarios</h4>
              {findingComments.map((comment) => (
                <div key={comment.id} className="comment-item">
                  <span className="comment-meta">
                    {members.find((member) => member.user_id === comment.user_id)?.email || "Sistema"} ·{" "}
                    {new Date(comment.created_at).toLocaleString()}
                  </span>
                  <p>{comment.message}</p>
                </div>
              ))}
              {findingComments.length === 0 && (
                <p className="comment-empty">Sin comentarios todavía.</p>
              )}
              <form onSubmit={handleFindingCommentSubmit} className="comment-form">
                <input
                  className="form-input"
                  type="text"
                  placeholder="Agregar comentario"
                  value={newFindingComment}
                  onChange={(event) => setNewFindingComment(event.target.value)}
                />
                <button className="btn btn-primary btn-sm" type="submit">Guardar</button>
              </form>
            </div>
          </div>
        </aside>,
        document.body
      )}

      {showFindingModal && (
        <div className="modal-backdrop" onClick={() => setShowFindingModal(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-header">
              <h3>Nuevo hallazgo</h3>
              <button className="btn btn-secondary" type="button" onClick={() => setShowFindingModal(false)}>Cerrar</button>
            </div>
            <div className="modal-tabs">
              <button
                type="button"
                className={findingModalTab === "manual" ? "active" : ""}
                onClick={() => setFindingModalTab("manual")}
              >
                Manual
              </button>
              <button
                type="button"
                className={findingModalTab === "templates" ? "active" : ""}
                onClick={() => setFindingModalTab("templates")}
              >
                Plantillas
              </button>
            </div>
            {findingModalTab === "manual" && (
              <form className="modal-form" onSubmit={handleManualFindingSubmit}>
                <div className="form-group full findings-catalog-search">
                  <label className="form-label">Buscar en catalogo</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="🔍 Buscar CVE, CWE, nombre..."
                    value={vulnSearchQuery}
                    onChange={(event) => {
                      setVulnSearchQuery(event.target.value);
                      setShowVulnDropdown(true);
                    }}
                    onFocus={() => setShowVulnDropdown(true)}
                    onBlur={() => {
                      setTimeout(() => setShowVulnDropdown(false), 150);
                    }}
                    onKeyDown={(event) => {
                      if (event.key === "Escape") {
                        setShowVulnDropdown(false);
                      }
                    }}
                  />
                  {vulnSearchQuery && showVulnDropdown && (
                    <div className="catalog-dropdown">
                      {vulnSearchLoading && <p className="catalog-dropdown-item">Buscando...</p>}
                      {!vulnSearchLoading && vulnSearchResults.length === 0 && (
                        <p className="catalog-dropdown-item">Sin resultados</p>
                      )}
                      {!vulnSearchLoading &&
                        vulnSearchResults.map((entry) => (
                          <button
                            key={entry.id}
                            type="button"
                            className="catalog-dropdown-item"
                            onClick={() => handleCatalogSelect(entry.id)}
                          >
                            <span className="catalog-item-title">
                              {entry.cve_id || entry.name}
                            </span>
                            <span className={`badge badge-${entry.severity || "info"}`}>
                              {entry.severity || "info"}
                            </span>
                            {entry.base_score ? (
                              <span className="catalog-item-score">{entry.base_score}</span>
                            ) : null}
                            {entry.exploit_available && <span className="catalog-item-flag">⚡</span>}
                          </button>
                        ))}
                    </div>
                  )}
                  {selectedCatalogEntry && (
                    <div className="catalog-selected-banner">
                      <span>✓ Datos cargados desde {selectedCatalogEntry.cve_id || selectedCatalogEntry.name}</span>
                      <button
                        className="btn btn-ghost btn-sm"
                        type="button"
                        onClick={() => setSelectedCatalogEntry(null)}
                      >
                        Desvincular
                      </button>
                    </div>
                  )}
                </div>
                <div className="form-group">
                  <label className="form-label">Activo</label>
                  <select className="form-select"
                    value={manualFindingForm.asset_id}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, asset_id: event.target.value }))
                    }
                    required
                  >
                    <option value="">Selecciona un activo</option>
                    {assets.map((asset) => (
                      <option key={asset.id} value={String(asset.id)}>
                        {asset.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Severidad</label>
                  <select className="form-select"
                    value={manualFindingForm.severity}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, severity: event.target.value }))
                    }
                    required
                  >
                    <option value="critical">Crítica</option>
                    <option value="high">Alta</option>
                    <option value="medium">Media</option>
                    <option value="low">Baja</option>
                    <option value="info">Info</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Estado</label>
                  <select className="form-select"
                    value={manualFindingForm.status}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, status: event.target.value }))
                    }
                  >
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {statusLabels[status] || status}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group full">
                  <label className="form-label">Titulo</label>
                  <input className="form-input"
                    type="text"
                    placeholder="SQL Injection en login"
                    value={manualFindingForm.title}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, title: event.target.value }))
                    }
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">CWE</label>
                  <input className="form-input"
                    type="text"
                    placeholder="CWE-89"
                    value={manualFindingForm.cwe}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, cwe: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">OWASP</label>
                  <input className="form-input"
                    type="text"
                    placeholder="A03:2021"
                    value={manualFindingForm.owasp}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, owasp: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group full">
                  <label className="form-label">Descripcion</label>
                  <textarea className="form-input"
                    placeholder="Describe el hallazgo..."
                    value={manualFindingForm.description}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, description: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group full">
                  <label className="form-label">Recomendacion</label>
                  <textarea className="form-input"
                    placeholder="Mitigaciones sugeridas..."
                    value={manualFindingForm.recommendation}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, recommendation: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group full">
                  <label className="form-label">Referencias</label>
                  <textarea className="form-input"
                    placeholder="Links o fuentes..."
                    value={manualFindingForm.references}
                    onChange={(event) =>
                      setManualFindingForm((prev) => ({ ...prev, references: event.target.value }))
                    }
                  />
                </div>
                <div className="modal-form-actions full">
                  <button className="btn btn-secondary" type="button" onClick={() => setShowFindingModal(false)}>
                    Cancelar
                  </button>
                  <button className="btn btn-primary" type="submit">Guardar hallazgo</button>
                </div>
              </form>
            )}
            {findingModalTab === "templates" && (
              <form className="modal-form" onSubmit={handleTemplateCreate}>
                <div className="form-group full">
                  <label className="form-label">Buscar plantilla</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="Buscar por titulo, CWE, OWASP..."
                    value={findingTemplateQuery}
                    onChange={(event) => setFindingTemplateQuery(event.target.value)}
                  />
                </div>
                <div className="template-grid">
                  {filteredTemplates.map((template) => (
                    <div key={template.id} className="template-card">
                      <div>
                        <span className="template-group">{template.group}</span>
                        <h4>{template.title}</h4>
                        <div className="template-meta">
                          {template.cwe && <span className="cve-id">{template.cwe}</span>}
                          {template.owasp && <span className="cve-id">{template.owasp}</span>}
                        </div>
                        <p>{template.description}</p>
                      </div>
                      <div className="template-actions">
                        <span className={`badge badge-${template.severity}`}>
                          {severityLabels[template.severity] || template.severity}
                        </span>
                        <button className="btn btn-secondary btn-sm" type="button" onClick={() => applyTemplate(template)}>
                          Usar
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="template-divider">Crear nueva plantilla</div>
                <div className="form-group full">
                  <label className="form-label">Titulo</label>
                  <input
                    className="form-input"
                    type="text"
                    value={templateForm.title}
                    onChange={(event) => setTemplateForm((prev) => ({ ...prev, title: event.target.value }))}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Severidad</label>
                  <select
                    className="form-select"
                    value={templateForm.severity}
                    onChange={(event) => setTemplateForm((prev) => ({ ...prev, severity: event.target.value }))}
                  >
                    <option value="critical">Crítica</option>
                    <option value="high">Alta</option>
                    <option value="medium">Media</option>
                    <option value="low">Baja</option>
                    <option value="info">Info</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">CWE</label>
                  <input
                    className="form-input"
                    type="text"
                    value={templateForm.cwe}
                    onChange={(event) => setTemplateForm((prev) => ({ ...prev, cwe: event.target.value }))}
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">OWASP</label>
                  <input
                    className="form-input"
                    type="text"
                    value={templateForm.owasp}
                    onChange={(event) => setTemplateForm((prev) => ({ ...prev, owasp: event.target.value }))}
                  />
                </div>
                <div className="form-group full">
                  <label className="form-label">Descripcion</label>
                  <textarea
                    className="form-input"
                    value={templateForm.description}
                    onChange={(event) => setTemplateForm((prev) => ({ ...prev, description: event.target.value }))}
                  />
                </div>
                <div className="modal-form-actions full">
                  <button className="btn btn-secondary" type="button" onClick={() => setShowFindingModal(false)}>
                    Cancelar
                  </button>
                  <button className="btn btn-primary" type="submit">Guardar plantilla</button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {showImportWizard && (
        <div className="wizard-overlay" onClick={resetImportWizard}>
          <div className="wizard-modal" onClick={(event) => event.stopPropagation()}>
            <div className="wizard-header">
              <h3>Importar hallazgos</h3>
              <button className="btn btn-ghost" type="button" onClick={resetImportWizard}>✕</button>
            </div>
            <div className="wizard-stepper">
              <div className={`wizard-step ${importStep >= 1 ? "wizard-step--active" : ""} ${importStep > 1 ? "wizard-step--done" : ""}`}>
                <span className="wizard-step-number">1</span>
                <span className="wizard-step-label">Archivo</span>
              </div>
              <div className="wizard-step-line" />
              <div className={`wizard-step ${importStep >= 2 ? "wizard-step--active" : ""} ${importStep > 2 ? "wizard-step--done" : ""}`}>
                <span className="wizard-step-number">2</span>
                <span className="wizard-step-label">Mapeo</span>
              </div>
              <div className="wizard-step-line" />
              <div className={`wizard-step ${importStep >= 3 ? "wizard-step--active" : ""} ${importStep > 3 ? "wizard-step--done" : ""}`}>
                <span className="wizard-step-number">3</span>
                <span className="wizard-step-label">Resumen</span>
              </div>
              <div className="wizard-step-line" />
              <div className={`wizard-step ${importStep >= 4 ? "wizard-step--active" : ""}`}>
                <span className="wizard-step-number">4</span>
                <span className="wizard-step-label">Resultado</span>
              </div>
            </div>

            <div className="wizard-body">
              {importStep === 1 && (
                <div className="wizard-panel">
                  <p className="wizard-instruction">Selecciona un archivo CSV, JSON, SARIF o XML</p>
                  <div className="wizard-file-area">
                    <input
                      className="form-input"
                      type="file"
                      accept=".csv,.json,.sarif,.nessus,.xml"
                      onChange={async (event) => {
                        const file = event.target.files?.[0];
                        if (!file) return;
                        setImportFile(file);
                        const rows = await parseImportFile(file, {
                          setImportFormat,
                          setImportErrors,
                          setImportRawData,
                          setImportColumnMap,
                        });
                        if (rows.length > 0) {
                          setImportStep(2);
                        }
                      }}
                    />
                    {importFile && <p className="wizard-file-name">Archivo: {importFile.name}</p>}
                  </div>
                  <div className="wizard-template-actions">
                    <button
                      className="btn btn-secondary"
                      type="button"
                      onClick={() => downloadImportTemplate("csv")}
                    >
                      Descargar plantilla CSV
                    </button>
                    <button
                      className="btn btn-secondary"
                      type="button"
                      onClick={() => downloadImportTemplate("json")}
                    >
                      Descargar plantilla JSON
                    </button>
                  </div>
                </div>
              )}

              {importStep === 2 && (
                <div className="wizard-panel">
                  <p className="wizard-instruction">Mapea columnas del archivo al sistema</p>
                  <div className="import-map-grid">
                    {Object.keys(importRawData[0] || {}).map((col) => (
                      <div key={col} className="import-map-row">
                        <span className="import-map-col">{col}</span>
                        <select
                          className="form-select"
                          value={importColumnMap[col] || ""}
                          onChange={(event) =>
                            setImportColumnMap((prev) => ({
                              ...prev,
                              [col]: event.target.value,
                            }))
                          }
                        >
                          <option value="">Ignorar</option>
                          {Object.entries(IMPORT_FIELDS).map(([field, info]) => (
                            <option key={field} value={field}>
                              {info.label}
                            </option>
                          ))}
                        </select>
                      </div>
                    ))}
                  </div>
                  <div className="wizard-actions">
                    <button className="btn btn-secondary" type="button" onClick={() => setImportStep(1)}>
                      ← Atrás
                    </button>
                    <button
                      className="btn btn-primary"
                      type="button"
                      onClick={() => {
                        generatePreview();
                        setImportStep(3);
                      }}
                    >
                      Continuar →
                    </button>
                  </div>
                </div>
              )}

              {importStep === 3 && (
                <div className="wizard-panel">
                  <p className="wizard-instruction">Resumen de importación</p>
                  {importErrors.length > 0 && (
                    <div className="import-errors">
                      {importErrors.map((err) => (
                        <p key={err}>⚠ {err}</p>
                      ))}
                    </div>
                  )}
                  <div className="import-summary">
                    <div className="import-summary-item">
                      <span className="import-summary-label">Activos</span>
                      <span className="import-summary-value">{importPreview.assets.length}</span>
                    </div>
                    <div className="import-summary-item">
                      <span className="import-summary-label">Hallazgos</span>
                      <span className="import-summary-value">{importPreview.findings.length}</span>
                    </div>
                  </div>
                  <div className="import-preview">
                    <h4>Vista previa</h4>
                    <div className="import-preview-table">
                      <table>
                        <thead>
                          <tr>
                            <th>Titulo</th>
                            <th>Severidad</th>
                            <th>Activo</th>
                          </tr>
                        </thead>
                        <tbody>
                          {importPreview.findings.slice(0, 15).map((finding, idx) => (
                            <tr key={idx}>
                              <td>{finding.title}</td>
                              <td>{finding.severity}</td>
                              <td>{finding._assetName}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {importPreview.findings.length > 15 && (
                        <p className="import-preview-more">
                          ... y {importPreview.findings.length - 15} hallazgos mas
                        </p>
                      )}
                    </div>
                  </div>
                  <div className="wizard-actions">
                    <button className="btn btn-secondary" type="button" onClick={() => setImportStep(2)}>
                      ← Atrás
                    </button>
                    <button
                      className="btn btn-primary"
                      type="button"
                      disabled={importLoading || importPreview.findings.length === 0}
                      onClick={executeImport}
                    >
                      {importLoading ? "⏳ Importando..." : `📥 Importar ${importPreview.findings.length} hallazgos`}
                    </button>
                  </div>
                </div>
              )}

              {importStep === 4 && (
                <div className="wizard-panel">
                  <p className="wizard-instruction">Resultado</p>
                  <div className="import-result">
                    <div className="import-result-stat">
                      <span className="import-result-stat-label">Activos creados</span>
                      <span className="import-result-stat-value">{importResult?.assetsCreated || 0}</span>
                    </div>
                    <div className="import-result-stat">
                      <span className="import-result-stat-label">Activos reutilizados</span>
                      <span className="import-result-stat-value">{importResult?.assetsReused || 0}</span>
                    </div>
                    <div className="import-result-stat">
                      <span className="import-result-stat-label">Hallazgos creados</span>
                      <span className="import-result-stat-value">{importResult?.findingsCreated || 0}</span>
                    </div>
                  </div>
                  {importResult?.errors?.length > 0 && (
                    <div className="import-errors">
                      {importResult.errors.map((err) => (
                        <p key={err}>⚠ {err}</p>
                      ))}
                    </div>
                  )}
                  <div className="wizard-actions">
                    <button className="btn btn-primary" type="button" onClick={resetImportWizard}>
                      Finalizar
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {showCatalogModal && (
        <div className="wizard-overlay" onClick={resetCatalogModal}>
          <div className="wizard-modal wizard-modal--wide" onClick={(event) => event.stopPropagation()}>
            <div className="wizard-header">
              <h3>Catálogo de Vulnerabilidades</h3>
              <button className="btn btn-ghost" type="button" onClick={resetCatalogModal}>✕</button>
            </div>

            <div className="catalog-tabs">
              <button
                className={`catalog-tab ${catalogTab === "explore" ? "active" : ""}`}
                onClick={() => setCatalogTab("explore")}
              >
                Explorar
              </button>
              <button
                className={`catalog-tab ${catalogTab === "import" ? "active" : ""}`}
                onClick={() => setCatalogTab("import")}
              >
                Importar
              </button>
              <button
                className={`catalog-tab ${catalogTab === "template" ? "active" : ""}`}
                onClick={() => setCatalogTab("template")}
              >
                Plantillas
              </button>
            </div>

            <div className="catalog-body">
              {catalogTab === "explore" && (
                <div className="catalog-panel">
                  <div className="catalog-search">
                    <input
                      className="form-input"
                      type="text"
                      placeholder="Buscar CVE, CWE, nombre..."
                      value={catalogQuery}
                      onChange={(event) => setCatalogQuery(event.target.value)}
                    />
                  </div>
                  {catalogLoading && <p>Buscando...</p>}
                  {!catalogLoading && catalogResults.length === 0 && (
                    <p className="catalog-empty">Sin resultados</p>
                  )}
                  {!catalogLoading && catalogResults.length > 0 && (
                    <div className="catalog-results">
                      {catalogResults.map((entry) => (
                        <button
                          key={entry.id}
                          type="button"
                          className="catalog-result-card"
                          onClick={() => handleCatalogSelect(entry.id)}
                        >
                          <div>
                            <strong>{entry.cve_id || entry.name}</strong>
                            <p>{entry.description?.slice(0, 120)}...</p>
                          </div>
                          <span className={`badge badge-${entry.severity || "info"}`}>
                            {entry.severity || "info"}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                  {catalogDetail && (
                    <div className="catalog-detail">
                      <h4>{catalogDetail.cve_id || catalogDetail.name}</h4>
                      <p>{catalogDetail.description}</p>
                      {catalogDetail.recommendation && (
                        <>
                          <h5>Recomendación</h5>
                          <p>{catalogDetail.recommendation}</p>
                        </>
                      )}
                      {catalogDetail.references && (
                        <>
                          <h5>Referencias</h5>
                          <pre>{catalogDetail.references}</pre>
                        </>
                      )}
                    </div>
                  )}
                </div>
              )}

              {catalogTab === "import" && (
                <div className="catalog-panel">
                  <p>Importa tu catalogo en CSV o JSONL</p>
                  <input
                    className="form-input"
                    type="file"
                    accept=".jsonl,.csv,.json"
                    onChange={(event) => setCatalogImportFile(event.target.files?.[0] || null)}
                  />
                  {catalogImportError && <p className="catalog-error">{catalogImportError}</p>}
                  {catalogImportResult && (
                    <div className="catalog-result">
                      <p>Importados: {catalogImportResult.imported}</p>
                      <p>Actualizados: {catalogImportResult.updated}</p>
                      <p>Omitidos: {catalogImportResult.skipped}</p>
                    </div>
                  )}
                  <button
                    className="btn btn-primary"
                    type="button"
                    disabled={!catalogImportFile || catalogImportLoading}
                    onClick={handleCatalogImport}
                  >
                    {catalogImportLoading ? "⏳ Importando..." : "Importar"}
                  </button>
                </div>
              )}

              {catalogTab === "template" && (
                <div className="catalog-panel">
                  <div className="catalog-stats">
                    <div className="catalog-stat">
                      <span className="catalog-stat-label">Total</span>
                      <span className="catalog-stat-value">{catalogStats?.total || 0}</span>
                    </div>
                    <div className="catalog-stat">
                      <span className="catalog-stat-label">Plantillas</span>
                      <span className="catalog-stat-value">{catalogStats?.manual_templates || 0}</span>
                    </div>
                    <div className="catalog-stat">
                      <span className="catalog-stat-label">CVE</span>
                      <span className="catalog-stat-value">{catalogStats?.cves || 0}</span>
                    </div>
                  </div>
                  <form className="catalog-template-form" onSubmit={handleCatalogTemplateSubmit}>
                    <div className="form-group">
                      <label className="form-label">Nombre</label>
                      <input
                        className="form-input"
                        value={catalogTemplateForm.name}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, name: event.target.value }))}
                        required
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">CVE</label>
                      <input
                        className="form-input"
                        value={catalogTemplateForm.cve_id}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, cve_id: event.target.value }))}
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Severidad</label>
                      <select
                        className="form-select"
                        value={catalogTemplateForm.severity}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, severity: event.target.value }))}
                      >
                        <option value="critical">Crítica</option>
                        <option value="high">Alta</option>
                        <option value="medium">Media</option>
                        <option value="low">Baja</option>
                        <option value="info">Info</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">CVSS Score</label>
                      <input
                        className="form-input"
                        value={catalogTemplateForm.base_score}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, base_score: event.target.value }))}
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">CWE ID</label>
                      <input
                        className="form-input"
                        value={catalogTemplateForm.cwe_id}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, cwe_id: event.target.value }))}
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">CWE Nombre</label>
                      <input
                        className="form-input"
                        value={catalogTemplateForm.cwe_name}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, cwe_name: event.target.value }))}
                      />
                    </div>
                    <div className="form-group full">
                      <label className="form-label">Descripcion</label>
                      <textarea
                        className="form-input"
                        value={catalogTemplateForm.description}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, description: event.target.value }))}
                      />
                    </div>
                    <div className="form-group full">
                      <label className="form-label">Recomendacion</label>
                      <textarea
                        className="form-input"
                        value={catalogTemplateForm.recommendation}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, recommendation: event.target.value }))}
                      />
                    </div>
                    <div className="form-group full">
                      <label className="form-label">Referencias</label>
                      <textarea
                        className="form-input"
                        value={catalogTemplateForm.references}
                        onChange={(event) => setCatalogTemplateForm((prev) => ({ ...prev, references: event.target.value }))}
                      />
                    </div>
                    <div className="modal-form-actions full">
                      <button className="btn btn-secondary" type="button" onClick={resetCatalogModal}>
                        Cancelar
                      </button>
                      <button className="btn btn-primary" type="submit">Guardar plantilla</button>
                    </div>
                  </form>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={showRemediationScanDialog}
        title="Ejecutar scan dirigido en Tenable"
        description="Se creará un Remediation Scan con los objetivos y plugins de los hallazgos seleccionados, y se iniciará inmediatamente."
        confirmLabel="Crear y ejecutar"
        tone="info"
        loading={remediationScanLaunching}
        onConfirm={handleLaunchRemediationScan}
        onCancel={() => {
          if (remediationScanLaunching) {
            return;
          }
          setShowRemediationScanDialog(false);
          setRemediationScanError("");
        }}
      >
        <div className="findings-remediation-summary">
          <div>
            <span>Hallazgos</span>
            <strong>{selectedFindingGroups.length}</strong>
          </div>
          <div>
            <span>Activos</span>
            <strong>{remediationScanPreview.targets.length}</strong>
          </div>
          <div>
            <span>Plugin IDs</span>
            <strong>{remediationScanPreview.pluginIds.length}</strong>
          </div>
        </div>
        {remediationScanPreview.targets.length > 0 && (
          <div className="findings-remediation-targets">
            <strong>Objetivos seleccionados</strong>
            <ul>
              {remediationScanPreview.targets.slice(0, 5).map((target) => (
                <li key={target}>{target}</li>
              ))}
            </ul>
            {remediationScanPreview.targets.length > 5 && (
              <span>+{remediationScanPreview.targets.length - 5} objetivos adicionales</span>
            )}
          </div>
        )}
        <p className="findings-remediation-note">
          Solo se admiten hallazgos nativos de Tenable VM con plugin ID e identidad de activo verificables, con un máximo de 100 por ejecución. Este lanzamiento no incluye credenciales de host; los checks autenticados requieren un flujo adicional de política y credenciales en Tenable.
        </p>
        {remediationScanPreview.incompatibleCount > 0 && !remediationScanError && (
          <p className="findings-remediation-error" role="alert">
            Desmarca {remediationScanPreview.incompatibleCount} hallazgo{remediationScanPreview.incompatibleCount === 1 ? "" : "s"} incompatible{remediationScanPreview.incompatibleCount === 1 ? "" : "s"} antes de ejecutar.
          </p>
        )}
        {remediationScanError && (
          <p className="findings-remediation-error" role="alert">{remediationScanError}</p>
        )}
      </ConfirmDialog>
    </section>
  );
}
