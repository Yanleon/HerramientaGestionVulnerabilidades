import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  LabelList,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { EmptyState } from "../components/common/EmptyState";
import { DashboardSkeleton } from "../components/dashboard/DashboardSkeleton";
import { MetricCard } from "../components/ui/MetricCard";
import { PageHeader } from "../components/ui/PageHeader";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { useTheme } from "../context/ThemeContext";
import { API_BASE, fetchAllPaginated } from "../utils/api";
import { buildChartTheme } from "../utils/chartTheme";
import { summarizeBySeverity, groupFindings } from "../utils/findingsHelpers";
import { getCSSVar, toRgba } from "../utils/formatters";
import { severityRank, severityLabels, statusLabels, statusOptions } from "../utils/constants";
import "../Dashboard.css";

const TENABLE_TAG = "tenable";
const TENABLE_UUID_PREFIX = "tenable_uuid:";
const TENABLE_WAS_TAG = "tenable_was";
const TENABLE_WAS_ID_PREFIX = "tenable_was_id:";
const HEATMAP_SEVERITIES = ["critical", "high", "medium", "low"];
const LIFECYCLE_SEVERITIES = ["critical", "high"];
const DAY_MS = 24 * 60 * 60 * 1000;
const OPEN_TREND_WINDOWS = [7, 30, 90];

const severityRiskFallback = {
  critical: 95,
  high: 72,
  medium: 46,
  low: 24,
  info: 8,
};

const slaDaysBySeverity = {
  critical: 7,
  high: 30,
  medium: 60,
  low: 90,
};

function isOpenFindingStatus(status) {
  return !["fixed", "false_positive"].includes((status || "open").toLowerCase());
}

function getFindingRiskValue(finding) {
  const rawRisk = Number(finding?.risk_score);
  if (Number.isFinite(rawRisk) && rawRisk > 0) {
    return rawRisk;
  }
  return severityRiskFallback[(finding?.severity || "info").toLowerCase()] || severityRiskFallback.info;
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

function getFindingToolLabel(finding, asset, scanToolMap) {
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
  const tool = scanToolMap.get(finding.scan_id);
  if (!tool) {
    return "Sin origen";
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

export default function DashboardPage() {
  const { user } = useAuth();
  const { orgs, orgId, projectId, projects } = useProject();
  const { theme } = useTheme();
  const chartTheme = useMemo(() => buildChartTheme(), [theme]);
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [scans, setScans] = useState([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [scansLoading, setScansLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [dashboardFilters, setDashboardFilters] = useState({
    asset: "all",
    owner: "all",
    severity: "all",
    status: "all",
    tool: "all",
    includeInfo: true,
    vuln: "",
  });
  const [dashboardFiltersOpen, setDashboardFiltersOpen] = useState(false);
  const [trendGranularity, setTrendGranularity] = useState("month");
  const [openTrendWindow, setOpenTrendWindow] = useState(30);
  const [lifecycleDateRange, setLifecycleDateRange] = useState({ from: "", to: "" });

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
        if (!user || !orgId) {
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

        let findingsData;
        let assetsData;
        let scansData;
        if (projectId) {
          [findingsData, assetsData, scansData] = await Promise.all([
            fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
            fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
            fetchAllPaginated(`${API_BASE}/scans?project_id=${projectId}`),
          ]);
        } else if (projects.length > 0) {
          // No hay proyecto seleccionado: agregamos los datos de todos los
          // proyectos del cliente actual.
          const perProject = await Promise.all(
            projects.map((project) =>
              Promise.all([
                fetchAllPaginated(`${API_BASE}/findings?project_id=${project.id}`),
                fetchAllPaginated(`${API_BASE}/assets?project_id=${project.id}`),
                fetchAllPaginated(`${API_BASE}/scans?project_id=${project.id}`),
              ])
            )
          );
          findingsData = perProject.flatMap((result) => result[0]);
          assetsData = perProject.flatMap((result) => result[1]);
          scansData = perProject.flatMap((result) => result[2]);
        } else {
          findingsData = [];
          assetsData = [];
          scansData = [];
        }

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
  }, [orgId, projectId, projects, user, reloadToken]);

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

  const scopedDashboardFindings = useMemo(() => {
    const query = dashboardFilters.vuln.trim().toLowerCase();
    return findings.filter((finding) => {
      if (!dashboardFilters.includeInfo && (finding.severity || "info") === "info") {
        return false;
      }
      if (dashboardFilters.asset !== "all" && String(finding.asset_id) !== dashboardFilters.asset) {
        return false;
      }
      if (dashboardFilters.owner !== "all") {
        const owner = assetMap.get(finding.asset_id)?.owner_email || "";
        if (owner !== dashboardFilters.owner) {
          return false;
        }
      }
      if (dashboardFilters.severity !== "all" && finding.severity !== dashboardFilters.severity) {
        return false;
      }
      if (dashboardFilters.tool !== "all") {
        const tool = getFindingToolLabel(finding, assetMap.get(finding.asset_id), scanToolMap);
        if (tool !== dashboardFilters.tool) {
          return false;
        }
      }
      if (query) {
        const haystack = [finding.title, finding.cwe, finding.owasp, finding.rule_id]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(query)) {
          return false;
        }
      }
      return true;
    });
  }, [findings, dashboardFilters, assetMap, scanToolMap]);

  const dashboardFindings = useMemo(() => {
    return scopedDashboardFindings.filter((finding) => {
      if (dashboardFilters.status !== "all" && finding.status !== dashboardFilters.status) {
        return false;
      }
      return true;
    });
  }, [scopedDashboardFindings, dashboardFilters.status]);

  const dashboardGroupedFindings = useMemo(
    () => groupFindings(dashboardFindings),
    [dashboardFindings]
  );

  const dashboardSeverityCounts = useMemo(
    () => summarizeBySeverity(dashboardGroupedFindings),
    [dashboardGroupedFindings]
  );

  const statusCounts = useMemo(() => {
    const counts = { open: 0, triaged: 0, accepted: 0, fixed: 0, false_positive: 0 };
    dashboardFindings.forEach((finding) => {
      const key = finding.status || "open";
      if (counts[key] === undefined) {
        counts[key] = 0;
      }
      counts[key] += 1;
    });
    return counts;
  }, [dashboardFindings]);

  const openDashboardFindings = useMemo(
    () => dashboardFindings.filter((finding) => isOpenFindingStatus(finding.status)),
    [dashboardFindings]
  );

  const findingToolCounts = useMemo(() => {
    const counts = {};
    dashboardGroupedFindings.forEach((finding) => {
      const tool = getFindingToolLabel(finding, assetMap.get(finding.asset_id), scanToolMap);
      counts[tool] = (counts[tool] || 0) + 1;
    });
    return counts;
  }, [dashboardGroupedFindings, assetMap, scanToolMap]);

  const activeDashboardFilterCount = useMemo(() => {
    let count = 0;
    if (dashboardFilters.asset !== "all") {
      count += 1;
    }
    if (dashboardFilters.owner !== "all") {
      count += 1;
    }
    if (dashboardFilters.severity !== "all") {
      count += 1;
    }
    if (dashboardFilters.status !== "all") {
      count += 1;
    }
    if (dashboardFilters.tool !== "all") {
      count += 1;
    }
    if (!dashboardFilters.includeInfo) {
      count += 1;
    }
    if (dashboardFilters.vuln.trim()) {
      count += 1;
    }
    return count;
  }, [dashboardFilters]);

  const topAssets = useMemo(() => {
    const counts = new Map();
    const maxSeverities = new Map();
    dashboardFindings.forEach((finding) => {
      counts.set(finding.asset_id, (counts.get(finding.asset_id) || 0) + 1);
      const current = maxSeverities.get(finding.asset_id);
      const severity = finding.severity || "info";
      if (!current || severityRank[severity] < severityRank[current]) {
        maxSeverities.set(finding.asset_id, severity);
      }
    });
    return Array.from(counts.entries())
      .map(([assetId, total]) => ({
        assetId,
        total,
        name: assetMap.get(assetId)?.name || `Activo ${assetId}`,
        owner: assetMap.get(assetId)?.owner_email || "-",
        maxSeverity: maxSeverities.get(assetId) || "info",
      }))
      .sort((a, b) => b.total - a.total)
      .slice(0, 5);
  }, [dashboardFindings, assetMap]);

  const riskByAssetData = useMemo(() => {
    const byAsset = new Map();
    dashboardGroupedFindings.forEach((finding) => {
      const assetId = finding.asset_id;
      const assetName = assetMap.get(assetId)?.name || `Activo ${assetId}`;
      const occurrences = Number(finding.occurrences) || 1;
      const riskPoints = getFindingRiskValue(finding) * occurrences;
      const current = byAsset.get(assetId) || { assetId, asset: assetName, risk: 0, findings: 0 };
      current.risk += riskPoints;
      current.findings += occurrences;
      byAsset.set(assetId, current);
    });
    return Array.from(byAsset.values())
      .sort((a, b) => b.risk - a.risk)
      .slice(0, 10)
      .map((row) => ({
        ...row,
        risk: Math.round(row.risk),
      }));
  }, [dashboardGroupedFindings, assetMap]);

  const agingBucketsData = useMemo(() => {
    const buckets = {
      "0-7": 0,
      "8-30": 0,
      "31-90": 0,
      "91+": 0,
    };
    const now = Date.now();
    openDashboardFindings.forEach((finding) => {
      const seenAt = finding.first_seen_at || finding.created_at || finding.updated_at;
      if (!seenAt) {
        return;
      }
      const seenMs = new Date(seenAt).getTime();
      if (Number.isNaN(seenMs)) {
        return;
      }
      const days = Math.max(0, Math.floor((now - seenMs) / DAY_MS));
      if (days <= 7) {
        buckets["0-7"] += 1;
      } else if (days <= 30) {
        buckets["8-30"] += 1;
      } else if (days <= 90) {
        buckets["31-90"] += 1;
      } else {
        buckets["91+"] += 1;
      }
    });
    return Object.entries(buckets).map(([range, total]) => ({ range, total }));
  }, [openDashboardFindings]);

  const slaComplianceData = useMemo(() => {
    const bySeverity = Object.keys(slaDaysBySeverity).reduce((acc, severity) => {
      acc[severity] = { severity, total: 0, within: 0 };
      return acc;
    }, {});
    const now = Date.now();
    openDashboardFindings.forEach((finding) => {
      const severity = (finding.severity || "info").toLowerCase();
      const maxDays = slaDaysBySeverity[severity];
      if (!maxDays) {
        return;
      }
      const seenAt = finding.first_seen_at || finding.created_at || finding.updated_at;
      if (!seenAt) {
        return;
      }
      const seenMs = new Date(seenAt).getTime();
      if (Number.isNaN(seenMs)) {
        return;
      }
      const days = Math.max(0, Math.floor((now - seenMs) / DAY_MS));
      bySeverity[severity].total += 1;
      if (days <= maxDays) {
        bySeverity[severity].within += 1;
      }
    });
    return Object.values(bySeverity).map((item) => {
      const compliance = item.total > 0 ? Math.round((item.within / item.total) * 100) : 100;
      return {
        ...item,
        overdue: item.total - item.within,
        compliance,
        label: severityLabels[item.severity] || item.severity,
      };
    });
  }, [openDashboardFindings]);

  const globalSlaCompliance = useMemo(() => {
    const total = slaComplianceData.reduce((sum, item) => sum + item.total, 0);
    const within = slaComplianceData.reduce((sum, item) => sum + item.within, 0);
    return total > 0 ? Math.round((within / total) * 100) : 100;
  }, [slaComplianceData]);

  const openTrendData = useMemo(() => {
    const now = new Date();
    const start = new Date(now);
    start.setHours(0, 0, 0, 0);
    start.setDate(start.getDate() - (openTrendWindow - 1));
    const indexByKey = new Map();
    const rows = [];
    for (let i = 0; i < openTrendWindow; i += 1) {
      const date = new Date(start);
      date.setDate(start.getDate() + i);
      const key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
      indexByKey.set(key, i);
      rows.push({
        key,
        name: `${String(date.getDate()).padStart(2, "0")}/${String(date.getMonth() + 1).padStart(2, "0")}`,
        abiertos: 0,
      });
    }

    openDashboardFindings.forEach((finding) => {
      const dateValue = finding.created_at || finding.first_seen_at;
      if (!dateValue) {
        return;
      }
      const date = new Date(dateValue);
      if (Number.isNaN(date.getTime())) {
        return;
      }
      const key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
      const index = indexByKey.get(key);
      if (index === undefined) {
        return;
      }
      rows[index].abiertos += 1;
    });
    return rows;
  }, [openDashboardFindings, openTrendWindow]);

  const recurrenceData = useMemo(() => {
    return dashboardGroupedFindings
      .filter((finding) => (Number(finding.occurrences) || 0) > 1)
      .map((finding) => ({
        id: finding.id,
        title: finding.title,
        asset: assetMap.get(finding.asset_id)?.name || `Activo ${finding.asset_id}`,
        severity: finding.severity || "info",
        occurrences: finding.occurrences,
        repeats: Math.max(0, finding.occurrences - 1),
      }))
      .sort((a, b) => b.repeats - a.repeats)
      .slice(0, 10);
  }, [dashboardGroupedFindings, assetMap]);

  const severityChartData = useMemo(() => {
    return Object.entries(dashboardSeverityCounts)
      .filter(([, value]) => value > 0)
      .map(([key, value]) => ({
        name: severityLabels[key] || key,
        value,
        key,
      }));
  }, [dashboardSeverityCounts]);

  const statusChartData = useMemo(() => {
    return Object.entries(statusCounts)
      .filter(([, value]) => value > 0)
      .map(([key, value]) => ({
        name: statusLabels[key] || key,
        value,
        key,
      }));
  }, [statusCounts]);

  const toolChartData = useMemo(() => {
    return Object.entries(findingToolCounts)
      .map(([key, value]) => ({
        name: key,
        count: value,
      }))
      .sort((a, b) => b.count - a.count);
  }, [findingToolCounts]);

  const dashboardToolOptions = useMemo(() => {
    return Array.from(
      new Set(findings.map((finding) => getFindingToolLabel(finding, assetMap.get(finding.asset_id), scanToolMap)))
    )
      .filter(Boolean)
      .sort((a, b) => a.localeCompare(b, "es"));
  }, [findings, assetMap, scanToolMap]);

  const lifecycleChartData = useMemo(() => {
    const grouped = new Map();
    dashboardFindings.forEach((finding) => {
      const severity = (finding.severity || "info").toLowerCase();
      if (!LIFECYCLE_SEVERITIES.includes(severity)) {
        return;
      }
      const firstSeen = finding.first_seen_at || finding.created_at;
      const lastSeen = finding.last_seen_at || finding.updated_at || firstSeen;
      const firstSeenDate = firstSeen ? new Date(firstSeen) : null;
      const lastSeenDate = lastSeen ? new Date(lastSeen) : null;
      if (!firstSeenDate || Number.isNaN(firstSeenDate.getTime()) || !lastSeenDate || Number.isNaN(lastSeenDate.getTime())) {
        return;
      }
      const key = `${finding.asset_id}||${finding.rule_id || ""}||${finding.title || ""}`;
      const current = grouped.get(key);
      const asset = assetMap.get(finding.asset_id);
      const nextFirstSeen = current
        ? new Date(Math.min(current.firstSeenDate.getTime(), firstSeenDate.getTime()))
        : firstSeenDate;
      const nextLastSeen = current
        ? new Date(Math.max(current.lastSeenDate.getTime(), lastSeenDate.getTime()))
        : lastSeenDate;
      grouped.set(key, {
        key,
        title: finding.title,
        assetName: asset?.name || `Activo ${finding.asset_id}`,
        label: `${finding.title} · ${asset?.name || finding.asset_id}`,
        severity,
        firstSeenDate: nextFirstSeen,
        lastSeenDate: nextLastSeen,
      });
    });

    const rows = Array.from(grouped.values()).map((item) => {
      const durationMs = Math.max(item.lastSeenDate.getTime() - item.firstSeenDate.getTime(), DAY_MS);
      return {
        ...item,
        durationMs,
        lifeDays: Math.max(1, Math.round(durationMs / DAY_MS)),
      };
    });

    rows.sort((a, b) => b.lifeDays - a.lifeDays);
    const topRows = rows.slice(0, 10);
    const minStart = topRows.length
      ? Math.min(...topRows.map((item) => item.firstSeenDate.getTime()))
      : Date.now();

    return topRows.map((item) => ({
      ...item,
      offsetMs: item.firstSeenDate.getTime() - minStart,
      startLabel: item.firstSeenDate.toLocaleDateString("es-CO"),
      endLabel: item.lastSeenDate.toLocaleDateString("es-CO"),
    }));
  }, [dashboardFindings, assetMap]);

  const closedSeverityChartData = useMemo(() => {
    const fromDate = lifecycleDateRange.from ? new Date(`${lifecycleDateRange.from}T00:00:00`) : null;
    const toDate = lifecycleDateRange.to ? new Date(`${lifecycleDateRange.to}T23:59:59`) : null;
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    scopedDashboardFindings.forEach((finding) => {
      if ((finding.status || "").toLowerCase() !== "fixed") {
        return;
      }
      const severity = (finding.severity || "info").toLowerCase();
      if (!HEATMAP_SEVERITIES.includes(severity)) {
        return;
      }
      const closedAt = finding.fixed_at || finding.last_seen_at || finding.updated_at || finding.created_at;
      const closedDate = closedAt ? new Date(closedAt) : null;
      if (!closedDate || Number.isNaN(closedDate.getTime())) {
        return;
      }
      if (fromDate && closedDate < fromDate) {
        return;
      }
      if (toDate && closedDate > toDate) {
        return;
      }
      counts[severity] += 1;
    });

    return Object.entries(counts).map(([key, value]) => ({
      key,
      name: severityLabels[key] || key,
      value,
    }));
  }, [scopedDashboardFindings, lifecycleDateRange]);

  const totalClosedInRange = useMemo(
    () => closedSeverityChartData.reduce((sum, item) => sum + item.value, 0),
    [closedSeverityChartData]
  );

  const lifecycleStats = useMemo(() => {
    if (!lifecycleChartData.length) {
      return { averageDays: 0, maxDays: 0, over30Days: 0 };
    }
    const totalDays = lifecycleChartData.reduce((sum, item) => sum + item.lifeDays, 0);
    const maxDays = lifecycleChartData.reduce((max, item) => Math.max(max, item.lifeDays), 0);
    const over30Days = lifecycleChartData.filter((item) => item.lifeDays > 30).length;
    return {
      averageDays: Math.round(totalDays / lifecycleChartData.length),
      maxDays,
      over30Days,
    };
  }, [lifecycleChartData]);

  const trendData = useMemo(() => {
    const grouped = {};
    const monthNames = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"];
    const getWeekKey = (date) => {
      const temp = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
      const day = temp.getUTCDay() || 7;
      temp.setUTCDate(temp.getUTCDate() + 4 - day);
      const yearStart = new Date(Date.UTC(temp.getUTCFullYear(), 0, 1));
      const week = Math.ceil(((temp - yearStart) / 86400000 + 1) / 7);
      return `${temp.getUTCFullYear()}-W${String(week).padStart(2, "0")}`;
    };

    dashboardGroupedFindings.forEach((finding) => {
      if (!finding.created_at) {
        return;
      }
      const date = new Date(finding.created_at);
      if (Number.isNaN(date.getTime())) {
        return;
      }
      let key = "";
      if (trendGranularity === "day") {
        key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
      } else if (trendGranularity === "week") {
        key = getWeekKey(date);
      } else {
        key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}`;
      }
      grouped[key] = (grouped[key] || 0) + 1;
    });

    return Object.entries(grouped)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, count]) => {
        if (trendGranularity === "day") {
          const [year, month, day] = key.split("-");
          return {
            name: `${day}/${month}`,
            hallazgos: count,
          };
        }
        if (trendGranularity === "week") {
          const [year, week] = key.split("-W");
          return {
            name: `Sem ${week} ${year.slice(2)}`,
            hallazgos: count,
          };
        }
        const [year, monthNumber] = key.split("-");
        return {
          name: `${monthNames[Number(monthNumber) - 1]} ${year.slice(2)}`,
          hallazgos: count,
        };
      });
  }, [dashboardGroupedFindings, trendGranularity]);

  const heatmapData = useMemo(() => {
    const matrix = {};
    dashboardGroupedFindings.forEach((finding) => {
      const severity = finding.severity || "info";
      if (!HEATMAP_SEVERITIES.includes(severity)) {
        return;
      }
      const assetName = assetMap.get(finding.asset_id)?.name || `Activo ${finding.asset_id}`;
      if (!matrix[assetName]) {
        matrix[assetName] = { critical: 0, high: 0, medium: 0, low: 0 };
      }
      matrix[assetName][severity] = (matrix[assetName][severity] || 0) + 1;
    });
    return Object.entries(matrix)
      .map(([asset, severities]) => ({
        asset,
        total: HEATMAP_SEVERITIES.reduce((sum, key) => sum + (severities[key] || 0), 0),
        ...severities,
      }))
      .filter((row) => row.total > 0)
      .sort((a, b) => b.total - a.total)
      .slice(0, 10);
  }, [dashboardGroupedFindings, assetMap]);

  const totalSeverityFindings = useMemo(() => {
    return severityChartData.reduce((sum, item) => sum + item.value, 0);
  }, [severityChartData]);

  const totalStatusFindings = useMemo(() => {
    return statusChartData.reduce((sum, item) => sum + item.value, 0);
  }, [statusChartData]);

  const selectedOrgName = useMemo(
    () => orgs.find((org) => String(org.id) === String(orgId))?.name,
    [orgs, orgId]
  );

  const dashboardSubtitle = projectId
    ? "Vista ejecutiva y técnica para priorizar riesgo, activos críticos, severidades y avance de remediación."
    : `Vista consolidada de ${projects.length} proyecto${projects.length === 1 ? "" : "s"} de ${
        selectedOrgName || "este cliente"
      }.`;

  if (!orgId) {
    return (
      <EmptyState
        icon="default"
        title="Crea tu primer cliente"
        description="Comienza creando un cliente en el panel lateral para registrar activos y ejecutar escaneos."
      />
    );
  }

  return (
    <section className="dashboard-grid">
      {error ? (
        <EmptyState
          icon="error"
          title="No pudimos cargar el dashboard"
          description={`Verifica la conexión y vuelve a intentar. ${error}`}
          action={{ label: "Reintentar", onClick: handleRetry }}
          secondaryAction={{ label: "Cerrar", onClick: () => setError("") }}
        />
      ) : findingsLoading || assetsLoading || scansLoading ? (
        <DashboardSkeleton />
      ) : (
        <>
          <PageHeader
            title="Dashboard de Vulnerabilidades"
            subtitle={dashboardSubtitle}
            badge="Última sincronización: hace 12 minutos"
            actions={
              <>
                <button className="btn btn-secondary" type="button" onClick={() => setDashboardFiltersOpen((prev) => !prev)}>
                  {dashboardFiltersOpen ? "Ocultar filtros" : "Filtros"}
                </button>
                <button className="btn btn-primary" type="button">Exportar</button>
              </>
            }
          />

          <div className="card dashboard-filters-card">
            <button
              className="dashboard-filters-toggle"
              type="button"
              onClick={() => setDashboardFiltersOpen((prev) => !prev)}
            >
              <span>Filtros</span>
              <span className="dashboard-filters-count">
                {activeDashboardFilterCount > 0 ? `${activeDashboardFilterCount} activos` : "Sin filtros"}
              </span>
              <svg
                className={`dashboard-filters-icon ${dashboardFiltersOpen ? "rotated" : ""}`}
                viewBox="0 0 24 24"
                aria-hidden="true"
              >
                <path
                  d="m6 9 6 6 6-6"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </button>
            {dashboardFiltersOpen && (
              <div className="dashboard-filters-body">
                <div className="form-group">
                  <label className="form-label">Activo</label>
                  <select
                    className="form-select"
                    value={dashboardFilters.asset}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, asset: event.target.value }))
                    }
                  >
                    <option value="all">Todos</option>
                    {assets.map((asset) => (
                      <option key={asset.id} value={String(asset.id)}>
                        {asset.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Responsable</label>
                  <select
                    className="form-select"
                    value={dashboardFilters.owner}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, owner: event.target.value }))
                    }
                  >
                    <option value="all">Todos</option>
                    {Array.from(new Set(assets.map((asset) => asset.owner_email).filter(Boolean))).map(
                      (owner) => (
                        <option key={owner} value={owner}>
                          {owner}
                        </option>
                      ),
                    )}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Severidad</label>
                  <select
                    className="form-select"
                    value={dashboardFilters.severity}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, severity: event.target.value }))
                    }
                  >
                    <option value="all">Todas</option>
                    <option value="critical">Crítica</option>
                    <option value="high">Alta</option>
                    <option value="medium">Media</option>
                    <option value="low">Baja</option>
                    <option value="info">Info</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Estado</label>
                  <select
                    className="form-select"
                    value={dashboardFilters.status}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, status: event.target.value }))
                    }
                  >
                    <option value="all">Todos</option>
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {statusLabels[status] || status}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Herramienta</label>
                  <select
                    className="form-select"
                    value={dashboardFilters.tool}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, tool: event.target.value }))
                    }
                    >
                      <option value="all">Todas</option>
                      {dashboardToolOptions.map((tool) => (
                        <option key={tool} value={tool}>
                          {tool}
                        </option>
                      ))}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label">Vulnerabilidad</label>
                  <input
                    className="form-input"
                    type="text"
                    placeholder="título, CWE, OWASP"
                    value={dashboardFilters.vuln}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, vuln: event.target.value }))
                    }
                  />
                </div>
                <label className="dashboard-filter-checkbox">
                  <input
                    type="checkbox"
                    checked={dashboardFilters.includeInfo}
                    onChange={(event) =>
                      setDashboardFilters((prev) => ({ ...prev, includeInfo: event.target.checked }))
                    }
                  />
                  <span>Mostrar hallazgos informativos</span>
                </label>
                <div className="form-group dashboard-filters-action">
                  <label className="form-label">&nbsp;</label>
                  <button
                    className="btn btn-secondary"
                    type="button"
                    onClick={() =>
                      setDashboardFilters({
                        asset: "all",
                        owner: "all",
                        severity: "all",
                        status: "all",
                        tool: "all",
                        includeInfo: true,
                        vuln: "",
                      })
                    }
                  >
                    Limpiar
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="dashboard-kpis">
            <MetricCard
              label="Total hallazgos"
              value={dashboardGroupedFindings.length}
              detail="Base consolidada"
              tone="accent"
              icon={
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 3l7 3v5c0 4.4-3 8.4-7 10-4-1.6-7-5.6-7-10V6l7-3Z" fill="none" stroke="currentColor" strokeWidth="1.5" />
                </svg>
              }
            />
            <MetricCard
              label="Críticos abiertos"
              value={dashboardSeverityCounts.critical || 0}
              detail="Prioridad inmediata"
              tone="critical"
              icon={
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 3l9 16H3L12 3Z" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
                </svg>
              }
            />
            <MetricCard
              label="Abiertos"
              value={statusCounts.open || 0}
              detail="Pendientes de gestión"
              tone="warning"
              icon={
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="1.5" />
                </svg>
              }
            />
            <MetricCard
              label="Cerrados"
              value={statusCounts.fixed || 0}
              detail="Remediados"
              tone="success"
              icon={
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M9 12.5 11 14l4-5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              }
            />
          </div>

          <div className="dashboard-charts">
            <div className="chart-card chart-card--risk">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Riesgo acumulado por activo (Top 10)</h3>
                <span className="chart-caption">Suma de riesgo por hallazgo y ocurrencia</span>
              </div>
              <div className="chart-wrapper" style={{ height: riskByAssetData.length ? Math.max(300, riskByAssetData.length * 42 + 70) : 300 }}>
                {riskByAssetData.length === 0 ? (
                  <div className="heatmap-empty">Sin datos de riesgo para el rango actual.</div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={riskByAssetData} layout="vertical" margin={{ left: 20, right: 20 }}>
                      <CartesianGrid strokeDasharray={chartTheme.grid.strokeDasharray} stroke={chartTheme.grid.stroke} horizontal={false} />
                      <XAxis type="number" tick={chartTheme.axis.tick} axisLine={chartTheme.axis.axisLine} />
                      <YAxis type="category" dataKey="asset" width={220} tick={{ ...chartTheme.axis.tick, fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={chartTheme.tooltip.contentStyle} formatter={(value) => [`${value}`, "Riesgo acumulado"]} />
                      <Bar dataKey="risk" fill={chartTheme.colors.accent} radius={[0, 4, 4, 0]} barSize={24} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>

            <div className="chart-card chart-card--aging">
              <h3 className="chart-title">Aging de vulnerabilidades abiertas</h3>
              <div className="chart-wrapper" style={{ height: 280 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={agingBucketsData}>
                    <CartesianGrid strokeDasharray={chartTheme.grid.strokeDasharray} stroke={chartTheme.grid.stroke} vertical={false} />
                    <XAxis dataKey="range" tick={chartTheme.axis.tick} axisLine={chartTheme.axis.axisLine} tickLine={false} />
                    <YAxis tick={chartTheme.axis.tick} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} formatter={(value) => [`${value}`, "Hallazgos"]} />
                    <Bar dataKey="total" fill={chartTheme.colors.warning} radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="chart-card chart-card--sla">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Cumplimiento SLA por severidad</h3>
                <span className="chart-caption">Global: {globalSlaCompliance}%</span>
              </div>
              <div className="dashboard-sla-list">
                {slaComplianceData.map((item) => (
                  <div key={item.severity} className="dashboard-sla-item">
                    <div className="dashboard-sla-meta">
                      <span>{item.label}</span>
                      <strong>{item.compliance}%</strong>
                    </div>
                    <div className="dashboard-sla-track">
                      <span className="dashboard-sla-fill" style={{ width: `${item.compliance}%` }} />
                    </div>
                    <div className="dashboard-sla-foot">
                      <span>{item.within} dentro SLA</span>
                      <span>{item.overdue} fuera</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="chart-card chart-card--open-trend">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Tendencia de hallazgos abiertos</h3>
                <div className="dashboard-range-chips">
                  {OPEN_TREND_WINDOWS.map((days) => (
                    <button
                      key={days}
                      type="button"
                      className={`dashboard-range-chip ${openTrendWindow === days ? "dashboard-range-chip--active" : ""}`}
                      onClick={() => setOpenTrendWindow(days)}
                    >
                      {days}d
                    </button>
                  ))}
                </div>
              </div>
              <div className="chart-wrapper" style={{ height: 300 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={openTrendData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorOpenTrend" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={chartTheme.colors.accent} stopOpacity={0.3} />
                        <stop offset="95%" stopColor={chartTheme.colors.accent} stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray={chartTheme.grid.strokeDasharray} stroke={chartTheme.grid.stroke} vertical={false} />
                    <XAxis dataKey="name" tick={chartTheme.axis.tick} axisLine={chartTheme.axis.axisLine} tickLine={false} />
                    <YAxis tick={chartTheme.axis.tick} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} formatter={(value) => [`${value}`, "Abiertos"]} />
                    <Area type="monotone" dataKey="abiertos" stroke={chartTheme.colors.accent} strokeWidth={2} fill="url(#colorOpenTrend)" dot={false} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="chart-card chart-card--recurrence">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Reincidencia (Top 10)</h3>
                <span className="chart-caption">Hallazgos repetidos por activo</span>
              </div>
              <div className="table-container dashboard-recurrence-table-wrap">
                <table className="table dashboard-recurrence-table">
                  <thead>
                    <tr>
                      <th>Hallazgo</th>
                      <th>Activo</th>
                      <th>Severidad</th>
                      <th>Repeticiones</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recurrenceData.map((row) => (
                      <tr key={row.id}>
                        <td><span className="dashboard-recurrence-text" title={row.title}>{row.title}</span></td>
                        <td><span className="dashboard-recurrence-text" title={row.asset}>{row.asset}</span></td>
                        <td><span className={`badge badge-${row.severity} dashboard-recurrence-badge`}>{severityLabels[row.severity] || row.severity}</span></td>
                        <td className="findings-occurrences">{row.repeats}</td>
                      </tr>
                    ))}
                    {recurrenceData.length === 0 && (
                      <tr>
                        <td colSpan={4}>
                          <div className="empty-state"><p>Sin hallazgos reincidentes</p></div>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="chart-card chart-card--donut">
              <h3 className="chart-title">Distribución por Severidad</h3>
              <div className="chart-wrapper chart-wrapper--donut" style={{ height: 320 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityChartData}
                      cx="50%"
                      cy="50%"
                      innerRadius={58}
                      outerRadius={84}
                      paddingAngle={3}
                      dataKey="value"
                      stroke="none"
                    >
                      {severityChartData.map((entry) => (
                        <Cell key={entry.key} fill={chartTheme.colors.severity[entry.key]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} />
                    <Legend
                      verticalAlign="bottom"
                      iconType="circle"
                      iconSize={8}
                      wrapperStyle={{ fontSize: "12px", color: chartTheme.axis.tick.fill }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="donut-center">
                  <span className="donut-center-value">{totalSeverityFindings}</span>
                  <span className="donut-center-label">Total</span>
                </div>
              </div>
            </div>

            <div className="chart-card">
              <h3 className="chart-title">Hallazgos por Fuente</h3>
              <div className="chart-wrapper" style={{ height: 280 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={toolChartData} layout="vertical" margin={{ left: 20 }}>
                    <CartesianGrid
                      strokeDasharray={chartTheme.grid.strokeDasharray}
                      stroke={chartTheme.grid.stroke}
                      horizontal={false}
                    />
                    <XAxis
                      type="number"
                      tick={chartTheme.axis.tick}
                      axisLine={chartTheme.axis.axisLine}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      tick={{
                        ...chartTheme.axis.tick,
                        fontFamily: "'JetBrains Mono', monospace",
                      }}
                      axisLine={false}
                      tickLine={false}
                      width={120}
                    />
                    <Tooltip
                      contentStyle={chartTheme.tooltip.contentStyle}
                      cursor={{ fill: getCSSVar("--accent-primary-subtle") }}
                    />
                    <Bar dataKey="count" fill={chartTheme.colors.accent} radius={[0, 4, 4, 0]} barSize={24} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="chart-card chart-card--wide">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Ciclo de vida de vulnerabilidades críticas y altas</h3>
                <span className="chart-caption">Top 10 por mayor permanencia en la infraestructura</span>
              </div>
              <div className="lifecycle-kpis">
                <div className="lifecycle-kpi">
                  <span className="lifecycle-kpi-label">Promedio</span>
                  <strong className="lifecycle-kpi-value">{lifecycleStats.averageDays}d</strong>
                </div>
                <div className="lifecycle-kpi">
                  <span className="lifecycle-kpi-label">Máximo</span>
                  <strong className="lifecycle-kpi-value">{lifecycleStats.maxDays}d</strong>
                </div>
                <div className="lifecycle-kpi">
                  <span className="lifecycle-kpi-label">Más de 30 días</span>
                  <strong className="lifecycle-kpi-value">{lifecycleStats.over30Days}</strong>
                </div>
              </div>
              <div className="chart-wrapper" style={{ height: lifecycleChartData.length ? Math.max(320, lifecycleChartData.length * 42 + 80) : 320 }}>
                {lifecycleChartData.length === 0 ? (
                  <div className="heatmap-empty">Sin vulnerabilidades críticas o altas con datos suficientes de first seen / last seen.</div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={lifecycleChartData} layout="vertical" margin={{ left: 20, right: 20 }}>
                      <CartesianGrid
                        strokeDasharray={chartTheme.grid.strokeDasharray}
                        stroke={chartTheme.grid.stroke}
                        horizontal={false}
                      />
                      <XAxis
                        type="number"
                        tick={chartTheme.axis.tick}
                        axisLine={chartTheme.axis.axisLine}
                        tickFormatter={(value) => new Date(lifecycleChartData[0].firstSeenDate.getTime() + value).toLocaleDateString("es-CO", { month: "short", day: "2-digit" })}
                      />
                      <YAxis
                        type="category"
                        dataKey="label"
                        tick={{
                          ...chartTheme.axis.tick,
                          fontSize: 11,
                        }}
                        axisLine={false}
                        tickLine={false}
                        width={260}
                      />
                      <Tooltip
                        contentStyle={chartTheme.tooltip.contentStyle}
                        cursor={{ fill: getCSSVar("--accent-primary-subtle") }}
                        formatter={(value, name, item) => {
                          if (name === "durationMs") {
                            return [`${item.payload.lifeDays} días`, "Vida útil"];
                          }
                          return [value, name];
                        }}
                        labelFormatter={(label, payload) => {
                          const row = payload?.[0]?.payload;
                          if (!row) {
                            return label;
                          }
                          return `${row.title} · ${row.assetName} | First seen: ${row.startLabel} | Last seen: ${row.endLabel}`;
                        }}
                      />
                      <Bar dataKey="offsetMs" stackId="lifecycle" fill="transparent" isAnimationActive={false} />
                      <Bar dataKey="durationMs" stackId="lifecycle" radius={[0, 4, 4, 0]} isAnimationActive={false}>
                        {lifecycleChartData.map((entry) => (
                          <Cell key={entry.key} fill={chartTheme.colors.severity[entry.severity] || chartTheme.colors.accent} />
                        ))}
                        <LabelList
                          dataKey="lifeDays"
                          position="right"
                          formatter={(value) => `${value}d`}
                          fill={getCSSVar("--text-secondary")}
                          fontSize={11}
                        />
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
              {lifecycleChartData.length > 0 && (
                <div className="chart-footnote">
                  Cada barra representa la vida util de la vulnerabilidad en la infraestructura entre <strong>First seen</strong> y <strong>Last seen</strong>.
                </div>
              )}
            </div>

            <div className="chart-card chart-card--wide">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Ciclo de vida de vulnerabilidades cerradas (critical / high)</h3>
                <span className="chart-caption">Cantidad de hallazgos cerrados por severidad</span>
              </div>
              <div className="dashboard-date-filters">
                <div className="form-group">
                  <label className="form-label">Cerradas desde</label>
                  <input
                    className="form-input"
                    type="date"
                    value={lifecycleDateRange.from}
                    onChange={(event) =>
                      setLifecycleDateRange((prev) => ({ ...prev, from: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Cerradas hasta</label>
                  <input
                    className="form-input"
                    type="date"
                    value={lifecycleDateRange.to}
                    onChange={(event) =>
                      setLifecycleDateRange((prev) => ({ ...prev, to: event.target.value }))
                    }
                  />
                </div>
                <div className="form-group dashboard-date-filters-action">
                  <label className="form-label">&nbsp;</label>
                  <button
                    className="btn btn-secondary"
                    type="button"
                    onClick={() => setLifecycleDateRange({ from: "", to: "" })}
                  >
                    Limpiar rango
                  </button>
                </div>
              </div>
              <div className="dashboard-inline-stats">
                {closedSeverityChartData.map((item) => (
                  <div key={item.key} className={`dashboard-inline-stat dashboard-inline-stat--${item.key}`}>
                    <strong>{item.value}</strong>
                    <span>{item.name} cerradas</span>
                  </div>
                ))}
                <div className="dashboard-inline-stat dashboard-inline-stat--total">
                  <strong>{totalClosedInRange}</strong>
                  <span>Total cerradas</span>
                </div>
              </div>
              <div className="chart-wrapper" style={{ height: 320 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={closedSeverityChartData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <CartesianGrid
                      strokeDasharray={chartTheme.grid.strokeDasharray}
                      stroke={chartTheme.grid.stroke}
                      vertical={false}
                    />
                    <XAxis
                      dataKey="name"
                      tick={chartTheme.axis.tick}
                      axisLine={chartTheme.axis.axisLine}
                      tickLine={false}
                    />
                    <YAxis
                      tick={chartTheme.axis.tick}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={chartTheme.tooltip.contentStyle}
                      cursor={{ fill: getCSSVar("--accent-primary-subtle") }}
                      formatter={(value) => [`${value}`, "Cerradas"]}
                    />
                    <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                      {closedSeverityChartData.map((entry) => (
                        <Cell key={entry.key} fill={chartTheme.colors.severity[entry.key] || chartTheme.colors.accent} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="chart-footnote">
                Conteo de hallazgos con estado <strong>fixed</strong> dentro del rango de fecha de cierre seleccionado, excluyendo severidad <strong>info</strong>.
              </div>
            </div>

            <div className="chart-card chart-card--wide">
              <div className="chart-title-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
                <h3 className="chart-title">Tendencia de Hallazgos</h3>
                <select
                  className="form-select"
                  value={trendGranularity}
                  onChange={(event) => setTrendGranularity(event.target.value)}
                  style={{ maxWidth: "160px", fontSize: "12px", padding: "6px 10px" }}
                >
                  <option value="day">Dia</option>
                  <option value="week">Semana</option>
                  <option value="month">Mes</option>
                </select>
              </div>
              <div className="chart-wrapper" style={{ height: 300 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorHallazgos" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={chartTheme.colors.accent} stopOpacity={0.3} />
                        <stop offset="95%" stopColor={chartTheme.colors.accent} stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid
                      strokeDasharray={chartTheme.grid.strokeDasharray}
                      stroke={chartTheme.grid.stroke}
                      vertical={false}
                    />
                    <XAxis
                      dataKey="name"
                      tick={chartTheme.axis.tick}
                      axisLine={chartTheme.axis.axisLine}
                      tickLine={false}
                    />
                    <YAxis
                      tick={chartTheme.axis.tick}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={chartTheme.tooltip.contentStyle}
                      cursor={{
                        stroke: chartTheme.colors.accent,
                        strokeWidth: 1,
                        strokeDasharray: "4 4",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="hallazgos"
                      stroke={chartTheme.colors.accent}
                      strokeWidth={2}
                      fill="url(#colorHallazgos)"
                      dot={{ r: 4, fill: chartTheme.colors.accent, stroke: getCSSVar("--bg-secondary"), strokeWidth: 2 }}
                      activeDot={{ r: 6, fill: chartTheme.colors.accentHover, stroke: getCSSVar("--bg-secondary"), strokeWidth: 2 }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="chart-card chart-card--donut">
              <h3 className="chart-title">Distribución por Estado</h3>
              <div className="chart-wrapper chart-wrapper--donut" style={{ height: 320 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={statusChartData}
                      cx="50%"
                      cy="50%"
                      innerRadius={58}
                      outerRadius={84}
                      paddingAngle={3}
                      dataKey="value"
                      stroke="none"
                    >
                      {statusChartData.map((entry) => (
                        <Cell key={entry.key} fill={chartTheme.colors.status[entry.key]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={chartTheme.tooltip.contentStyle} />
                    <Legend
                      verticalAlign="bottom"
                      iconType="circle"
                      iconSize={8}
                      wrapperStyle={{ fontSize: "12px", color: chartTheme.axis.tick.fill }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="donut-center">
                  <span className="donut-center-value">{totalStatusFindings}</span>
                  <span className="donut-center-label">Total</span>
                </div>
              </div>
            </div>

            <div className="chart-card">
              <h3 className="chart-title">Activos con más hallazgos</h3>
              <div className="table-container dashboard-top-assets-table-wrap">
                <table className="table dashboard-top-assets-table">
                  <thead>
                    <tr>
                      <th>Activo</th>
                      <th>Severidad máx.</th>
                      <th>Responsable</th>
                      <th>Total</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topAssets.map((asset) => (
                      <tr key={asset.assetId}>
                        <td>
                          <span className="dashboard-table-text dashboard-table-text--asset" title={asset.name}>{asset.name}</span>
                        </td>
                        <td>
                          <span className={`badge badge-${asset.maxSeverity || "info"} dashboard-compact-badge`}>
                            {severityLabels[asset.maxSeverity] || "Info"}
                          </span>
                        </td>
                        <td><span className="dashboard-table-text" title={asset.owner || "—"}>{asset.owner || "—"}</span></td>
                        <td className="findings-occurrences">{asset.total}</td>
                      </tr>
                    ))}
                    {topAssets.length === 0 && (
                      <tr>
                        <td colSpan={4}>
                          <div className="empty-state">
                            <p>Sin datos disponibles</p>
                          </div>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="chart-card chart-card--wide">
              <h3 className="chart-title">Mapa de Calor: Top 10 Activos × Severidad</h3>
              <div className="heatmap">
                <div className="heatmap-header">
                  <span className="heatmap-corner" />
                  {["Crítica", "Alta", "Media", "Baja"].map((label) => (
                    <span key={label} className="heatmap-col-label">{label}</span>
                  ))}
                </div>
                {heatmapData.length === 0 ? (
                  <div className="heatmap-empty">Sin hallazgos críticos, altos, medios o bajos para mostrar.</div>
                ) : (
                  heatmapData.map((row) => {
                    const maxVal = Math.max(1, ...HEATMAP_SEVERITIES.map((severity) => row[severity] || 0));
                    return (
                      <div key={row.asset} className="heatmap-row">
                        <span className="heatmap-row-label" title={`${row.asset} · ${row.total} hallazgos`}>{row.asset}</span>
                        {HEATMAP_SEVERITIES.map((sev) => {
                          const value = row[sev] || 0;
                          const intensity = value / maxVal;
                          const alpha = intensity * 0.6 + 0.15;
                          const baseColor = chartTheme.colors.severity[sev];
                          const heatColor = toRgba(baseColor, alpha);
                          return (
                            <span
                              key={sev}
                              className="heatmap-cell"
                              style={{
                                backgroundColor: value > 0
                                  ? heatColor
                                  : "var(--bg-tertiary)",
                              }}
                              title={`${row.asset}: ${value} ${severityLabels[sev] || sev}`}
                            >
                              {value > 0 ? value : ""}
                            </span>
                          );
                        })}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
