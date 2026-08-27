import { useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated } from "../utils/api";
import { severityLabels, severityRank } from "../utils/constants";
import "../Assets.css";

const PRODUCT_TYPE_OPTIONS = [
  { value: "all", label: "Todos" },
  { value: "Application", label: "Application" },
  { value: "Operating System", label: "Operating System" },
  { value: "Hardware", label: "Hardware" },
];

function parseSearchTerms(query) {
  return (query || "")
    .split(/[,;\n]+/)
    .map((term) => term.trim().toLowerCase())
    .filter(Boolean);
}

export default function SoftwarePage() {
  const { user } = useAuth();
  const { projectId } = useProject();
  const [software, setSoftware] = useState([]);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [search, setSearch] = useState("");
  const [vendorFilter, setVendorFilter] = useState("all");
  const [productTypeFilter, setProductTypeFilter] = useState("all");

  useEffect(() => {
    let cancelled = false;

    async function load() {
      if (!user || !projectId) {
        if (!cancelled) {
          setSoftware([]);
          setFindings([]);
        }
        return;
      }
      try {
        setLoading(true);
        setError("");
        const [softwareData, findingsData] = await Promise.all([
          fetchAllPaginated(`${API_BASE}/software?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
        ]);
        if (!cancelled) {
          setSoftware(softwareData);
          setFindings(findingsData);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudo cargar el software instalado");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    load();
    return () => {
      cancelled = true;
    };
  }, [projectId, user, reloadToken]);

  const vendorOptions = useMemo(() => {
    const vendors = new Set(software.map((item) => item.vendor).filter(Boolean));
    return ["all", ...Array.from(vendors).sort((a, b) => a.localeCompare(b))];
  }, [software]);

  const vendorSummaries = useMemo(() => {
    const byVendor = new Map();
    software.forEach((item) => {
      const vendor = item.vendor || "Sin fabricante";
      if (!byVendor.has(vendor)) {
        byVendor.set(vendor, { vendor, products: new Set(), assetIds: new Set() });
      }
      const entry = byVendor.get(vendor);
      entry.products.add(item.product);
      entry.assetIds.add(item.asset_id);
    });

    return Array.from(byVendor.values())
      .map((entry) => {
        const relatedFindings = findings.filter((finding) => entry.assetIds.has(finding.asset_id));
        const bySeverity = {};
        relatedFindings.forEach((finding) => {
          const key = finding.severity || "info";
          bySeverity[key] = (bySeverity[key] || 0) + 1;
        });
        const worstSeverity = Object.keys(bySeverity).sort(
          (a, b) => (severityRank[a] ?? 99) - (severityRank[b] ?? 99)
        )[0];
        return {
          vendor: entry.vendor,
          productCount: entry.products.size,
          assetCount: entry.assetIds.size,
          findingsTotal: relatedFindings.length,
          worstSeverity: worstSeverity || null,
        };
      })
      .sort((a, b) => {
        const rankA = severityRank[a.worstSeverity] ?? 99;
        const rankB = severityRank[b.worstSeverity] ?? 99;
        if (rankA !== rankB) {
          return rankA - rankB;
        }
        return b.findingsTotal - a.findingsTotal;
      });
  }, [software, findings]);

  const filteredSoftware = useMemo(() => {
    const terms = parseSearchTerms(search);
    return software.filter((item) => {
      if (vendorFilter !== "all" && item.vendor !== vendorFilter) {
        return false;
      }
      if (productTypeFilter !== "all" && item.product_type !== productTypeFilter) {
        return false;
      }
      if (!terms.length) {
        return true;
      }
      const haystack = [item.product, item.vendor, item.version, item.asset_name, item.asset_uri]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return terms.some((term) => haystack.includes(term));
    });
  }, [software, search, vendorFilter, productTypeFilter]);

  if (!projectId) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para ver el software instalado."
      />
    );
  }

  return (
    <section className="assets">
      <div className="assets-header">
        <div>
          <div className="assets-title">
            <svg className="assets-title-icon" viewBox="0 0 24 24" aria-hidden="true">
              <rect x="4" y="3" width="16" height="18" rx="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
              <path d="M8 8h8M8 12h8M8 16h5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <h2 className="page-title">Software</h2>
          </div>
          <p className="page-description">Inventario de software instalado detectado por Tenable en los activos del proyecto.</p>
        </div>
        <div className="assets-header-actions">
          <span className="badge badge-accent">{filteredSoftware.length} visibles</span>
          <button className="btn btn-ghost" type="button" onClick={() => setReloadToken((prev) => prev + 1)}>
            Recargar
          </button>
        </div>
      </div>

      {vendorSummaries.length > 0 && (
        <div className="card software-vendor-panel">
          <div className="software-vendor-panel-header">
            <h3 className="card-title">Por fabricante</h3>
            <p className="card-subtitle">
              Severidad más alta y total de hallazgos en los activos que tienen software de cada fabricante instalado
              (no son vulnerabilidades del paquete específico, sino del activo donde está instalado).
            </p>
          </div>
          <div className="software-vendor-grid">
            {vendorSummaries.map((summary) => (
              <button
                key={summary.vendor}
                type="button"
                className={`software-vendor-card ${vendorFilter === summary.vendor ? "software-vendor-card--active" : ""}`}
                onClick={() => setVendorFilter((prev) => (prev === summary.vendor ? "all" : summary.vendor))}
              >
                <div className="software-vendor-card-head">
                  <strong>{summary.vendor}</strong>
                  {summary.worstSeverity ? (
                    <span className={`badge badge-${summary.worstSeverity}`}>
                      {severityLabels[summary.worstSeverity] || summary.worstSeverity}
                    </span>
                  ) : (
                    <span className="badge badge-accent">Sin hallazgos</span>
                  )}
                </div>
                <div className="software-vendor-card-stats">
                  <span>{summary.productCount} producto{summary.productCount === 1 ? "" : "s"}</span>
                  <span>{summary.assetCount} activo{summary.assetCount === 1 ? "" : "s"}</span>
                  <span>Total de vulnerabilidades {summary.findingsTotal}</span>
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="card assets-filters">
        <div className="form-group">
          <label className="form-label">Vendor</label>
          <select className="form-select" value={vendorFilter} onChange={(event) => setVendorFilter(event.target.value)}>
            {vendorOptions.map((option) => (
              <option key={option} value={option}>{option === "all" ? "Todos" : option}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Tipo</label>
          <select className="form-select" value={productTypeFilter} onChange={(event) => setProductTypeFilter(event.target.value)}>
            {PRODUCT_TYPE_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Buscar</label>
          <input
            className="form-input"
            type="text"
            placeholder="producto, vendor, versión o activo"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>
      </div>

      {error ? (
        <EmptyState
          icon="error"
          title="No pudimos cargar el software"
          description={error}
          action={{ label: "Reintentar", onClick: () => setReloadToken((prev) => prev + 1) }}
        />
      ) : loading ? (
        <SkeletonTable rows={8} columns={5} />
      ) : filteredSoftware.length === 0 ? (
        <EmptyState
          icon="search"
          title="Sin software"
          description="No se encontró software instalado con los filtros actuales, o el proyecto aún no tiene una sincronización de Tenable con este dato."
        />
      ) : (
        <div className="table-container">
          <table className="table assets-table">
            <thead>
              <tr>
                <th>Producto</th>
                <th>Vendor</th>
                <th>Versión</th>
                <th>Activo</th>
                <th>Tipo</th>
              </tr>
            </thead>
            <tbody>
              {filteredSoftware.map((item) => (
                <tr key={item.id} className="assets-row">
                  <td>{item.product}</td>
                  <td>{item.vendor || "—"}</td>
                  <td className="file-path">{item.version || "—"}</td>
                  <td>{item.asset_name || item.asset_uri || "—"}</td>
                  <td>
                    <span className="badge badge-accent">{item.product_type || "Application"}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
