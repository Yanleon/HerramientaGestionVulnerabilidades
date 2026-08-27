import { Fragment, useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { SkeletonTable } from "../components/common/LoadingSkeleton";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated } from "../utils/api";
import { severityLabels, severityRank, statusLabels, statusOptions } from "../utils/constants";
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
import "../Users.css";
import "../Findings.css";

export default function AssignedFindingsPage() {
  const { user } = useAuth();
  const { projectId } = useProject();
  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [comments, setComments] = useState([]);
  const [commentsLoading, setCommentsLoading] = useState(false);
  const [newComment, setNewComment] = useState("");
  const [statusDrafts, setStatusDrafts] = useState({});
  const [savingId, setSavingId] = useState(null);
  const [aiRemediations, setAiRemediations] = useState([]);
  const [aiRemediationsLoading, setAiRemediationsLoading] = useState(false);
  const [aiGenerating, setAiGenerating] = useState(false);
  const [aiReviewLoading, setAiReviewLoading] = useState(false);
  const [aiNotes, setAiNotes] = useState("");
  const [aiProvider, setAiProvider] = useState("auto");
  const [aiModel, setAiModel] = useState("");
  const [aiCustomModel, setAiCustomModel] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadToken, setReloadToken] = useState(0);
  const [assetSearch, setAssetSearch] = useState("");
  const [expandedAssetKeys, setExpandedAssetKeys] = useState(new Set());

  useEffect(() => {
    let cancelled = false;

    async function loadAssignedFindings() {
      if (!user || !projectId) {
        setFindings([]);
        setAssets([]);
        return;
      }
      try {
        setLoading(true);
        setError("");
        const [findingItems, assetItems] = await Promise.all([
          fetchAllPaginated(`${API_BASE}/findings?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
        ]);
        if (!cancelled) {
          const assignedById = new Map();
          findingItems
            .filter((finding) => Number(finding.assignee_user_id) === Number(user.id))
            .forEach((finding) => assignedById.set(finding.id, finding));
          const assigned = Array.from(assignedById.values());
          setFindings(assigned);
          setAssets(assetItems);
          setStatusDrafts(Object.fromEntries(assigned.map((finding) => [finding.id, finding.status])));
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar tus vulnerabilidades asignadas");
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    loadAssignedFindings();
    return () => {
      cancelled = true;
    };
  }, [projectId, user, reloadToken]);

  const assetById = useMemo(() => new Map(assets.map((asset) => [asset.id, asset])), [assets]);
  const orderedFindings = useMemo(
    () => [...findings].sort((a, b) => (severityRank[a.severity] ?? 99) - (severityRank[b.severity] ?? 99)),
    [findings]
  );

  const assetGroups = useMemo(() => {
    const groups = new Map();
    orderedFindings.forEach((finding) => {
      const asset = assetById.get(finding.asset_id);
      const key = asset ? String(asset.id) : "sin-activo";
      if (!groups.has(key)) {
        groups.set(key, { key, asset, findings: [] });
      }
      groups.get(key).findings.push(finding);
    });
    return Array.from(groups.values()).sort((a, b) => {
      const rankA = Math.min(...a.findings.map((finding) => severityRank[finding.severity] ?? 99));
      const rankB = Math.min(...b.findings.map((finding) => severityRank[finding.severity] ?? 99));
      if (rankA !== rankB) {
        return rankA - rankB;
      }
      const labelA = a.asset?.name || a.asset?.uri || "Sin activo";
      const labelB = b.asset?.name || b.asset?.uri || "Sin activo";
      return labelA.localeCompare(labelB);
    });
  }, [orderedFindings, assetById]);

  const visibleAssetGroups = useMemo(() => {
    const query = assetSearch.trim().toLowerCase();
    if (!query) {
      return assetGroups;
    }
    return assetGroups.filter((group) => {
      const assetLabel = (group.asset?.name || group.asset?.uri || "Sin activo").toLowerCase();
      if (assetLabel.includes(query)) {
        return true;
      }
      return group.findings.some((finding) => finding.title.toLowerCase().includes(query));
    });
  }, [assetGroups, assetSearch]);

  function toggleAssetGroup(key) {
    setExpandedAssetKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  }

  function severitySummary(groupFindings) {
    const counts = {};
    groupFindings.forEach((finding) => {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    });
    return Object.entries(counts).sort(
      (a, b) => (severityRank[a[0]] ?? 99) - (severityRank[b[0]] ?? 99)
    );
  }

  useEffect(() => {
    let cancelled = false;

    async function loadComments() {
      if (!selectedFinding) {
        setComments([]);
        setNewComment("");
        return;
      }
      try {
        setCommentsLoading(true);
        const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}/comments`);
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.detail || "No se pudieron cargar los comentarios");
        }
        const data = await response.json();
        if (!cancelled) {
          setComments(Array.isArray(data) ? data : []);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los comentarios");
        }
      } finally {
        if (!cancelled) {
          setCommentsLoading(false);
        }
      }
    }

    loadComments();
    return () => {
      cancelled = true;
    };
  }, [selectedFinding]);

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
    const asset = assetById.get(selectedFinding.asset_id);
    const html = buildRemediationPdfHtml({
      finding: selectedFinding,
      recommendation,
      asset,
      assetName: asset?.name || asset?.uri || "Sin activo",
      assetUri: asset?.uri || "-",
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

  async function saveStatus(finding) {
    const nextStatus = statusDrafts[finding.id] || finding.status;
    if (nextStatus === finding.status) {
      return;
    }
    try {
      setSavingId(finding.id);
      setError("");
      const response = await authFetch(`${API_BASE}/findings/${finding.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo actualizar el estado");
      }
      const updated = await response.json();
      setFindings((prev) => prev.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)));
      setSelectedFinding((prev) => (prev?.id === updated.id ? { ...prev, ...updated } : prev));
      setStatusDrafts((prev) => ({ ...prev, [updated.id]: updated.status }));
    } catch (err) {
      setError(err.message || "No se pudo actualizar el estado");
    } finally {
      setSavingId(null);
    }
  }

  async function submitComment(event) {
    event.preventDefault();
    if (!selectedFinding || !newComment.trim()) {
      return;
    }
    try {
      setError("");
      const response = await authFetch(`${API_BASE}/findings/${selectedFinding.id}/comments`, {
        method: "POST",
        body: JSON.stringify({ message: newComment.trim() }),
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "No se pudo agregar el comentario");
      }
      const data = await response.json();
      setComments((prev) => [...prev, data]);
      setNewComment("");
    } catch (err) {
      setError(err.message || "No se pudo agregar el comentario");
    }
  }

  if (!projectId) {
    return (
      <EmptyState
        icon="findings"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto para ver tus vulnerabilidades asignadas."
      />
    );
  }

  return (
    <section className={`users-section findings-detail ${selectedFinding ? "has-drawer" : ""}`}>
      <div className="users-header">
        <div>
          <h2 className="users-title">
            <span className="users-title-icon">✓</span>
            Mis vulnerabilidades asignadas
          </h2>
          <p className="users-subtitle">Gestiona el estado de las vulnerabilidades que te asignaron.</p>
        </div>
        <div className="users-header-actions">
          <span className="badge badge-accent">{findings.length} asignadas</span>
          <span className="badge badge-info">{assetGroups.length} activo{assetGroups.length === 1 ? "" : "s"}</span>
          {assetGroups.length > 0 && (
            <>
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setExpandedAssetKeys(new Set(assetGroups.map((group) => group.key)))}
              >
                Expandir todo
              </button>
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setExpandedAssetKeys(new Set())}
              >
                Colapsar todo
              </button>
            </>
          )}
          <button className="btn btn-ghost" type="button" onClick={() => setReloadToken((prev) => prev + 1)}>
            Recargar
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error" style={{ marginBottom: "var(--space-lg)" }}>{error}</div>}

      {loading ? (
        <SkeletonTable rows={6} />
      ) : orderedFindings.length === 0 ? (
        <EmptyState
          icon="findings"
          title="Sin vulnerabilidades asignadas"
          description="Cuando te asignen una vulnerabilidad aparecerá aquí para que puedas gestionarla."
        />
      ) : (
        <>
          <div className="card assets-filters" style={{ marginBottom: "var(--space-lg)" }}>
            <div className="form-group" style={{ flex: 1 }}>
              <label className="form-label">Buscar</label>
              <input
                className="form-input"
                type="text"
                placeholder="nombre o IP del activo, título del hallazgo"
                value={assetSearch}
                onChange={(event) => setAssetSearch(event.target.value)}
              />
            </div>
          </div>

          {visibleAssetGroups.length === 0 ? (
            <EmptyState
              icon="search"
              title="Sin resultados"
              description="Ningún activo o hallazgo asignado coincide con la búsqueda."
              action={{ label: "Limpiar búsqueda", onClick: () => setAssetSearch("") }}
            />
          ) : (
            <div className="users-table-wrap">
              <table className="users-table">
                <thead>
                  <tr>
                    <th>Vulnerabilidad</th>
                    <th>Activo</th>
                    <th>Severidad</th>
                    <th>Estado</th>
                    <th style={{ width: "220px" }}>Acción</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleAssetGroups.map((group) => {
                    const expanded = expandedAssetKeys.has(group.key);
                    const assetLabel = group.asset?.name || group.asset?.uri || "Sin activo";
                    return (
                      <Fragment key={group.key}>
                        <tr
                          className="users-row assigned-asset-group-row"
                          onClick={() => toggleAssetGroup(group.key)}
                        >
                          <td colSpan={5}>
                            <div className="assigned-asset-group-header">
                              <span className={`assigned-asset-group-chevron ${expanded ? "assigned-asset-group-chevron--open" : ""}`}>
                                ▸
                              </span>
                              <strong>{assetLabel}</strong>
                              {group.asset?.uri && group.asset?.name && (
                                <span className="assigned-asset-group-uri">{group.asset.uri}</span>
                              )}
                              <span className="badge badge-accent">
                                {group.findings.length} hallazgo{group.findings.length === 1 ? "" : "s"}
                              </span>
                              {severitySummary(group.findings).map(([severity, count]) => (
                                <span key={severity} className={`badge badge-${severity}`}>
                                  {count} {severityLabels[severity] || severity}
                                </span>
                              ))}
                            </div>
                          </td>
                        </tr>
                        {expanded &&
                          group.findings.map((finding) => (
                            <tr key={finding.id} className="users-row">
                              <td>
                                <strong>{finding.title}</strong>
                                <div className="users-user-id">ID {finding.id}</div>
                              </td>
                              <td>{assetLabel}</td>
                              <td>
                                <span className={`badge badge-${finding.severity}`}>
                                  {severityLabels[finding.severity] || finding.severity}
                                </span>
                              </td>
                              <td>
                                <select
                                  className="form-select users-role-select"
                                  value={statusDrafts[finding.id] || finding.status}
                                  onChange={(event) =>
                                    setStatusDrafts((prev) => ({ ...prev, [finding.id]: event.target.value }))
                                  }
                                >
                                  {statusOptions.map((status) => (
                                    <option key={status} value={status}>
                                      {statusLabels[status] || status}
                                    </option>
                                  ))}
                                </select>
                              </td>
                              <td>
                                <button className="btn btn-ghost" type="button" onClick={() => setSelectedFinding(finding)}>
                                  Ver
                                </button>
                                <button
                                  className="btn btn-primary"
                                  type="button"
                                  disabled={savingId === finding.id || (statusDrafts[finding.id] || finding.status) === finding.status}
                                  onClick={() => saveStatus(finding)}
                                >
                                  Guardar
                                </button>
                              </td>
                            </tr>
                          ))}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {selectedFinding && (
        <aside className="findings-drawer">
          <div className="findings-drawer-header">
            <div>
              <span className={`badge badge-${selectedFinding.severity}`}>
                {severityLabels[selectedFinding.severity] || selectedFinding.severity}
              </span>
              <h3 className="findings-drawer-title">{selectedFinding.title}</h3>
            </div>
            <button className="btn btn-ghost btn-sm" type="button" onClick={() => setSelectedFinding(null)}>
              Cerrar
            </button>
          </div>

          <div className="findings-drawer-body">
            <div className="findings-meta-grid">
              <div className="findings-meta-item">
                <span className="findings-meta-label">Estado</span>
                <span>{statusLabels[selectedFinding.status] || selectedFinding.status}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Activo</span>
                <span>{assetById.get(selectedFinding.asset_id)?.name || "Sin activo"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">URI</span>
                <span>{assetById.get(selectedFinding.asset_id)?.uri || "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">CVSS</span>
                <span>{selectedFinding.cvss_score ?? "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">CWE</span>
                <span>{selectedFinding.cwe || "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">OWASP</span>
                <span>{selectedFinding.owasp || "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">ATT&CK</span>
                <span>{selectedFinding.attack_primary_technique_id || "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Tecnica</span>
                <span>{selectedFinding.attack_primary_technique_name || "-"}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Mitigaciones ATT&CK</span>
                <span>
                  {selectedFinding.attack_mitigations?.length
                    ? selectedFinding.attack_mitigations.slice(0, 3).join(", ")
                    : "-"}
                </span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Riesgo compuesto</span>
                {selectedFinding.risk_score != null ? (
                  <span className={`badge badge-${selectedFinding.risk_level || "info"}`}>
                    {(selectedFinding.risk_level || "info").toUpperCase()} · {selectedFinding.risk_score}
                  </span>
                ) : (
                  <span>-</span>
                )}
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Creado</span>
                <span>{new Date(selectedFinding.created_at).toLocaleString()}</span>
              </div>
              <div className="findings-meta-item">
                <span className="findings-meta-label">Actualizado</span>
                <span>{new Date(selectedFinding.updated_at).toLocaleString()}</span>
              </div>
            </div>

            <div>
              <span className="findings-meta-label">Descripción</span>
              <p className="findings-description">{selectedFinding.description || "Sin descripción."}</p>
            </div>

            <div className="findings-recommendations">
              <div className="findings-recommendation-block">
                <span className="findings-meta-label">Recomendación</span>
                <p>{selectedFinding.recommendation || "Sin recomendación registrada."}</p>
              </div>
              <div className="findings-recommendation-block">
                <span className="findings-meta-label">Referencias</span>
                <pre className="findings-references">{selectedFinding.references || "Sin referencias."}</pre>
              </div>
            </div>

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
                            <pre className="findings-references findings-ai-script-code">{buildExecutionScript({ finding: selectedFinding, recommendation, asset: assetById.get(selectedFinding.asset_id) })}</pre>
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

            <div className="findings-actions">
              <div className="findings-action-row">
                <div className="form-group">
                  <label className="form-label">Estado</label>
                  <select
                    className="form-select"
                    value={statusDrafts[selectedFinding.id] || selectedFinding.status}
                    onChange={(event) =>
                      setStatusDrafts((prev) => ({ ...prev, [selectedFinding.id]: event.target.value }))
                    }
                  >
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {statusLabels[status] || status}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  className="btn btn-primary btn-sm"
                  type="button"
                  disabled={savingId === selectedFinding.id || (statusDrafts[selectedFinding.id] || selectedFinding.status) === selectedFinding.status}
                  onClick={() => saveStatus(selectedFinding)}
                >
                  Guardar
                </button>
              </div>
            </div>

            <div className="findings-comments">
              <h4>Comentarios</h4>
              {commentsLoading ? (
                <p className="comment-empty">Cargando comentarios...</p>
              ) : comments.length === 0 ? (
                <p className="comment-empty">Sin comentarios todavía.</p>
              ) : (
                comments.map((comment) => (
                  <div key={comment.id} className="comment-item">
                    <span className="comment-meta">
                      {comment.user_id === user?.id ? user.email : `Usuario ${comment.user_id || "Sistema"}`} · {new Date(comment.created_at).toLocaleString()}
                    </span>
                    <p>{comment.message}</p>
                  </div>
                ))
              )}
              <form className="comment-form" onSubmit={submitComment}>
                <input
                  className="form-input"
                  type="text"
                  placeholder="Agregar comentario"
                  value={newComment}
                  onChange={(event) => setNewComment(event.target.value)}
                />
                <button className="btn btn-primary btn-sm" type="submit" disabled={!newComment.trim()}>
                  Guardar
                </button>
              </form>
            </div>
          </div>
        </aside>
      )}
    </section>
  );
}
