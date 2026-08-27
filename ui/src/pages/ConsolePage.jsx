import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { EmptyState } from "../components/common/EmptyState";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch, fetchAllPaginated } from "../utils/api";
import "../Assets.css";
import "../Design.css";

const POLL_INTERVAL_MS = 1200;
const MAX_POLL_ATTEMPTS = 20;

const TENABLE_TAG = "tenable";
const TENABLE_WAS_TAG = "tenable_was";
const TENABLE_UUID_PREFIX = "tenable_uuid:";
const TENABLE_WAS_ID_PREFIX = "tenable_was_id:";

const ASSET_ORIGIN_OPTIONS = [
  { value: "all", label: "Todos" },
  { value: "tenable_vm", label: "Tenable VM" },
  { value: "tenable_was", label: "Tenable WAS" },
  { value: "manual", label: "Manual" },
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

function getAssetOriginKey(asset) {
  if (isTenableWasAsset(asset)) {
    return "tenable_was";
  }
  return isTenableAsset(asset) ? "tenable_vm" : "manual";
}

export default function ConsolePage() {
  const { user } = useAuth();
  const { projectId } = useProject();
  const [assets, setAssets] = useState([]);
  const [tenableAgents, setTenableAgents] = useState([]);
  const [remoteAccess, setRemoteAccess] = useState(null);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [protocol, setProtocol] = useState("ssh");
  const [search, setSearch] = useState("");
  const [originFilter, setOriginFilter] = useState("all");
  const [pinging, setPinging] = useState(false);
  const [checkingStatus, setCheckingStatus] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState([]);
  const [agentHistory, setAgentHistory] = useState([]);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      if (!user || !projectId) {
        if (!cancelled) {
          setAssets([]);
          setTenableAgents([]);
          setRemoteAccess(null);
        }
        return;
      }
      try {
        setAssetsLoading(true);
        const [assetsData, agentsData, remoteAccessResponse] = await Promise.all([
          fetchAllPaginated(`${API_BASE}/assets?project_id=${projectId}`),
          fetchAllPaginated(`${API_BASE}/agents?project_id=${projectId}`),
          authFetch(`${API_BASE}/projects/${projectId}/integrations/remote-access`),
        ]);
        if (!cancelled) {
          setAssets(assetsData);
          setTenableAgents(agentsData);
          setRemoteAccess(remoteAccessResponse.ok ? await remoteAccessResponse.json() : null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "No se pudieron cargar los activos");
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
  }, [projectId, user]);

  useEffect(() => {
    setSelectedAssetId("");
    setHistory([]);
    setAgentHistory([]);
  }, [projectId]);

  const filteredAssets = useMemo(() => {
    const query = search.trim().toLowerCase();
    return assets.filter((asset) => {
      if (originFilter !== "all" && getAssetOriginKey(asset) !== originFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      return [asset.name, asset.uri].filter(Boolean).join(" ").toLowerCase().includes(query);
    });
  }, [assets, search, originFilter]);

  const selectedAsset = useMemo(
    () => assets.find((asset) => String(asset.id) === String(selectedAssetId)) || null,
    [assets, selectedAssetId]
  );

  const matchingAgent = useMemo(
    () => tenableAgents.find((agent) => String(agent.asset_id) === String(selectedAssetId)) || null,
    [tenableAgents, selectedAssetId]
  );

  useEffect(() => {
    if (matchingAgent?.platform) {
      setProtocol(matchingAgent.platform.toUpperCase().includes("WIN") ? "winrm" : "ssh");
    }
  }, [matchingAgent]);

  const remoteAccessReady = Boolean(
    remoteAccess?.enabled &&
      (protocol === "winrm"
        ? remoteAccess?.has_winrm_password
        : remoteAccess?.has_ssh_password || remoteAccess?.has_ssh_private_key)
  );

  async function runJob({ startUrl, pollUrlBase, body }) {
    const response = await authFetch(startUrl, { method: "POST", body: JSON.stringify(body) });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.detail || "No se pudo iniciar la acción");
    }
    const job = await response.json();

    let result = null;
    for (let attempts = 0; attempts < MAX_POLL_ATTEMPTS; attempts += 1) {
      await sleep(POLL_INTERVAL_MS);
      const resultResponse = await authFetch(`${pollUrlBase}/${job.job_id}`);
      if (!resultResponse.ok) {
        throw new Error("No se pudo consultar el resultado");
      }
      const data = await resultResponse.json();
      if (data.status === "done") {
        result = data;
        break;
      }
    }
    if (!result) {
      throw new Error("La acción no respondió a tiempo");
    }
    return { job, result };
  }

  async function handlePing() {
    if (!selectedAssetId || !projectId) {
      return;
    }
    setPinging(true);
    setError("");
    try {
      const { job, result } = await runJob({
        startUrl: `${API_BASE}/projects/${projectId}/console/ping`,
        pollUrlBase: `${API_BASE}/projects/${projectId}/console/ping`,
        body: { asset_id: Number(selectedAssetId) },
      });
      setHistory((prev) => [
        {
          id: job.job_id,
          target: job.target,
          assetLabel: selectedAsset?.name || selectedAsset?.uri || job.target,
          at: new Date(),
          ...result,
        },
        ...prev,
      ].slice(0, 20));
    } catch (err) {
      setError(err.message || "No se pudo completar el ping");
    } finally {
      setPinging(false);
    }
  }

  async function handleAgentStatus() {
    if (!selectedAssetId || !projectId) {
      return;
    }
    setCheckingStatus(true);
    setError("");
    try {
      const { job, result } = await runJob({
        startUrl: `${API_BASE}/projects/${projectId}/console/agent-status`,
        pollUrlBase: `${API_BASE}/projects/${projectId}/console/job`,
        body: { asset_id: Number(selectedAssetId), protocol },
      });
      setAgentHistory((prev) => [
        {
          id: job.job_id,
          kind: "Estado del agente",
          target: job.target,
          protocol,
          assetLabel: selectedAsset?.name || selectedAsset?.uri || job.target,
          at: new Date(),
          ...result,
        },
        ...prev,
      ].slice(0, 20));
    } catch (err) {
      setError(err.message || "No se pudo consultar el estado del agente");
    } finally {
      setCheckingStatus(false);
    }
  }

  async function handleAgentInstall() {
    if (!selectedAssetId || !projectId) {
      return;
    }
    if (
      !window.confirm(
        `¿Instalar el agente de Tenable en ${selectedAsset?.name || selectedAsset?.uri} vía ${protocol.toUpperCase()}? Esto ejecuta comandos con privilegios en el servidor.`
      )
    ) {
      return;
    }
    setInstalling(true);
    setError("");
    try {
      const { job, result } = await runJob({
        startUrl: `${API_BASE}/projects/${projectId}/console/agent-install`,
        pollUrlBase: `${API_BASE}/projects/${projectId}/console/job`,
        body: { asset_id: Number(selectedAssetId), protocol },
      });
      setAgentHistory((prev) => [
        {
          id: job.job_id,
          kind: "Instalar agente",
          target: job.target,
          protocol,
          assetLabel: selectedAsset?.name || selectedAsset?.uri || job.target,
          at: new Date(),
          ...result,
        },
        ...prev,
      ].slice(0, 20));
    } catch (err) {
      setError(err.message || "No se pudo instalar el agente");
    } finally {
      setInstalling(false);
    }
  }

  if (!projectId) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para usar la consola."
      />
    );
  }

  const anyActionRunning = pinging || checkingStatus || installing;

  return (
    <section className="design-section">
      <div className="design-header">
        <div>
          <h2 className="design-title">Consola</h2>
          <p className="design-subtitle">
            Ping, estado del agente Tenable e instalación remota contra los activos inventariados del proyecto.
          </p>
        </div>
      </div>

      {error && <div className="design-banner design-banner--error">{error}</div>}
      {!remoteAccess?.enabled && (
        <div className="design-banner">
          El acceso remoto (SSH/WinRM) no está configurado para este proyecto —{" "}
          <Link to="/integrations">configúralo en Integraciones</Link> para poder consultar o instalar el agente.
          Ping no requiere esta configuración.
        </div>
      )}

      <div className="design-grid">
        <article className="card design-card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Seleccionar activo</h3>
              <p className="card-subtitle">Solo se puede actuar contra activos ya inventariados.</p>
            </div>
          </div>
          <div className="design-form">
            <div className="form-group">
              <label className="form-label">Buscar</label>
              <input
                className="form-input"
                type="text"
                placeholder="nombre o IP del activo"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="form-label">Origen</label>
              <select className="form-select" value={originFilter} onChange={(event) => setOriginFilter(event.target.value)}>
                {ASSET_ORIGIN_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </div>
            <div className="form-group">
              <label className="form-label">Activo ({filteredAssets.length})</label>
              <div className="console-asset-list">
                {assetsLoading ? (
                  <div className="console-asset-list-empty">Cargando activos...</div>
                ) : filteredAssets.length === 0 ? (
                  <div className="console-asset-list-empty">Sin activos con este filtro/búsqueda.</div>
                ) : (
                  filteredAssets.map((asset) => (
                    <button
                      key={asset.id}
                      type="button"
                      className={`console-asset-option ${String(asset.id) === String(selectedAssetId) ? "console-asset-option--active" : ""}`}
                      onClick={() => setSelectedAssetId(String(asset.id))}
                    >
                      <span className="console-asset-option-name">{asset.name || asset.uri}</span>
                      {asset.name && <span className="console-asset-option-uri">{asset.uri}</span>}
                    </button>
                  ))
                )}
              </div>
              {matchingAgent && (
                <span className="form-hint">
                  Agente Tenable detectado: {matchingAgent.platform || "plataforma desconocida"} · {matchingAgent.status === "on" ? "conectado" : "desconectado"}
                </span>
              )}
            </div>
            <div className="form-group">
              <label className="form-label">Protocolo (para estado/instalar)</label>
              <select className="form-select" value={protocol} onChange={(event) => setProtocol(event.target.value)}>
                <option value="ssh">SSH (Linux)</option>
                <option value="winrm">WinRM (Windows)</option>
              </select>
            </div>
            <div className="design-actions">
              <button
                className={`btn btn-primary ${pinging ? "btn-loading" : ""}`}
                type="button"
                onClick={handlePing}
                disabled={!selectedAssetId || anyActionRunning}
              >
                {pinging ? "Haciendo ping..." : "Ping"}
              </button>
              <button
                className={`btn btn-secondary ${checkingStatus ? "btn-loading" : ""}`}
                type="button"
                onClick={handleAgentStatus}
                disabled={!selectedAssetId || anyActionRunning || !remoteAccessReady}
                title={!remoteAccessReady ? "Configura credenciales en Integraciones para este protocolo" : undefined}
              >
                {checkingStatus ? "Consultando..." : "Estado del agente"}
              </button>
              <button
                className={`btn btn-secondary ${installing ? "btn-loading" : ""}`}
                type="button"
                onClick={handleAgentInstall}
                disabled={!selectedAssetId || anyActionRunning || !remoteAccessReady || !remoteAccess?.has_agent_linking_key}
                title={
                  !remoteAccess?.has_agent_linking_key
                    ? "Configura la linking key de Tenable en Integraciones"
                    : !remoteAccessReady
                      ? "Configura credenciales en Integraciones para este protocolo"
                      : undefined
                }
              >
                {installing ? "Instalando..." : "Instalar agente"}
              </button>
            </div>
          </div>
        </article>

        <article className="card design-card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Historial de ping</h3>
              <p className="card-subtitle">Resultados de esta sesión.</p>
            </div>
          </div>
          {history.length === 0 ? (
            <div className="design-preview-note" style={{ padding: "var(--space-lg)" }}>
              Aún no has hecho ningún ping.
            </div>
          ) : (
            <div className="table-container">
              <table className="table assets-table">
                <thead>
                  <tr>
                    <th>Activo</th>
                    <th>Destino</th>
                    <th>Resultado</th>
                    <th>Latencia</th>
                    <th>Pérdida</th>
                    <th>Hora</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((entry) => (
                    <tr key={`${entry.id}-${entry.at.getTime()}`} className="assets-row">
                      <td>{entry.assetLabel}</td>
                      <td className="file-path">{entry.target}</td>
                      <td>
                        <span className={`assets-data-state assets-data-state--${entry.success ? "good" : "bad"}`}>
                          {entry.success ? "Responde" : "No responde"}
                        </span>
                      </td>
                      <td>{entry.latency_ms != null ? `${entry.latency_ms} ms` : "—"}</td>
                      <td>{entry.packet_loss != null ? `${entry.packet_loss}%` : "—"}</td>
                      <td>{entry.at.toLocaleTimeString("es-CO")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>
      </div>

      <article className="card design-card" style={{ marginTop: "var(--space-lg)" }}>
        <div className="card-header">
          <div>
            <h3 className="card-title">Historial de agente</h3>
            <p className="card-subtitle">Estado consultado e instalaciones ejecutadas desde esta consola.</p>
          </div>
        </div>
        {agentHistory.length === 0 ? (
          <div className="design-preview-note" style={{ padding: "var(--space-lg)" }}>
            Aún no has consultado ni instalado el agente en ningún activo.
          </div>
        ) : (
          <div className="assets-ai-list" style={{ padding: "var(--space-lg)", display: "flex", flexDirection: "column", gap: "var(--space-md)" }}>
            {agentHistory.map((entry) => (
              <details key={`${entry.id}-${entry.at.getTime()}`} className="card" style={{ padding: "var(--space-md)" }}>
                <summary style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: "var(--space-sm)", flexWrap: "wrap" }}>
                  <strong>{entry.kind}</strong>
                  <span>{entry.assetLabel}</span>
                  <span className="file-path">{entry.target}</span>
                  <span className="badge badge-accent">{entry.protocol?.toUpperCase()}</span>
                  <span className={`assets-data-state assets-data-state--${entry.success ? "good" : "bad"}`}>
                    {entry.success ? "OK" : "Falló"}
                  </span>
                  <span style={{ marginLeft: "auto", color: "var(--text-muted)", fontSize: "var(--text-xs)" }}>
                    {entry.at.toLocaleTimeString("es-CO")}
                  </span>
                </summary>
                <pre className="findings-references" style={{ marginTop: "var(--space-sm)", whiteSpace: "pre-wrap" }}>
                  {entry.output || "Sin salida"}
                </pre>
              </details>
            ))}
          </div>
        )}
      </article>
    </section>
  );
}
