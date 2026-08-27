import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState } from "../components/common/EmptyState";
import { useAuth } from "../context/AuthContext";
import { useProject } from "../context/ProjectContext";
import { API_BASE, authFetch } from "../utils/api";
import {
  AI_PROVIDER_OPTIONS,
  defaultModelForProvider,
  modelsForProvider,
  providerUsesModel,
} from "../utils/aiModels";
import "../Integrations.css";

const DEFAULT_TENABLE_BASE_URL = "https://cloud.tenable.com";
const DEFAULT_WAZUH_API_BASE_URL = "https://localhost:55000";
function formatTimestamp(value) {
  if (!value) {
    return "Nunca";
  }
  return new Date(value).toLocaleString("es-CO");
}

function statusToneFor(status) {
  if (!status) {
    return "idle";
  }
  return status === "success" ? "success" : "failed";
}

export default function IntegrationsPage() {
  const { user } = useAuth();
  const { projectId } = useProject();
  const [activeTab, setActiveTab] = useState("tenable");
  const [tenableIntegration, setTenableIntegration] = useState(null);
  const [wazuhIntegration, setWazuhIntegration] = useState(null);
  const [aiIntegration, setAiIntegration] = useState(null);
  const [tenableForm, setTenableForm] = useState({
    enabled: false,
    baseUrl: DEFAULT_TENABLE_BASE_URL,
    syncEnabled: false,
    syncIntervalMinutes: 60,
    accessKey: "",
    secretKey: "",
  });
  const [wazuhForm, setWazuhForm] = useState({
    enabled: false,
    mode: "api",
    apiBaseUrl: DEFAULT_WAZUH_API_BASE_URL,
    apiUsername: "",
    apiPassword: "",
    apiVerifyTls: true,
    agentManagerAddress: "",
    agentName: "",
    agentGroup: "",
    agentId: "",
    agentRegistrationPassword: "",
  });
  const [aiForm, setAiForm] = useState({
    enabled: false,
    provider: "auto",
    model: "",
    apiKey: "",
  });
  const [remoteIntegration, setRemoteIntegration] = useState(null);
  const [remoteForm, setRemoteForm] = useState({
    enabled: false,
    sshUsername: "",
    sshPassword: "",
    sshPrivateKey: "",
    winrmUsername: "",
    winrmPassword: "",
    agentLinkingKey: "",
    installerUrlLinux: "",
    installerUrlWindows: "",
  });
  const [aiCustomModel, setAiCustomModel] = useState(false);
  const [loading, setLoading] = useState({ tenable: false, wazuh: false, ai: false, remote: false });
  const [saving, setSaving] = useState({ tenable: false, wazuh: false, ai: false, remote: false });
  const [testing, setTesting] = useState({ tenable: false, wazuh: false, ai: false });
  const [disconnecting, setDisconnecting] = useState({ tenable: false, wazuh: false, ai: false, remote: false });
  const [syncingTenable, setSyncingTenable] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [reloadToken, setReloadToken] = useState(0);

  const applyTenableIntegration = useCallback((data) => {
    setTenableIntegration(data);
    setTenableForm({
      enabled: Boolean(data?.enabled),
      baseUrl: data?.base_url || DEFAULT_TENABLE_BASE_URL,
      syncEnabled: Boolean(data?.sync_enabled),
      syncIntervalMinutes: Number(data?.sync_interval_minutes) || 60,
      accessKey: "",
      secretKey: "",
    });
  }, []);

  const applyWazuhIntegration = useCallback((data) => {
    setWazuhIntegration(data);
    setWazuhForm({
      enabled: Boolean(data?.enabled),
      mode: data?.mode || "api",
      apiBaseUrl: data?.api?.base_url || DEFAULT_WAZUH_API_BASE_URL,
      apiUsername: data?.api?.username || "",
      apiPassword: "",
      apiVerifyTls: data?.api?.verify_tls ?? true,
      agentManagerAddress: data?.agent?.manager_address || "",
      agentName: data?.agent?.agent_name || "",
      agentGroup: data?.agent?.agent_group || "",
      agentId: data?.agent?.agent_id || "",
      agentRegistrationPassword: "",
    });
  }, []);

  const applyAiIntegration = useCallback((data) => {
    const provider = data?.provider || "auto";
    const model = data?.model || "";
    const presetModels = modelsForProvider(provider);
    const isCustom = Boolean(model && !presetModels.includes(model));
    setAiCustomModel(isCustom);
    setAiIntegration(data);
    setAiForm({
      enabled: Boolean(data?.enabled),
      provider,
      model,
      apiKey: "",
    });
  }, []);

  const applyRemoteIntegration = useCallback((data) => {
    setRemoteIntegration(data);
    setRemoteForm({
      enabled: Boolean(data?.enabled),
      sshUsername: data?.ssh_username || "",
      sshPassword: "",
      sshPrivateKey: "",
      winrmUsername: data?.winrm_username || "",
      winrmPassword: "",
      agentLinkingKey: "",
      installerUrlLinux: data?.installer_url_linux || "",
      installerUrlWindows: data?.installer_url_windows || "",
    });
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function loadIntegrations() {
      if (!user || !projectId) {
        if (!cancelled) {
          setTenableIntegration(null);
          setWazuhIntegration(null);
          setAiIntegration(null);
          setRemoteIntegration(null);
          setError("");
          setSuccess("");
        }
        return;
      }

      if (!cancelled) {
        setLoading({ tenable: true, wazuh: true, ai: true, remote: true });
        setError("");
      }

      const [tenableResult, wazuhResult, aiResult, remoteResult] = await Promise.allSettled([
        authFetch(`${API_BASE}/projects/${projectId}/integrations/tenable-vm`).then(async (response) => {
          if (!response.ok) {
            const payload = await response.json().catch(() => ({}));
            throw new Error(payload.detail || "No se pudo cargar la integración de Tenable VM");
          }
          return response.json();
        }),
        authFetch(`${API_BASE}/projects/${projectId}/integrations/wazuh`).then(async (response) => {
          if (!response.ok) {
            const payload = await response.json().catch(() => ({}));
            throw new Error(payload.detail || "No se pudo cargar la integración de Wazuh");
          }
          return response.json();
        }),
        authFetch(`${API_BASE}/projects/${projectId}/integrations/ai-remediation`).then(async (response) => {
          if (!response.ok) {
            const payload = await response.json().catch(() => ({}));
            throw new Error(payload.detail || "No se pudo cargar la integración de IA");
          }
          return response.json();
        }),
        authFetch(`${API_BASE}/projects/${projectId}/integrations/remote-access`).then(async (response) => {
          if (!response.ok) {
            const payload = await response.json().catch(() => ({}));
            throw new Error(payload.detail || "No se pudo cargar el acceso remoto");
          }
          return response.json();
        }),
      ]);

      if (cancelled) {
        return;
      }

      const failures = [];
      if (tenableResult.status === "fulfilled") {
        applyTenableIntegration(tenableResult.value);
      } else {
        failures.push(tenableResult.reason?.message || "No se pudo cargar Tenable VM");
      }

      if (wazuhResult.status === "fulfilled") {
        applyWazuhIntegration(wazuhResult.value);
      } else {
        failures.push(wazuhResult.reason?.message || "No se pudo cargar Wazuh");
      }

      if (aiResult.status === "fulfilled") {
        applyAiIntegration(aiResult.value);
      } else {
        failures.push(aiResult.reason?.message || "No se pudo cargar IA");
      }

      if (remoteResult.status === "fulfilled") {
        applyRemoteIntegration(remoteResult.value);
      } else {
        failures.push(remoteResult.reason?.message || "No se pudo cargar el acceso remoto");
      }

      setLoading({ tenable: false, wazuh: false, ai: false, remote: false });
      if (failures.length) {
        setError(failures.join(" "));
      }
    }

    loadIntegrations();
    return () => {
      cancelled = true;
    };
  }, [applyAiIntegration, applyRemoteIntegration, applyTenableIntegration, applyWazuhIntegration, projectId, reloadToken, user]);

  const tenableStatusTone = useMemo(() => statusToneFor(tenableIntegration?.last_test_status), [tenableIntegration]);
  const tenableSyncStatusTone = useMemo(() => statusToneFor(tenableIntegration?.last_sync_status), [tenableIntegration]);
  const wazuhStatusTone = useMemo(() => statusToneFor(wazuhIntegration?.last_test_status), [wazuhIntegration]);
  const aiStatusTone = useMemo(() => statusToneFor(aiIntegration?.last_test_status), [aiIntegration]);

  const tenableHasUnsavedChanges = useMemo(() => {
    if (!tenableIntegration) {
      return false;
    }
    return (
      tenableForm.enabled !== Boolean(tenableIntegration.enabled) ||
      (tenableForm.baseUrl.trim() || DEFAULT_TENABLE_BASE_URL) !==
        (tenableIntegration.base_url || DEFAULT_TENABLE_BASE_URL) ||
      tenableForm.syncEnabled !== Boolean(tenableIntegration.sync_enabled) ||
      Number(tenableForm.syncIntervalMinutes || 60) !== Number(tenableIntegration.sync_interval_minutes || 60) ||
      Boolean(tenableForm.accessKey.trim()) ||
      Boolean(tenableForm.secretKey.trim())
    );
  }, [tenableForm, tenableIntegration]);

  const wazuhHasUnsavedChanges = useMemo(() => {
    if (!wazuhIntegration) {
      return false;
    }
    return (
      wazuhForm.enabled !== Boolean(wazuhIntegration.enabled) ||
      wazuhForm.mode !== (wazuhIntegration.mode || "api") ||
      (wazuhForm.apiBaseUrl.trim() || DEFAULT_WAZUH_API_BASE_URL) !==
        (wazuhIntegration.api?.base_url || DEFAULT_WAZUH_API_BASE_URL) ||
      wazuhForm.apiUsername !== (wazuhIntegration.api?.username || "") ||
      Boolean(wazuhForm.apiPassword.trim()) ||
      wazuhForm.apiVerifyTls !== Boolean(wazuhIntegration.api?.verify_tls) ||
      wazuhForm.agentManagerAddress !== (wazuhIntegration.agent?.manager_address || "") ||
      wazuhForm.agentName !== (wazuhIntegration.agent?.agent_name || "") ||
      wazuhForm.agentGroup !== (wazuhIntegration.agent?.agent_group || "") ||
      wazuhForm.agentId !== (wazuhIntegration.agent?.agent_id || "") ||
      Boolean(wazuhForm.agentRegistrationPassword.trim())
    );
  }, [wazuhForm, wazuhIntegration]);

  const aiHasUnsavedChanges = useMemo(() => {
    if (!aiIntegration) {
      return false;
    }
    const candidateModel = providerUsesModel(aiForm.provider) ? aiForm.model.trim() : "";
    return (
      aiForm.enabled !== Boolean(aiIntegration.enabled) ||
      aiForm.provider !== (aiIntegration.provider || "auto") ||
      candidateModel !== (aiIntegration.model || "") ||
      Boolean(aiForm.apiKey.trim())
    );
  }, [aiForm, aiIntegration]);

  const activeConfigured =
    activeTab === "tenable"
      ? tenableIntegration?.configured
      : activeTab === "wazuh"
        ? wazuhIntegration?.configured
        : activeTab === "remote"
          ? Boolean(
              remoteIntegration?.has_ssh_password ||
                remoteIntegration?.has_ssh_private_key ||
                remoteIntegration?.has_winrm_password
            )
          : aiIntegration?.configured;

  async function persistTenableConfiguration({ announce = true } = {}) {
    const payload = {
      enabled: tenableForm.enabled,
      base_url: tenableForm.baseUrl.trim() || DEFAULT_TENABLE_BASE_URL,
      sync_enabled: tenableForm.syncEnabled,
      sync_interval_minutes: Math.max(5, Number(tenableForm.syncIntervalMinutes) || 60),
    };
    if (tenableForm.accessKey.trim()) {
      payload.access_key = tenableForm.accessKey.trim();
    }
    if (tenableForm.secretKey.trim()) {
      payload.secret_key = tenableForm.secretKey.trim();
    }

    const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/tenable-vm`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const errorPayload = await response.json().catch(() => ({}));
      throw new Error(errorPayload.detail || "No se pudo guardar la integración de Tenable VM");
    }

    const data = await response.json();
    applyTenableIntegration(data);
    if (announce) {
      setSuccess("Configuración de Tenable VM guardada.");
    }
    return data;
  }

  async function persistWazuhConfiguration({ announce = true } = {}) {
    const payload = {
      enabled: wazuhForm.enabled,
      mode: wazuhForm.mode,
      api_base_url: wazuhForm.apiBaseUrl.trim() || DEFAULT_WAZUH_API_BASE_URL,
      api_username: wazuhForm.apiUsername.trim(),
      api_verify_tls: wazuhForm.apiVerifyTls,
      agent_manager_address: wazuhForm.agentManagerAddress.trim(),
      agent_name: wazuhForm.agentName.trim(),
      agent_group: wazuhForm.agentGroup.trim(),
      agent_id: wazuhForm.agentId.trim(),
    };
    if (wazuhForm.apiPassword.trim()) {
      payload.api_password = wazuhForm.apiPassword.trim();
    }
    if (wazuhForm.agentRegistrationPassword.trim()) {
      payload.agent_registration_password = wazuhForm.agentRegistrationPassword.trim();
    }

    const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/wazuh`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const errorPayload = await response.json().catch(() => ({}));
      throw new Error(errorPayload.detail || "No se pudo guardar la integración de Wazuh");
    }

    const data = await response.json();
    applyWazuhIntegration(data);
    if (announce) {
      setSuccess("Configuración de Wazuh guardada.");
    }
    return data;
  }

  async function persistAiConfiguration({ announce = true } = {}) {
    const candidateModel = providerUsesModel(aiForm.provider) ? aiForm.model.trim() : "";
    const payload = {
      enabled: aiForm.enabled,
      provider: aiForm.provider,
      model: candidateModel,
    };
    if (aiForm.apiKey.trim()) {
      payload.api_key = aiForm.apiKey.trim();
    }
    const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/ai-remediation`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const errorPayload = await response.json().catch(() => ({}));
      throw new Error(errorPayload.detail || "No se pudo guardar la integración de IA");
    }
    const data = await response.json();
    applyAiIntegration(data);
    if (announce) {
      setSuccess("Configuración de IA guardada.");
    }
    return data;
  }

  async function persistRemoteConfiguration({ announce = true } = {}) {
    const payload = {
      enabled: remoteForm.enabled,
      ssh_username: remoteForm.sshUsername.trim(),
      winrm_username: remoteForm.winrmUsername.trim(),
      installer_url_linux: remoteForm.installerUrlLinux.trim(),
      installer_url_windows: remoteForm.installerUrlWindows.trim(),
    };
    if (remoteForm.sshPassword.trim()) {
      payload.ssh_password = remoteForm.sshPassword.trim();
    }
    if (remoteForm.sshPrivateKey.trim()) {
      payload.ssh_private_key = remoteForm.sshPrivateKey.trim();
    }
    if (remoteForm.winrmPassword.trim()) {
      payload.winrm_password = remoteForm.winrmPassword.trim();
    }
    if (remoteForm.agentLinkingKey.trim()) {
      payload.agent_linking_key = remoteForm.agentLinkingKey.trim();
    }

    const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/remote-access`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const errorPayload = await response.json().catch(() => ({}));
      throw new Error(errorPayload.detail || "No se pudo guardar el acceso remoto");
    }

    const data = await response.json();
    applyRemoteIntegration(data);
    if (announce) {
      setSuccess("Acceso remoto guardado.");
    }
    return data;
  }

  async function handleRemoteSave(event) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving((prev) => ({ ...prev, remote: true }));
    try {
      await persistRemoteConfiguration();
    } catch (err) {
      setError(err.message || "No se pudo guardar el acceso remoto");
    } finally {
      setSaving((prev) => ({ ...prev, remote: false }));
    }
  }

  async function handleRemoteDisconnect() {
    if (!projectId) {
      return;
    }
    if (!window.confirm("Esto eliminará las credenciales de acceso remoto (SSH/WinRM) almacenadas para este proyecto. ¿Continuar?")) {
      return;
    }
    setError("");
    setSuccess("");
    setDisconnecting((prev) => ({ ...prev, remote: true }));
    try {
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/remote-access`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "No se pudo eliminar el acceso remoto");
      }
      const data = await response.json();
      applyRemoteIntegration(data);
      setSuccess("Acceso remoto eliminado.");
    } catch (err) {
      setError(err.message || "No se pudo eliminar el acceso remoto");
    } finally {
      setDisconnecting((prev) => ({ ...prev, remote: false }));
    }
  }

  function handleAiProviderChange(nextProvider) {
    const defaultModel = providerUsesModel(nextProvider) ? defaultModelForProvider(nextProvider) : "";
    setAiCustomModel(false);
    setAiForm((prev) => ({
      ...prev,
      provider: nextProvider,
      model: defaultModel,
    }));
  }

  function handleAiModelSelect(nextValue) {
    if (nextValue === "__custom__") {
      setAiCustomModel(true);
      setAiForm((prev) => ({ ...prev, model: "" }));
      return;
    }
    setAiCustomModel(false);
    setAiForm((prev) => ({ ...prev, model: nextValue }));
  }

  async function handleTenableSave(event) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving((prev) => ({ ...prev, tenable: true }));
    try {
      await persistTenableConfiguration();
    } catch (err) {
      setError(err.message || "No se pudo guardar la integración de Tenable VM");
    } finally {
      setSaving((prev) => ({ ...prev, tenable: false }));
    }
  }

  async function handleWazuhSave(event) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving((prev) => ({ ...prev, wazuh: true }));
    try {
      await persistWazuhConfiguration();
    } catch (err) {
      setError(err.message || "No se pudo guardar la integración de Wazuh");
    } finally {
      setSaving((prev) => ({ ...prev, wazuh: false }));
    }
  }

  async function handleAiSave(event) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving((prev) => ({ ...prev, ai: true }));
    try {
      await persistAiConfiguration();
    } catch (err) {
      setError(err.message || "No se pudo guardar la integración de IA");
    } finally {
      setSaving((prev) => ({ ...prev, ai: false }));
    }
  }

  async function handleTenableTest() {
    if (!projectId) {
      return;
    }
    setError("");
    setSuccess("");
    setTesting((prev) => ({ ...prev, tenable: true }));
    try {
      if (tenableHasUnsavedChanges) {
        await persistTenableConfiguration({ announce: false });
      }
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/tenable-vm/test`, {
        method: "POST",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "La prueba de conexión con Tenable VM falló");
      }
      const data = await response.json();
      applyTenableIntegration(data.integration);
      setSuccess(data.message || "Conexión exitosa con Tenable VM.");
    } catch (err) {
      setError(err.message || "La prueba de conexión con Tenable VM falló");
      setReloadToken((prev) => prev + 1);
    } finally {
      setTesting((prev) => ({ ...prev, tenable: false }));
    }
  }

  async function handleTenableSync() {
    if (!projectId) {
      return;
    }
    setError("");
    setSuccess("");
    setSyncingTenable(true);
    try {
      if (tenableHasUnsavedChanges) {
        await persistTenableConfiguration({ announce: false });
      }
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/tenable-vm/sync`, {
        method: "POST",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "La sincronización con Tenable VM falló");
      }
      const data = await response.json();
      const summary = [
        data.assets_created ? `${data.assets_created} activos nuevos` : "",
        data.findings_created ? `${data.findings_created} hallazgos nuevos` : "",
        data.findings_fixed ? `${data.findings_fixed} hallazgos cerrados` : "",
      ]
        .filter(Boolean)
        .join(". ");
      setSuccess(summary ? `${data.message} ${summary}.` : data.message || "Sincronización completada con Tenable VM.");
      setReloadToken((prev) => prev + 1);
    } catch (err) {
      setError(err.message || "La sincronización con Tenable VM falló");
    } finally {
      setSyncingTenable(false);
    }
  }

  async function handleWazuhTest() {
    if (!projectId) {
      return;
    }
    setError("");
    setSuccess("");
    setTesting((prev) => ({ ...prev, wazuh: true }));
    try {
      if (wazuhHasUnsavedChanges) {
        await persistWazuhConfiguration({ announce: false });
      }
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/wazuh/test`, {
        method: "POST",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "La validación de Wazuh falló");
      }
      const data = await response.json();
      applyWazuhIntegration(data.integration);
      setSuccess(data.message || "Validación de Wazuh completada.");
    } catch (err) {
      setError(err.message || "La validación de Wazuh falló");
      setReloadToken((prev) => prev + 1);
    } finally {
      setTesting((prev) => ({ ...prev, wazuh: false }));
    }
  }

  async function handleAiTest() {
    if (!projectId) {
      return;
    }
    setError("");
    setSuccess("");
    setTesting((prev) => ({ ...prev, ai: true }));
    try {
      if (aiHasUnsavedChanges) {
        await persistAiConfiguration({ announce: false });
      }
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/ai-remediation/test`, {
        method: "POST",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "La validación de IA falló");
      }
      const data = await response.json();
      applyAiIntegration(data.integration);
      setSuccess(data.message || "Validación de IA completada.");
    } catch (err) {
      setError(err.message || "La validación de IA falló");
      setReloadToken((prev) => prev + 1);
    } finally {
      setTesting((prev) => ({ ...prev, ai: false }));
    }
  }

  async function handleTenableDisconnect() {
    if (!projectId) {
      return;
    }
    if (!window.confirm("Esto eliminará las credenciales almacenadas de Tenable VM para este proyecto. ¿Continuar?")) {
      return;
    }

    setError("");
    setSuccess("");
    setDisconnecting((prev) => ({ ...prev, tenable: true }));
    try {
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/tenable-vm`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "No se pudo eliminar la integración de Tenable VM");
      }
      const data = await response.json();
      applyTenableIntegration(data);
      setSuccess("Integración de Tenable VM eliminada.");
    } catch (err) {
      setError(err.message || "No se pudo eliminar la integración de Tenable VM");
    } finally {
      setDisconnecting((prev) => ({ ...prev, tenable: false }));
    }
  }

  async function handleWazuhDisconnect() {
    if (!projectId) {
      return;
    }
    if (!window.confirm("Esto eliminará la configuración almacenada de Wazuh para este proyecto. ¿Continuar?")) {
      return;
    }

    setError("");
    setSuccess("");
    setDisconnecting((prev) => ({ ...prev, wazuh: true }));
    try {
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/wazuh`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "No se pudo eliminar la integración de Wazuh");
      }
      const data = await response.json();
      applyWazuhIntegration(data);
      setSuccess("Integración de Wazuh eliminada.");
    } catch (err) {
      setError(err.message || "No se pudo eliminar la integración de Wazuh");
    } finally {
      setDisconnecting((prev) => ({ ...prev, wazuh: false }));
    }
  }

  async function handleAiDisconnect() {
    if (!projectId) {
      return;
    }
    if (!window.confirm("Esto eliminará la configuración de IA de este proyecto. ¿Continuar?")) {
      return;
    }

    setError("");
    setSuccess("");
    setDisconnecting((prev) => ({ ...prev, ai: true }));
    try {
      const response = await authFetch(`${API_BASE}/projects/${projectId}/integrations/ai-remediation`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const errorPayload = await response.json().catch(() => ({}));
        throw new Error(errorPayload.detail || "No se pudo eliminar la integración de IA");
      }
      const data = await response.json();
      applyAiIntegration(data);
      setSuccess("Integración de IA eliminada.");
    } catch (err) {
      setError(err.message || "No se pudo eliminar la integración de IA");
    } finally {
      setDisconnecting((prev) => ({ ...prev, ai: false }));
    }
  }

  if (!projectId) {
    return (
      <EmptyState
        icon="default"
        title="Selecciona un proyecto"
        description="Elige un cliente y proyecto en el panel lateral para configurar Tenable VM o Wazuh."
      />
    );
  }

  return (
    <section className="integrations-section">
      <div className="integrations-header">
        <div>
          <h2 className="integrations-title">Integraciones</h2>
          <p className="integrations-subtitle">
            Configura en este proyecto conexiones con Tenable VM, Wazuh e IA para remediación.
          </p>
        </div>
        <div className="integrations-header-actions">
          <span className={`integrations-pill integrations-pill--${activeConfigured ? "ready" : "idle"}`}>
            {activeConfigured ? "Configuración lista" : "Sin configurar"}
          </span>
          <button className="btn btn-ghost" type="button" onClick={() => setReloadToken((prev) => prev + 1)}>
            Recargar
          </button>
        </div>
      </div>

      <div className="integrations-menu" role="tablist" aria-label="Selector de integraciones">
        <button
          type="button"
          className={`integrations-menu-item ${activeTab === "tenable" ? "integrations-menu-item--active" : ""}`}
          onClick={() => setActiveTab("tenable")}
        >
          Tenable VM
        </button>
        <button
          type="button"
          className={`integrations-menu-item ${activeTab === "wazuh" ? "integrations-menu-item--active" : ""}`}
          onClick={() => setActiveTab("wazuh")}
        >
          Wazuh
        </button>
        <button
          type="button"
          className={`integrations-menu-item ${activeTab === "ai" ? "integrations-menu-item--active" : ""}`}
          onClick={() => setActiveTab("ai")}
        >
          IA Remediación
        </button>
        <button
          type="button"
          className={`integrations-menu-item ${activeTab === "remote" ? "integrations-menu-item--active" : ""}`}
          onClick={() => setActiveTab("remote")}
        >
          Acceso remoto
        </button>
      </div>

      {error && <div className="integrations-banner integrations-banner--error">{error}</div>}
      {success && <div className="integrations-banner integrations-banner--success">{success}</div>}

      {activeTab === "tenable" ? (
        <>
          <div className="integrations-grid">
            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Estado de Tenable VM</h3>
                  <p className="card-subtitle">Visibilidad rápida de la conexión actual del proyecto.</p>
                </div>
              </div>

              {loading.tenable && !tenableIntegration ? (
                <p className="integrations-loading">Cargando configuración...</p>
              ) : (
                <>
                  <div className="integrations-status-grid">
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Base URL</span>
                      <strong>{tenableIntegration?.base_url || DEFAULT_TENABLE_BASE_URL}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Access key</span>
                      <strong>{tenableIntegration?.access_key_masked || "No almacenada"}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Secret key</span>
                      <strong>{tenableIntegration?.has_secret_key ? "Almacenada" : "No almacenada"}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Última prueba</span>
                      <strong>{formatTimestamp(tenableIntegration?.last_tested_at)}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Auto-sync</span>
                      <strong>
                        {tenableIntegration?.sync_enabled
                          ? `Activo cada ${tenableIntegration?.sync_interval_minutes || 60} min`
                          : "Desactivado"}
                      </strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Última sincronización</span>
                      <strong>{formatTimestamp(tenableIntegration?.last_synced_at)}</strong>
                    </div>
                  </div>

                  <div className={`integrations-health integrations-health--${tenableStatusTone}`}>
                    <span className="integrations-health-dot" />
                    <div>
                      <strong>
                        {tenableStatusTone === "success"
                          ? "Conexión validada"
                          : tenableStatusTone === "failed"
                            ? "Última validación fallida"
                            : "Pendiente de validación"}
                      </strong>
                      <p>
                        {tenableIntegration?.last_test_message ||
                          "Guarda las credenciales y ejecuta una prueba para confirmar acceso a la API de Tenable."}
                      </p>
                    </div>
                  </div>

                  <div className={`integrations-health integrations-health--${tenableSyncStatusTone}`}>
                    <span className="integrations-health-dot" />
                    <div>
                      <strong>
                        {tenableSyncStatusTone === "success"
                          ? "Última sincronización exitosa"
                          : tenableSyncStatusTone === "failed"
                            ? "Última sincronización fallida"
                            : "Sin sincronización previa"}
                      </strong>
                      <p>
                        {tenableIntegration?.last_sync_message ||
                          "Usa el botón manual o activa el auto-sync para poblar findings y assets desde Tenable."}
                      </p>
                    </div>
                  </div>
                </>
              )}
            </article>

            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Credenciales y conexión</h3>
                  <p className="card-subtitle">Las credenciales se almacenan cifradas en backend y se reutilizan por proyecto.</p>
                </div>
              </div>

              <form className="integrations-form" onSubmit={handleTenableSave}>
                <label className="integrations-toggle">
                  <input
                    type="checkbox"
                    checked={tenableForm.enabled}
                    onChange={(event) =>
                      setTenableForm((prev) => ({ ...prev, enabled: event.target.checked }))
                    }
                  />
                  <span>Habilitar integración Tenable VM para este proyecto</span>
                </label>

                <div className="integrations-form-grid">
                  <div className="form-group">
                    <label className="form-label">Base URL</label>
                    <input
                      className="form-input"
                      type="url"
                      placeholder="https://cloud.tenable.com"
                      value={tenableForm.baseUrl}
                      onChange={(event) =>
                        setTenableForm((prev) => ({ ...prev, baseUrl: event.target.value }))
                      }
                    />
                    <span className="form-hint">Usa la URL de tu tenant cloud o de tu instancia Tenable.</span>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Access key</label>
                    <input
                      className="form-input"
                      type="text"
                      placeholder={tenableIntegration?.access_key_masked || "Pega una nueva access key"}
                      value={tenableForm.accessKey}
                      onChange={(event) =>
                        setTenableForm((prev) => ({ ...prev, accessKey: event.target.value }))
                      }
                      autoComplete="off"
                    />
                    <span className="form-hint">Si lo dejas vacío, se conserva la access key ya guardada.</span>
                  </div>

                  <div className="form-group integrations-form-grid-full">
                    <label className="form-label">Secret key</label>
                    <input
                      className="form-input"
                      type="password"
                      placeholder={
                        tenableIntegration?.has_secret_key
                          ? "Ya existe una secret key guardada"
                          : "Pega una nueva secret key"
                      }
                      value={tenableForm.secretKey}
                      onChange={(event) =>
                        setTenableForm((prev) => ({ ...prev, secretKey: event.target.value }))
                      }
                      autoComplete="new-password"
                    />
                    <span className="form-hint">Solo vuelve a escribirla cuando quieras rotarla.</span>
                  </div>

                  <label className="integrations-toggle integrations-form-grid-full">
                    <input
                      type="checkbox"
                      checked={tenableForm.syncEnabled}
                      onChange={(event) =>
                        setTenableForm((prev) => ({ ...prev, syncEnabled: event.target.checked }))
                      }
                    />
                    <span>Activar sincronización automática de Tenable</span>
                  </label>

                  <div className="form-group">
                    <label className="form-label">Intervalo de sincronización (min)</label>
                    <input
                      className="form-input"
                      type="number"
                      min="5"
                      max="10080"
                      value={tenableForm.syncIntervalMinutes}
                      onChange={(event) =>
                        setTenableForm((prev) => ({
                          ...prev,
                          syncIntervalMinutes: event.target.value,
                        }))
                      }
                    />
                    <span className="form-hint">El worker sincroniza automáticamente los proyectos vencidos según este intervalo.</span>
                  </div>
                </div>

                <div className="integrations-actions">
                  <button
                    className={`btn btn-primary ${saving.tenable ? "btn-loading" : ""}`}
                    type="submit"
                    disabled={saving.tenable || testing.tenable || disconnecting.tenable || syncingTenable}
                  >
                    Guardar configuración
                  </button>
                  <button
                    className={`btn btn-secondary ${testing.tenable ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleTenableTest}
                    disabled={saving.tenable || testing.tenable || disconnecting.tenable || loading.tenable || syncingTenable}
                  >
                    Guardar y probar conexión
                  </button>
                  <button
                    className={`btn btn-secondary ${syncingTenable ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleTenableSync}
                    disabled={
                      saving.tenable ||
                      testing.tenable ||
                      disconnecting.tenable ||
                      loading.tenable ||
                      syncingTenable ||
                      !(tenableForm.enabled || tenableIntegration?.enabled)
                    }
                  >
                    Guardar y sincronizar inventario
                  </button>
                  <button
                    className={`btn btn-danger ${disconnecting.tenable ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleTenableDisconnect}
                    disabled={
                      saving.tenable ||
                      testing.tenable ||
                      disconnecting.tenable ||
                      syncingTenable ||
                      !tenableIntegration?.configured
                    }
                  >
                    Desconectar
                  </button>
                </div>
              </form>
            </article>
          </div>

          <article className="card integrations-card integrations-help">
            <div className="card-header">
              <div>
                <h3 className="card-title">Cómo funciona la validación</h3>
                <p className="card-subtitle">La prueba usa las credenciales guardadas contra el endpoint `/scanners` de Tenable VM.</p>
              </div>
            </div>

            <ul className="integrations-help-list">
              <li>Las credenciales quedan asociadas al proyecto actualmente seleccionado.</li>
              <li>La aplicación envía el header `X-ApiKeys` con `accessKey` y `secretKey` a Tenable.</li>
              <li>La sincronización importa hallazgos activos a `findings` y crea o actualiza todos los hosts de Tenable en `assets` usando hostname e IP.</li>
              <li>Si activas auto-sync, el worker revisa periódicamente qué proyectos ya cumplieron el intervalo y los sincroniza solos.</li>
              <li>Si cambias la URL o las credenciales, se invalida el estado anterior y debes volver a probar la conexión.</li>
            </ul>
          </article>
        </>
      ) : activeTab === "wazuh" ? (
        <>
          <div className="integrations-grid">
            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Estado de Wazuh</h3>
                  <p className="card-subtitle">Puedes configurar acceso por API o preparar los datos para despliegue por agente.</p>
                </div>
              </div>

              {loading.wazuh && !wazuhIntegration ? (
                <p className="integrations-loading">Cargando configuración...</p>
              ) : (
                <>
                  <div className="integrations-status-grid">
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Modo</span>
                      <strong>{wazuhIntegration?.mode === "agent" ? "Agente" : "API"}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">
                        {wazuhIntegration?.mode === "agent" ? "Manager" : "Base URL"}
                      </span>
                      <strong>
                        {wazuhIntegration?.mode === "agent"
                          ? wazuhIntegration?.agent?.manager_address || "No configurado"
                          : wazuhIntegration?.api?.base_url || DEFAULT_WAZUH_API_BASE_URL}
                      </strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">
                        {wazuhIntegration?.mode === "agent" ? "Agente" : "Usuario API"}
                      </span>
                      <strong>
                        {wazuhIntegration?.mode === "agent"
                          ? wazuhIntegration?.agent?.agent_id || wazuhIntegration?.agent?.agent_name || "No configurado"
                          : wazuhIntegration?.api?.username || "No configurado"}
                      </strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Última validación</span>
                      <strong>{formatTimestamp(wazuhIntegration?.last_tested_at)}</strong>
                    </div>
                  </div>

                  <div className={`integrations-health integrations-health--${wazuhStatusTone}`}>
                    <span className="integrations-health-dot" />
                    <div>
                      <strong>
                        {wazuhStatusTone === "success"
                          ? "Configuración validada"
                          : wazuhStatusTone === "failed"
                            ? "Última validación fallida"
                            : "Pendiente de validación"}
                      </strong>
                      <p>
                        {wazuhIntegration?.last_test_message ||
                          "Selecciona si vas a conectar Wazuh por API o si solo vas a preparar el modo agente para este proyecto."}
                      </p>
                    </div>
                  </div>
                </>
              )}
            </article>

            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Configuración de Wazuh</h3>
                  <p className="card-subtitle">Cambia entre API y Agente según el mecanismo que quieras usar en este proyecto.</p>
                </div>
              </div>

              <form className="integrations-form" onSubmit={handleWazuhSave}>
                <label className="integrations-toggle">
                  <input
                    type="checkbox"
                    checked={wazuhForm.enabled}
                    onChange={(event) =>
                      setWazuhForm((prev) => ({ ...prev, enabled: event.target.checked }))
                    }
                  />
                  <span>Habilitar integración Wazuh para este proyecto</span>
                </label>

                <div className="integrations-mode-selector">
                  <button
                    type="button"
                    className={`integrations-mode-option ${wazuhForm.mode === "api" ? "integrations-mode-option--active" : ""}`}
                    onClick={() => setWazuhForm((prev) => ({ ...prev, mode: "api" }))}
                  >
                    API
                  </button>
                  <button
                    type="button"
                    className={`integrations-mode-option ${wazuhForm.mode === "agent" ? "integrations-mode-option--active" : ""}`}
                    onClick={() => setWazuhForm((prev) => ({ ...prev, mode: "agent" }))}
                  >
                    Agente
                  </button>
                </div>

                {wazuhForm.mode === "api" ? (
                  <div className="integrations-form-grid">
                    <div className="form-group">
                      <label className="form-label">Base URL</label>
                      <input
                        className="form-input"
                        type="url"
                        placeholder="https://wazuh.example.com:55000"
                        value={wazuhForm.apiBaseUrl}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, apiBaseUrl: event.target.value }))
                        }
                      />
                      <span className="form-hint">Normalmente la API de Wazuh expone el puerto `55000`.</span>
                    </div>

                    <div className="form-group">
                      <label className="form-label">Usuario API</label>
                      <input
                        className="form-input"
                        type="text"
                        placeholder="admin o usuario técnico"
                        value={wazuhForm.apiUsername}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, apiUsername: event.target.value }))
                        }
                        autoComplete="off"
                      />
                      <span className="form-hint">Se usa para solicitar token JWT al API Manager de Wazuh.</span>
                    </div>

                    <div className="form-group integrations-form-grid-full">
                      <label className="form-label">Password API</label>
                      <input
                        className="form-input"
                        type="password"
                        placeholder={
                          wazuhIntegration?.api?.has_password
                            ? "Ya existe un password API guardado"
                            : "Pega un password API"
                        }
                        value={wazuhForm.apiPassword}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, apiPassword: event.target.value }))
                        }
                        autoComplete="new-password"
                      />
                      <span className="form-hint">Si lo dejas vacío, se conserva el password ya guardado.</span>
                    </div>

                    <label className="integrations-toggle integrations-form-grid-full">
                      <input
                        type="checkbox"
                        checked={wazuhForm.apiVerifyTls}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, apiVerifyTls: event.target.checked }))
                        }
                      />
                      <span>Validar certificado TLS del API de Wazuh</span>
                    </label>
                  </div>
                ) : (
                  <div className="integrations-form-grid">
                    <div className="form-group">
                      <label className="form-label">Manager address</label>
                      <input
                        className="form-input"
                        type="text"
                        placeholder="wazuh-manager.internal"
                        value={wazuhForm.agentManagerAddress}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, agentManagerAddress: event.target.value }))
                        }
                      />
                      <span className="form-hint">Hostname o dirección del manager al que deberá apuntar el agente.</span>
                    </div>

                    <div className="form-group">
                      <label className="form-label">Agent name</label>
                      <input
                        className="form-input"
                        type="text"
                        placeholder="web-prod-01"
                        value={wazuhForm.agentName}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, agentName: event.target.value }))
                        }
                      />
                      <span className="form-hint">Nombre esperado del agente durante el enrolamiento.</span>
                    </div>

                    <div className="form-group">
                      <label className="form-label">Agent group</label>
                      <input
                        className="form-input"
                        type="text"
                        placeholder="linux, servers, dmz"
                        value={wazuhForm.agentGroup}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, agentGroup: event.target.value }))
                        }
                      />
                      <span className="form-hint">Opcional. Útil para clasificar agentes por política o entorno.</span>
                    </div>

                    <div className="form-group">
                      <label className="form-label">Agent ID</label>
                      <input
                        className="form-input"
                        type="text"
                        placeholder="001"
                        value={wazuhForm.agentId}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, agentId: event.target.value }))
                        }
                      />
                      <span className="form-hint">Opcional si ya conoces el identificador del agente en Wazuh.</span>
                    </div>

                    <div className="form-group integrations-form-grid-full">
                      <label className="form-label">Registration password</label>
                      <input
                        className="form-input"
                        type="password"
                        placeholder={
                          wazuhIntegration?.agent?.has_registration_password
                            ? "Ya existe un password de enrolamiento guardado"
                            : "Pega un password de enrolamiento"
                        }
                        value={wazuhForm.agentRegistrationPassword}
                        onChange={(event) =>
                          setWazuhForm((prev) => ({ ...prev, agentRegistrationPassword: event.target.value }))
                        }
                        autoComplete="new-password"
                      />
                      <span className="form-hint">Opcional. Se conserva si no escribes uno nuevo.</span>
                    </div>
                  </div>
                )}

                <div className="integrations-actions">
                  <button
                    className={`btn btn-primary ${saving.wazuh ? "btn-loading" : ""}`}
                    type="submit"
                    disabled={saving.wazuh || testing.wazuh || disconnecting.wazuh}
                  >
                    Guardar configuración
                  </button>
                  <button
                    className={`btn btn-secondary ${testing.wazuh ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleWazuhTest}
                    disabled={saving.wazuh || testing.wazuh || disconnecting.wazuh || loading.wazuh}
                  >
                    {wazuhForm.mode === "api" ? "Guardar y probar API" : "Guardar y validar modo agente"}
                  </button>
                  <button
                    className={`btn btn-danger ${disconnecting.wazuh ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleWazuhDisconnect}
                    disabled={saving.wazuh || testing.wazuh || disconnecting.wazuh || !wazuhIntegration?.configured}
                  >
                    Desconectar
                  </button>
                </div>
              </form>
            </article>
          </div>

          <article className="card integrations-card integrations-help">
            <div className="card-header">
              <div>
                <h3 className="card-title">Cómo funciona Wazuh aquí</h3>
                <p className="card-subtitle">La misma sección soporta dos caminos: conexión por API o preparación por agente.</p>
              </div>
            </div>

            <ul className="integrations-help-list">
              <li>Modo API: la aplicación autentica contra Wazuh y consulta información del manager para validar conectividad.</li>
              <li>Modo Agente: la aplicación guarda los datos de despliegue y valida que la configuración mínima del agente esté completa.</li>
              <li>Si cambias el modo, la URL, el usuario o los datos del agente, se invalida la última validación y debes ejecutarla de nuevo.</li>
            </ul>
          </article>
        </>
      ) : activeTab === "ai" ? (
        <>
          <div className="integrations-grid">
            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Estado de IA Remediación</h3>
                  <p className="card-subtitle">Configura el proveedor y valida conectividad para generar planes de remediación.</p>
                </div>
              </div>

              {loading.ai && !aiIntegration ? (
                <p className="integrations-loading">Cargando configuración...</p>
              ) : (
                <>
                  <div className="integrations-status-grid">
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Proveedor</span>
                      <strong>{(aiIntegration?.provider || "auto").toUpperCase()}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Modelo</span>
                      <strong>{aiIntegration?.model || "Por defecto"}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">API Key</span>
                      <strong>{aiIntegration?.has_api_key ? aiIntegration?.api_key_masked || "Guardada" : "No guardada"}</strong>
                    </div>
                    <div className="integrations-status-item">
                      <span className="integrations-status-label">Última validación</span>
                      <strong>{formatTimestamp(aiIntegration?.last_tested_at)}</strong>
                    </div>
                  </div>

                  <div className={`integrations-health integrations-health--${aiStatusTone}`}>
                    <span className="integrations-health-dot" />
                    <div>
                      <strong>
                        {aiStatusTone === "success"
                          ? "Integración IA validada"
                          : aiStatusTone === "failed"
                            ? "Última validación fallida"
                            : "Pendiente de validación"}
                      </strong>
                      <p>
                        {aiIntegration?.last_test_message ||
                          "Guarda proveedor, modelo y credenciales para validar la integración de IA."}
                      </p>
                    </div>
                  </div>
                </>
              )}
            </article>

            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Configuración IA por proyecto</h3>
                  <p className="card-subtitle">Las credenciales se almacenan cifradas y se usan para generar remediaciones de hallazgos.</p>
                </div>
              </div>

              <form className="integrations-form" onSubmit={handleAiSave}>
                <label className="integrations-toggle">
                  <input
                    type="checkbox"
                    checked={aiForm.enabled}
                    onChange={(event) => setAiForm((prev) => ({ ...prev, enabled: event.target.checked }))}
                  />
                  <span>Habilitar remediación asistida por IA en este proyecto</span>
                </label>

                <div className="integrations-form-grid">
                  <div className="form-group">
                    <label className="form-label">Proveedor</label>
                    <select
                      className="form-select"
                      value={aiForm.provider}
                      onChange={(event) => handleAiProviderChange(event.target.value)}
                    >
                      {AI_PROVIDER_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Modelo</label>
                    {!providerUsesModel(aiForm.provider) ? (
                      <input
                        className="form-input"
                        type="text"
                        value="No aplica para este proveedor"
                        disabled
                      />
                    ) : (
                      <>
                        <select
                          className="form-select"
                          value={aiCustomModel ? "__custom__" : (aiForm.model || "")}
                          onChange={(event) => handleAiModelSelect(event.target.value)}
                        >
                          <option value="">Modelo por defecto del proveedor</option>
                          {modelsForProvider(aiForm.provider).map((item) => (
                            <option key={item} value={item}>{item}</option>
                          ))}
                          <option value="__custom__">Personalizado...</option>
                        </select>
                        {aiCustomModel && (
                          <input
                            className="form-input"
                            type="text"
                            placeholder="Escribe un modelo personalizado"
                            value={aiForm.model}
                            onChange={(event) => setAiForm((prev) => ({ ...prev, model: event.target.value }))}
                          />
                        )}
                      </>
                    )}
                    <span className="form-hint">Selecciona uno sugerido o usa un modelo personalizado.</span>
                  </div>

                  <div className="form-group integrations-form-grid-full">
                    <label className="form-label">API Key</label>
                    <input
                      className="form-input"
                      type="password"
                      placeholder={aiIntegration?.has_api_key ? "Ya existe una API key guardada" : "Pega una API key"}
                      value={aiForm.apiKey}
                      onChange={(event) => setAiForm((prev) => ({ ...prev, apiKey: event.target.value }))}
                      autoComplete="new-password"
                    />
                    <span className="form-hint">Necesaria para OpenAI, Gemini o Anthropic. En modo Auto/Heurístico puede operar sin API key.</span>
                  </div>
                </div>

                <div className="integrations-actions">
                  <button
                    className={`btn btn-primary ${saving.ai ? "btn-loading" : ""}`}
                    type="submit"
                    disabled={saving.ai || testing.ai || disconnecting.ai}
                  >
                    Guardar configuración
                  </button>
                  <button
                    className={`btn btn-secondary ${testing.ai ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleAiTest}
                    disabled={saving.ai || testing.ai || disconnecting.ai || loading.ai}
                  >
                    Guardar y probar conexión
                  </button>
                  <button
                    className={`btn btn-danger ${disconnecting.ai ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleAiDisconnect}
                    disabled={saving.ai || testing.ai || disconnecting.ai || !aiIntegration?.configured}
                  >
                    Desconectar
                  </button>
                </div>
              </form>
            </article>
          </div>

          <article className="card integrations-card integrations-help">
            <div className="card-header">
              <div>
                <h3 className="card-title">Cómo funciona IA Remediación</h3>
                <p className="card-subtitle">La generación usa el proveedor configurado y cae a heurística segura si no hay conexión.</p>
              </div>
            </div>

            <ul className="integrations-help-list">
              <li>OpenAI/Gemini/Anthropic: usa API key cifrada por proyecto para generar recomendaciones contextuales.</li>
              <li>Auto: intenta proveedor gestionado y, si falla, usa fallback heurístico local.</li>
              <li>Heurístico: no requiere proveedor externo y funciona offline.</li>
              <li>Las propuestas quedan versionadas y deben revisarse antes de aplicar cambios en producción.</li>
            </ul>
          </article>
        </>
      ) : (
        <>
          <div className="integrations-grid">
            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Estado de acceso remoto</h3>
                  <p className="card-subtitle">
                    Credenciales SSH/WinRM únicas por proyecto para consultar el estado del agente Tenable e
                    instalarlo remotamente desde la Consola.
                  </p>
                </div>
              </div>

              {loading.remote && !remoteIntegration ? (
                <p className="integrations-loading">Cargando configuración...</p>
              ) : (
                <div className="integrations-status-grid">
                  <div className="integrations-status-item">
                    <span className="integrations-status-label">Habilitado</span>
                    <span className={`integrations-pill integrations-pill--${remoteIntegration?.enabled ? "ready" : "idle"}`}>
                      {remoteIntegration?.enabled ? "Sí" : "No"}
                    </span>
                  </div>
                  <div className="integrations-status-item">
                    <span className="integrations-status-label">SSH</span>
                    <span>
                      {remoteIntegration?.ssh_username
                        ? `${remoteIntegration.ssh_username} · ${remoteIntegration.has_ssh_password ? "contraseña guardada" : remoteIntegration.has_ssh_private_key ? "llave guardada" : "sin secreto"}`
                        : "Sin configurar"}
                    </span>
                  </div>
                  <div className="integrations-status-item">
                    <span className="integrations-status-label">WinRM</span>
                    <span>
                      {remoteIntegration?.winrm_username
                        ? `${remoteIntegration.winrm_username} · ${remoteIntegration.has_winrm_password ? "contraseña guardada" : "sin contraseña"}`
                        : "Sin configurar"}
                    </span>
                  </div>
                  <div className="integrations-status-item">
                    <span className="integrations-status-label">Linking key de Tenable</span>
                    <span>{remoteIntegration?.has_agent_linking_key ? "Almacenada" : "No almacenada"}</span>
                  </div>
                  <div className="integrations-status-item">
                    <span className="integrations-status-label">Última actualización</span>
                    <span>{formatTimestamp(remoteIntegration?.updated_at)}</span>
                  </div>
                </div>
              )}
            </article>

            <article className="card integrations-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Credenciales de acceso remoto</h3>
                  <p className="card-subtitle">Se guardan cifradas. Deja un campo vacío para conservar el valor ya guardado.</p>
                </div>
              </div>

              <form className="integrations-form" onSubmit={handleRemoteSave}>
                <label className="integrations-toggle">
                  <input
                    type="checkbox"
                    checked={remoteForm.enabled}
                    onChange={(event) => setRemoteForm((prev) => ({ ...prev, enabled: event.target.checked }))}
                  />
                  <span>Habilitar acceso remoto para este proyecto</span>
                </label>

                <div className="integrations-form-grid">
                  <h4 className="integrations-form-grid-full">SSH (Linux)</h4>
                  <div className="form-group">
                    <label className="form-label">Usuario</label>
                    <input
                      className="form-input"
                      type="text"
                      value={remoteForm.sshUsername}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, sshUsername: event.target.value }))}
                      placeholder="deploy"
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Contraseña</label>
                    <input
                      className="form-input"
                      type="password"
                      value={remoteForm.sshPassword}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, sshPassword: event.target.value }))}
                      placeholder={remoteIntegration?.has_ssh_password ? "Ya existe una contraseña guardada" : "Pega una nueva contraseña"}
                      autoComplete="new-password"
                    />
                  </div>
                  <div className="form-group integrations-form-grid-full">
                    <label className="form-label">Llave privada (alternativa a contraseña)</label>
                    <textarea
                      className="form-input"
                      rows={3}
                      value={remoteForm.sshPrivateKey}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, sshPrivateKey: event.target.value }))}
                      placeholder={remoteIntegration?.has_ssh_private_key ? "Ya existe una llave guardada" : "-----BEGIN OPENSSH PRIVATE KEY-----"}
                    />
                    <span className="form-hint">Si usas contraseña no necesitas llenar esto, y viceversa.</span>
                  </div>

                  <h4 className="integrations-form-grid-full">WinRM (Windows)</h4>
                  <div className="form-group">
                    <label className="form-label">Usuario</label>
                    <input
                      className="form-input"
                      type="text"
                      value={remoteForm.winrmUsername}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, winrmUsername: event.target.value }))}
                      placeholder="Administrator"
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Contraseña</label>
                    <input
                      className="form-input"
                      type="password"
                      value={remoteForm.winrmPassword}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, winrmPassword: event.target.value }))}
                      placeholder={remoteIntegration?.has_winrm_password ? "Ya existe una contraseña guardada" : "Pega una nueva contraseña"}
                      autoComplete="new-password"
                    />
                  </div>

                  <h4 className="integrations-form-grid-full">Instalación del agente Tenable</h4>
                  <div className="form-group integrations-form-grid-full">
                    <label className="form-label">Linking key de Tenable</label>
                    <input
                      className="form-input"
                      type="password"
                      value={remoteForm.agentLinkingKey}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, agentLinkingKey: event.target.value }))}
                      placeholder={remoteIntegration?.has_agent_linking_key ? "Ya existe una linking key guardada" : "Se obtiene desde Tenable > Settings > Sensors"}
                      autoComplete="off"
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">URL instalador Linux (.deb/.rpm)</label>
                    <input
                      className="form-input"
                      type="text"
                      value={remoteForm.installerUrlLinux}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, installerUrlLinux: event.target.value }))}
                      placeholder="https://.../NessusAgent.deb"
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">URL instalador Windows (.msi)</label>
                    <input
                      className="form-input"
                      type="text"
                      value={remoteForm.installerUrlWindows}
                      onChange={(event) => setRemoteForm((prev) => ({ ...prev, installerUrlWindows: event.target.value }))}
                      placeholder="https://.../NessusAgent.msi"
                    />
                  </div>
                </div>

                <div className="integrations-actions">
                  <button className={`btn btn-primary ${saving.remote ? "btn-loading" : ""}`} type="submit" disabled={saving.remote}>
                    Guardar
                  </button>
                  <button
                    className={`btn btn-danger ${disconnecting.remote ? "btn-loading" : ""}`}
                    type="button"
                    onClick={handleRemoteDisconnect}
                    disabled={saving.remote || disconnecting.remote || !activeConfigured}
                  >
                    Desconectar
                  </button>
                </div>
              </form>
            </article>
          </div>

          <article className="card integrations-card integrations-help">
            <div className="card-header">
              <div>
                <h3 className="card-title">Cómo funciona el acceso remoto</h3>
                <p className="card-subtitle">Usado por la Consola para consultar e instalar el agente Tenable.</p>
              </div>
            </div>

            <ul className="integrations-help-list">
              <li>Una sola credencial por proyecto, reutilizada contra todos sus activos — no una por servidor.</li>
              <li>"Estado del agente" e "Instalar agente" en Consola solo permiten conectarse a activos ya inventariados del proyecto.</li>
              <li>Las credenciales viajan cifradas en la base de datos y solo se descifran en el momento de encolar la acción.</li>
            </ul>
          </article>
        </>
      )}
    </section>
  );
}
