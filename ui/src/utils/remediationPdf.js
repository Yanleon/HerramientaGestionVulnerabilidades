export function buildRemediationRunbook(recommendation) {
  const sections = [
    {
      key: "immediate",
      label: "1) Preparacion",
      items: Array.isArray(recommendation?.immediate_actions) ? recommendation.immediate_actions : [],
    },
    {
      key: "patch",
      label: "2) Implementacion",
      items: Array.isArray(recommendation?.patch_actions) ? recommendation.patch_actions : [],
    },
    {
      key: "mitigation",
      label: "3) Mitigacion temporal",
      items: Array.isArray(recommendation?.temporary_mitigations) ? recommendation.temporary_mitigations : [],
    },
    {
      key: "validation",
      label: "4) Validacion",
      items: Array.isArray(recommendation?.validation_steps) ? recommendation.validation_steps : [],
    },
  ];

  return sections
    .map((section) => ({
      ...section,
      items: section.items.filter((item) => typeof item === "string" && item.trim()),
    }))
    .filter((section) => section.items.length > 0);
}

function detectAssetPlatform(asset, finding) {
  const signals = [
    asset?.os,
    asset?.platform,
    asset?.name,
    asset?.uri,
    ...(Array.isArray(asset?.tags) ? asset.tags : []),
    finding?.title,
    finding?.description,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  const windowsHints = ["windows", "winserver", "microsoft", "active directory", "iis", "kb"];
  const linuxHints = [
    "linux",
    "ubuntu",
    "debian",
    "rhel",
    "red hat",
    "centos",
    "rocky",
    "almalinux",
    "amazon linux",
    "suse",
    "opensuse",
  ];

  if (windowsHints.some((hint) => signals.includes(hint))) {
    return "windows";
  }
  if (linuxHints.some((hint) => signals.includes(hint))) {
    return "linux";
  }
  return "unknown";
}

export function buildExecutionScript({ finding, recommendation, asset }) {
  const title = String(finding?.title || "").toLowerCase();
  const kbMatch = String(finding?.title || "").match(/kb\d{6,8}/i);
  const kbId = kbMatch ? kbMatch[0].toUpperCase() : "";
  const platform = detectAssetPlatform(asset, finding);

  const scripts = {
    windowsUpdate: [
      "# --- PowerShell (Windows) ---",
      "$ErrorActionPreference = 'Stop'",
      "$kb = '" + (kbId || "KBXXXXXXX") + "'",
      "Install-Module PSWindowsUpdate -Force",
      "Import-Module PSWindowsUpdate",
      "Get-WindowsUpdate -KBArticleID $kb -Install -AcceptAll -AutoReboot",
      "Get-HotFix | Where-Object { $_.HotFixID -eq $kb }",
    ],
    chromeWindows: [
      "# --- PowerShell (Windows) ---",
      "$ErrorActionPreference = 'Stop'",
      "$chrome = \"$Env:ProgramFiles\\Google\\Chrome\\Application\\chrome.exe\"",
      "if (Test-Path $chrome) { (Get-Item $chrome).VersionInfo.ProductVersion }",
      "winget upgrade --id Google.Chrome --silent --accept-package-agreements --accept-source-agreements",
      "(Get-Item $chrome).VersionInfo.ProductVersion",
    ],
    chromeLinux: [
      "# --- Bash (Linux) ---",
      "set -euo pipefail",
      "google-chrome --version || true",
      "sudo apt-get update && sudo apt-get install -y --only-upgrade google-chrome-stable",
      "google-chrome --version",
    ],
    apacheLinux: [
      "# --- Bash (Linux Apache) ---",
      "set -euo pipefail",
      "apache2 -v || httpd -v || true",
      "sudo apt-get update && sudo apt-get install -y --only-upgrade apache2 || true",
      "sudo dnf upgrade -y httpd || true",
      "sudo systemctl restart apache2 || sudo systemctl restart httpd",
      "apache2 -v || httpd -v",
    ],
    phpLinux: [
      "# --- Bash (Linux PHP) ---",
      "set -euo pipefail",
      "php -v",
      "sudo apt-get update && sudo apt-get install -y --only-upgrade php php-cli php-fpm || true",
      "sudo dnf upgrade -y php php-cli php-fpm || true",
      "sudo systemctl restart php*-fpm || true",
      "php -v",
    ],
    opensslLinux: [
      "# --- Bash (Linux OpenSSL) ---",
      "set -euo pipefail",
      "openssl version",
      "sudo apt-get update && sudo apt-get install -y --only-upgrade openssl || true",
      "sudo dnf upgrade -y openssl || true",
      "openssl version",
    ],
    genericLinux: [
      "# --- Bash (Linux) ---",
      "set -euo pipefail",
      "# 1) Validar version instalada del componente vulnerable",
      "# 2) Actualizar paquete desde repositorio oficial",
      "# 3) Reiniciar servicio afectado",
      "# 4) Validar version y estado",
    ],
    genericWindows: [
      "# --- PowerShell (Windows) ---",
      "$ErrorActionPreference = 'Stop'",
      "# 1) Validar version instalada del componente vulnerable",
      "# 2) Instalar parche oficial o actualizar paquete",
      "# 3) Reiniciar servicio/proceso",
      "# 4) Validar version y estado",
    ],
  };

  let selectedBlocks = [scripts.genericLinux, scripts.genericWindows];
  if (kbId || title.includes("windows") || title.includes("server 2019")) {
    selectedBlocks = [scripts.windowsUpdate];
  } else if (title.includes("google chrome")) {
    selectedBlocks = platform === "windows"
      ? [scripts.chromeWindows]
      : platform === "linux"
        ? [scripts.chromeLinux]
        : [scripts.chromeWindows, scripts.chromeLinux];
  } else if (title.includes("apache")) {
    selectedBlocks = platform === "windows" ? [scripts.genericWindows] : [scripts.apacheLinux];
  } else if (title.includes("php")) {
    selectedBlocks = platform === "windows" ? [scripts.genericWindows] : [scripts.phpLinux];
  } else if (title.includes("openssl")) {
    selectedBlocks = platform === "windows" ? [scripts.genericWindows] : [scripts.opensslLinux];
  } else if (platform === "windows") {
    selectedBlocks = [scripts.genericWindows];
  } else if (platform === "linux") {
    selectedBlocks = [scripts.genericLinux];
  }

  const runbook = buildRemediationRunbook(recommendation);
  const lines = [
    "# Script operativo sugerido por CYWEX IA",
    "# Ajusta nombres de servicio, rutas y gestor de paquetes segun tu entorno.",
    "",
  ];

  runbook.forEach((section) => {
    lines.push(`# ${section.label}`);
    section.items.forEach((item, idx) => {
      lines.push(`# ${idx + 1}. ${item}`);
    });
    lines.push("");
  });

  selectedBlocks.forEach((block) => {
    lines.push(...block, "");
  });

  lines.push("echo \"Remediacion aplicada. Ejecuta validaciones y documenta evidencias.\"");
  return lines.join("\n");
}

function escapeHtml(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function listToHtml(items, ordered = false) {
  if (!items?.length) {
    return "<p>No definido.</p>";
  }
  const tag = ordered ? "ol" : "ul";
  const body = items.map((item) => `<li>${escapeHtml(item)}</li>`).join("");
  return `<${tag}>${body}</${tag}>`;
}

export function buildRemediationPdfHtml({ finding, recommendation, asset, assetName, assetUri }) {
  const runbook = buildRemediationRunbook(recommendation);
  const createdAt = recommendation?.created_at
    ? new Date(recommendation.created_at).toLocaleString()
    : "N/D";
  const confidence = Math.round((recommendation?.confidence || 0) * 100);
  const script = buildExecutionScript({ finding, recommendation, asset });

  const runbookHtml = runbook.length
    ? runbook
      .map(
        (section) => `
          <section class="block">
            <h3>${escapeHtml(section.label)}</h3>
            ${listToHtml(section.items, true)}
          </section>
        `
      )
      .join("")
    : "<p>No hay pasos detallados disponibles.</p>";

  return `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Informe tecnico de remediacion - ${escapeHtml(finding?.title || "Hallazgo")}</title>
    <style>
      @page { size: A4; margin: 18mm; }
      body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; color: #1f2937; }
      .sheet { padding: 2mm 1mm 1mm; }
      .cover {
        border: 1px solid #dbe1ea;
        border-radius: 10px;
        overflow: hidden;
        margin-bottom: 14px;
      }
      .cover-band {
        background: linear-gradient(120deg, #1f3763 0%, #2f5496 55%, #e12c26 100%);
        color: #ffffff;
        padding: 14px 16px;
      }
      .cover-band h1 { margin: 0; font-size: 22px; letter-spacing: 0.02em; }
      .cover-band p { margin: 6px 0 0; font-size: 12px; opacity: 0.95; }
      .cover-body { padding: 14px 16px; background: #ffffff; }
      .summary { margin: 0; font-size: 12px; line-height: 1.6; }
      h2 {
        margin: 16px 0 8px;
        color: #e12c26;
        font-size: 15px;
        border-bottom: 2px solid #e12c26;
        padding-bottom: 4px;
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }
      h3 { margin: 0 0 6px; color: #1f3763; font-size: 13px; }
      p, li { font-size: 11.5px; line-height: 1.5; }
      .meta {
        display: grid;
        grid-template-columns: 1fr 1fr;
        border: 1px solid #dbe1ea;
        border-radius: 8px;
        overflow: hidden;
        margin-top: 12px;
      }
      .meta-item {
        padding: 8px 10px;
        border-right: 1px solid #e8edf5;
        border-bottom: 1px solid #e8edf5;
        background: #fbfdff;
      }
      .meta-item:nth-child(2n) { border-right: 0; }
      .meta-item strong {
        display: block;
        font-size: 10px;
        text-transform: uppercase;
        color: #6b7280;
        letter-spacing: 0.05em;
        margin-bottom: 2px;
      }
      .block {
        margin: 10px 0;
        padding: 10px;
        border: 1px solid #dbe1ea;
        border-left: 4px solid #1f3763;
        border-radius: 6px;
        background: #ffffff;
      }
      .code {
        white-space: pre-wrap;
        background: #0b1220;
        color: #e5ecfa;
        border: 1px solid #24324b;
        border-radius: 8px;
        padding: 10px;
        font-family: Consolas, 'Courier New', monospace;
        font-size: 10.5px;
      }
      .small-note { color: #6b7280; font-size: 10px; margin-top: 6px; }
    </style>
  </head>
  <body>
    <div class="sheet">
      <section class="cover">
        <div class="cover-band">
          <h1>Informe Tecnico de Remediacion IA</h1>
          <p>CYWEX SOC - metodologia operativa y trazabilidad de ejecucion</p>
        </div>
        <div class="cover-body">
          <p class="summary">${escapeHtml(recommendation?.summary || "Sin resumen")}</p>
          <div class="meta">
            <div class="meta-item"><strong>Hallazgo</strong>${escapeHtml(finding?.title || "N/D")}</div>
            <div class="meta-item"><strong>Severidad</strong>${escapeHtml(finding?.severity || "N/D")}</div>
            <div class="meta-item"><strong>Activo</strong>${escapeHtml(assetName || "N/D")}</div>
            <div class="meta-item"><strong>URI / IP</strong>${escapeHtml(assetUri || "N/D")}</div>
            <div class="meta-item"><strong>Metodo</strong>${escapeHtml(recommendation?.generation_method || "N/D")}</div>
            <div class="meta-item"><strong>Modelo</strong>${escapeHtml(recommendation?.llm_model || "Por defecto")}</div>
            <div class="meta-item"><strong>Version</strong>v${escapeHtml(recommendation?.version_number || 1)}</div>
            <div class="meta-item"><strong>Confianza</strong>${confidence}%</div>
            <div class="meta-item"><strong>Fecha de emision</strong>${escapeHtml(createdAt)}</div>
          </div>
        </div>
      </section>

      <h2>Metodologia avanzada</h2>
      ${runbookHtml}

      <h2>Fuentes usadas por IA</h2>
      ${listToHtml(recommendation?.evidence_sources || [])}

      <h2>Script base de ejecucion</h2>
      <pre class="code">${escapeHtml(script)}</pre>
      <p class="small-note">Nota: este script es una guia operativa. Debe validarse en entorno controlado antes de produccion.</p>
    </div>
  </body>
</html>`;
}
