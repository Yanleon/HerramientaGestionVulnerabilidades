"""SSH/WinRM execution helpers for the Console feature (agent status + agent install).

These only ever run a fixed, pre-built command against a target that the API has
already verified belongs to the caller's project inventory (see main.py's
`_extract_ping_target` + `_require_remote_credentials`). There is no free-form
command execution exposed to users.
"""
from urllib.parse import urlsplit

import paramiko
import winrm

SSH_COMMAND_TIMEOUT = 60
WINRM_COMMAND_TIMEOUT = 60
MAX_OUTPUT_CHARS = 4000

LINUX_AGENT_STATUS_COMMAND = (
    "sudo -n systemctl is-active nessusagent 2>&1; "
    "echo '---nessuscli agent status---'; "
    "sudo -n /opt/nessus_agent/sbin/nessuscli agent status 2>&1 "
    "|| echo 'nessuscli no encontrado en /opt/nessus_agent/sbin/'"
)

WINDOWS_AGENT_STATUS_COMMAND = (
    "$svc = Get-Service -Name 'Tenable Nessus Agent' -ErrorAction SilentlyContinue; "
    "if ($svc) { Write-Output ('Service: ' + $svc.Status) } else { Write-Output 'Service: no encontrado' }; "
    "$cli = 'C:\\Program Files\\Tenable\\Nessus Agent\\nessuscli.exe'; "
    "if (Test-Path $cli) { & $cli agent status } else { Write-Output 'nessuscli.exe no encontrado' }"
)


def _clip(output: str) -> str:
    text = (output or "").strip()
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + "\n... (salida truncada)"
    return text


def _load_private_key(private_key_text: str, passphrase: str | None):
    import io

    key_types = [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.DSSKey]
    last_error: Exception | None = None
    for key_type in key_types:
        try:
            return key_type.from_private_key(io.StringIO(private_key_text), password=passphrase)
        except Exception as exc:  # noqa: BLE001 - try the next key type
            last_error = exc
    raise ValueError(f"No se pudo interpretar la llave privada SSH: {last_error}")


def run_ssh(host: str, username: str, command: str, password: str | None = None, private_key: str | None = None) -> dict:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        connect_kwargs = {"hostname": host, "username": username, "timeout": 15, "banner_timeout": 15}
        if private_key:
            connect_kwargs["pkey"] = _load_private_key(private_key, password or None)
        else:
            connect_kwargs["password"] = password
        client.connect(**connect_kwargs)
        _, stdout, stderr = client.exec_command(command, timeout=SSH_COMMAND_TIMEOUT)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        exit_code = stdout.channel.recv_exit_status()
        return {"success": exit_code == 0, "output": _clip(out + ("\n" + err if err else ""))}
    except Exception as exc:  # noqa: BLE001 - always report a result
        return {"success": False, "output": f"Error de conexión SSH: {exc}"}
    finally:
        client.close()


def run_winrm(host: str, username: str, password: str, command: str) -> dict:
    try:
        session = winrm.Session(
            host,
            auth=(username, password),
            transport="ntlm",
            operation_timeout_sec=20,
            read_timeout_sec=25,
        )
        result = session.run_ps(command)
        output = result.std_out.decode("utf-8", errors="replace")
        error_output = result.std_err.decode("utf-8", errors="replace")
        return {
            "success": result.status_code == 0,
            "output": _clip(output + ("\n" + error_output if error_output else "")),
        }
    except Exception as exc:  # noqa: BLE001 - always report a result
        return {"success": False, "output": f"Error de conexión WinRM: {exc}"}


def check_agent_status(protocol: str, target: str, username: str, password: str | None, private_key: str | None) -> dict:
    if protocol == "winrm":
        return run_winrm(target, username, password or "", WINDOWS_AGENT_STATUS_COMMAND)
    return run_ssh(target, username, LINUX_AGENT_STATUS_COMMAND, password=password, private_key=private_key)


def _linux_install_command(installer_url: str, linking_key: str) -> str:
    is_rpm = urlsplit(installer_url).path.lower().endswith(".rpm")
    install_step = (
        f"sudo -n rpm -Uvh --replacepkgs /tmp/nessus_agent_installer"
        if is_rpm
        else f"sudo -n dpkg -i /tmp/nessus_agent_installer || sudo -n apt-get install -f -y"
    )
    return (
        f"curl -fsSL '{installer_url}' -o /tmp/nessus_agent_installer && "
        f"{install_step} && "
        f"sudo -n /opt/nessus_agent/sbin/nessuscli agent link --key='{linking_key}' --cloud && "
        f"sudo -n systemctl start nessusagent && "
        f"sudo -n systemctl is-active nessusagent"
    )


def _windows_install_command(installer_url: str, linking_key: str) -> str:
    return (
        "$installerPath = 'C:\\Windows\\Temp\\NessusAgentInstaller.msi'; "
        f"Invoke-WebRequest -Uri '{installer_url}' -OutFile $installerPath -UseBasicParsing; "
        "$args = @('/i', $installerPath, '/quiet', '/qn', "
        f"'NESSUS_KEY={linking_key}', 'NESSUS_SERVER_HOST=cloud.tenable.com', 'NESSUS_SERVER_PORT=443'); "
        "Start-Process msiexec.exe -ArgumentList $args -Wait; "
        "$cli = 'C:\\Program Files\\Tenable\\Nessus Agent\\nessuscli.exe'; "
        f"if (Test-Path $cli) {{ & $cli agent link --key='{linking_key}' --cloud }}; "
        "Get-Service -Name 'Tenable Nessus Agent' -ErrorAction SilentlyContinue"
    )


def install_agent(
    protocol: str,
    target: str,
    username: str,
    password: str | None,
    private_key: str | None,
    installer_url: str,
    linking_key: str,
) -> dict:
    disclaimer = (
        "Nota: comando de instalacion generico (ruta y version de Tenable Agent asumidas por defecto); "
        "valida el resultado y ajusta si el entorno del cliente difiere.\n\n"
    )
    if protocol == "winrm":
        result = run_winrm(target, username, password or "", _windows_install_command(installer_url, linking_key))
    else:
        result = run_ssh(
            target,
            username,
            _linux_install_command(installer_url, linking_key),
            password=password,
            private_key=private_key,
        )
    result["output"] = disclaimer + result.get("output", "")
    return result
