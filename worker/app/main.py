import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import requests
import redis
from jsonschema import Draft202012Validator

sys.path.append(str(Path(__file__).resolve().parents[1]))

from shared.adapters.nuclei import parse_nuclei_json
from shared.adapters.osv import parse_osv_json
from shared.adapters.sarif import parse_sarif
from shared.adapters.vulnapi import parse_vulnapi_json
from shared.adapters.wapiti import parse_wapiti_json
from . import remote_exec
from .security import validate_ping_target, validate_scan_path, validate_scan_url, validate_target_path

CONSOLE_JOB_RESULT_TTL_SECONDS = 300
PING_RESULT_TTL_SECONDS = 300
PING_SUMMARY_PATTERN = re.compile(
    r"(?P<transmitted>\d+) packets transmitted, (?P<received>\d+) (?:packets )?received.*?(?P<loss>[\d.]+)% packet loss",
    re.DOTALL,
)
PING_RTT_PATTERN = re.compile(r"= [\d.]+/(?P<avg>[\d.]+)/")


def load_schema(schema_path: Path) -> dict:
    with schema_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def validate_findings(findings: list[dict], schema: dict) -> list[str]:
    validator = Draft202012Validator(schema)
    errors = []
    for idx, finding in enumerate(findings):
        for err in validator.iter_errors(finding):
            errors.append(f"item {idx}: {err.message}")
    return errors


def parse_findings(tool: str, payload) -> list[dict]:
    adapters = {
        "nuclei": parse_nuclei_json,
        "vulnapi": parse_vulnapi_json,
        "wapiti": parse_wapiti_json,
        "osv": parse_osv_json,
        "sarif": parse_sarif,
    }
    adapter = adapters.get(tool)
    if not adapter:
        raise SystemExit(f"Unsupported tool: {tool}")
    return adapter(payload)


def post_ingest(api_base_url: str, tool: str, report: dict, findings: list[dict]) -> None:
    url = f"{api_base_url.rstrip('/')}/reports/ingest"
    response = requests.post(
        url,
        json={"tool": tool, "report": report, "findings": findings},
        headers=_auth_headers(),
        timeout=30,
    )
    if response.status_code >= 300:
        raise SystemExit(f"Failed ingest: {response.status_code} {response.text}")


def _auth_headers() -> dict:
    api_key = os.environ.get("API_KEY")
    if not api_key:
        return {}
    return {"X-API-Key": api_key}


def update_scan(api_base_url: str, scan_id: int, payload: dict) -> None:
    url = f"{api_base_url.rstrip('/')}/scans/{scan_id}"
    response = requests.patch(url, json=payload, headers=_auth_headers(), timeout=30)
    if response.status_code == 404:
        return
    if response.status_code >= 300:
        raise SystemExit(f"Failed to update scan: {response.status_code} {response.text}")


def list_due_tenable_projects(api_base_url: str) -> list[dict]:
    url = f"{api_base_url.rstrip('/')}/integrations/tenable-vm/sync/due"
    response = requests.get(url, headers=_auth_headers(), timeout=30)
    if response.status_code >= 300:
        raise RuntimeError(f"Failed to list due Tenable syncs: {response.status_code} {response.text}")
    data = response.json()
    return data if isinstance(data, list) else []


def run_tenable_sync(api_base_url: str, project_id: int) -> dict:
    url = f"{api_base_url.rstrip('/')}/projects/{project_id}/integrations/tenable-vm/sync"
    response = requests.post(url, headers=_auth_headers(), timeout=300)
    if response.status_code >= 300:
        raise RuntimeError(f"Failed Tenable sync for project {project_id}: {response.status_code} {response.text}")
    data = response.json()
    return data if isinstance(data, dict) else {}


def run_tenable_scan(api_base_url: str, project_id: int, scan_id: int) -> dict:
    url = f"{api_base_url.rstrip('/')}/projects/{project_id}/integrations/tenable-vm/sync?scan_id={scan_id}"
    response = requests.post(url, headers=_auth_headers(), timeout=600)
    if response.status_code >= 300:
        raise RuntimeError(f"Failed Tenable scan for project {project_id}: {response.status_code} {response.text}")
    data = response.json()
    return data if isinstance(data, dict) else {}


def execute_tenable_remote_scan(api_base_url: str, project_id: int, scan_id: int, asset_id: int) -> dict:
    url = (
        f"{api_base_url.rstrip('/')}/projects/{project_id}/integrations/tenable-vm/execute-scan"
        f"?scan_id={scan_id}&asset_id={asset_id}"
    )
    response = requests.post(url, headers=_auth_headers(), timeout=3600)
    if response.status_code >= 300:
        raise RuntimeError(f"Failed remote Tenable scan for project {project_id}: {response.status_code} {response.text}")
    data = response.json()
    return data if isinstance(data, dict) else {}


def process_tenable_sync_jobs(api_base_url: str) -> None:
    for project in list_due_tenable_projects(api_base_url):
        project_id = project.get("project_id")
        if not project_id:
            continue
        try:
            result = run_tenable_sync(api_base_url, int(project_id))
            message = result.get("message") or "Tenable sync completed"
            print(f"tenable sync project {project_id}: {message}")
        except Exception as exc:
            print(f"tenable sync project {project_id} failed: {exc}", file=sys.stderr)


def run_command(args_list: list[str]) -> str:
    try:
        result = subprocess.run(args_list, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        if output:
            raise RuntimeError(output.strip()) from exc
        raise
    return (result.stdout or "") + (result.stderr or "")


def load_report(report_path: str | None, report_payload, tool: str | None = None):
    if report_payload is not None:
        return report_payload
    if not report_path:
        raise SystemExit("Missing report payload or report_path")
    payload_path = Path(report_path)
    if not payload_path.exists():
        raise SystemExit(f"Report path not found: {payload_path}")
    with payload_path.open("r", encoding="utf-8") as handle:
        try:
            return json.load(handle)
        except json.JSONDecodeError:
            if tool != "nuclei":
                raise
            handle.seek(0)
            entries = []
            for idx, raw in enumerate(handle, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise SystemExit(f"Invalid JSONL at line {idx}: {exc.msg}") from exc
            if not entries:
                raise SystemExit("Nuclei report is empty")
            return entries


def inject_project_id(findings: list[dict], project_id: str | int) -> list[dict]:
    for finding in findings:
        asset = finding.setdefault("asset", {})
        asset.setdefault("project_id", int(project_id))
    return findings


def handle_scan(api_base_url: str, scan: dict, schema_path: Path) -> None:
    scan_id = scan["id"]
    tool = scan["tool"]
    metadata = scan.get("metadata") or scan.get("scan_metadata") or {}
    update_scan(api_base_url, scan_id, {"status": "running"})

    report_path = metadata.get("report_path")
    report_payload = metadata.get("report")
    project_id = metadata.get("project_id")

    try:
        if tool == "tenable_vm":
            if not project_id:
                raise SystemExit("project_id is required in scan metadata")
            asset_id = metadata.get("asset_id")
            if not asset_id:
                raise SystemExit("asset_id is required in scan metadata for Tenable VM")
            result = execute_tenable_remote_scan(api_base_url, int(project_id), int(scan_id), int(asset_id))
            message = result.get("message") or "Tenable VM scan completed"
            post_scan_log(api_base_url, scan_id, message)
            update_scan(
                api_base_url,
                scan_id,
                {
                    "status": "finished",
                    "metadata": {
                        **metadata,
                        "remote_scan_id": result.get("remote_scan_id"),
                        "remote_scan_uuid": result.get("remote_scan_uuid"),
                        "remote_scanner_name": result.get("remote_scanner_name"),
                        "finding_count": result.get("findings_total", 0),
                        "assets_total": result.get("assets_total", 0),
                        "findings_created": result.get("findings_created", 0),
                        "findings_updated": result.get("findings_updated", 0),
                        "findings_fixed": result.get("findings_fixed", 0),
                        "assets_created": result.get("assets_created", 0),
                        "assets_updated": result.get("assets_updated", 0),
                    },
                },
            )
            return

        if tool not in TOOL_BINARIES:
            raise ValueError(f"Herramienta no permitida: {tool}")

        target_url = metadata.get("target_url", "")
        if target_url:
            target_url = validate_scan_url(target_url)

        target_path = metadata.get("target_path", "")
        if target_path:
            target_path = validate_target_path(target_path, base_dir="/app/data/targets")

        if not report_path:
            report_path = f"/app/data/reports/{scan_id}_{tool}.json"
        report_path = validate_scan_path(report_path, base_dir="/app/data/reports")

        safe_metadata = {
            **metadata,
            "target_url": target_url,
            "target_path": target_path,
            "report_path": report_path,
        }

        command = build_safe_args(tool, safe_metadata)
        if command:
            output = run_command(command)
            if output:
                post_scan_log(api_base_url, scan_id, output)

        if not project_id:
            raise SystemExit("project_id is required in scan metadata")
        report = load_report(report_path, report_payload, tool)
        findings = parse_findings(tool, report)
        findings = inject_project_id(findings, project_id)
        if schema_path.exists():
            schema = load_schema(schema_path)
            errors = validate_findings(findings, schema)
            if errors:
                raise SystemExit("Schema validation failed:\n" + "\n".join(errors[:20]))
        post_ingest(api_base_url, tool, report, findings)
        update_scan(
            api_base_url,
            scan_id,
            {"status": "finished", "metadata": {**safe_metadata, "finding_count": len(findings)}},
        )
    except Exception as exc:
        post_scan_log(api_base_url, scan_id, f"error: {exc}")
        update_scan(api_base_url, scan_id, {"status": "failed", "metadata": {**metadata, "error": str(exc)}})
        raise


def run_ping(target: str) -> dict:
    validated_target = validate_ping_target(target)
    try:
        output = run_command(["ping", "-c", "3", "-W", "2", validated_target])
        success = True
    except RuntimeError as exc:
        output = str(exc)
        success = False

    summary = PING_SUMMARY_PATTERN.search(output)
    rtt = PING_RTT_PATTERN.search(output)
    packet_loss = float(summary.group("loss")) if summary else None
    avg_latency_ms = float(rtt.group("avg")) if rtt else None
    reachable = success and packet_loss is not None and packet_loss < 100

    return {
        "success": reachable,
        "packet_loss": packet_loss,
        "latency_ms": avg_latency_ms,
        "output": output.strip()[:2000],
    }


def handle_ping_job(redis_client: "redis.Redis", raw_payload: bytes) -> None:
    try:
        job = json.loads(raw_payload)
    except json.JSONDecodeError:
        return
    job_id = job.get("job_id")
    target = job.get("target")
    if not job_id or not target:
        return

    try:
        result = run_ping(target)
        result["status"] = "done"
    except ValueError as exc:
        result = {"status": "done", "success": False, "output": str(exc), "packet_loss": None, "latency_ms": None}
    except Exception as exc:  # noqa: BLE001 - always report a result, never leave the job hanging
        result = {"status": "done", "success": False, "output": f"error: {exc}", "packet_loss": None, "latency_ms": None}

    redis_client.setex(f"ping_job:{job_id}", PING_RESULT_TTL_SECONDS, json.dumps(result))


def handle_agent_status_job(redis_client: "redis.Redis", raw_payload: bytes) -> None:
    try:
        job = json.loads(raw_payload)
    except json.JSONDecodeError:
        return
    job_id = job.get("job_id")
    target = job.get("target")
    if not job_id or not target:
        return

    try:
        result = remote_exec.check_agent_status(
            job.get("protocol", "ssh"),
            target,
            job.get("username", ""),
            job.get("password"),
            job.get("private_key"),
        )
        result["status"] = "done"
    except Exception as exc:  # noqa: BLE001 - always report a result, never leave the job hanging
        result = {"status": "done", "success": False, "output": f"error: {exc}"}

    redis_client.setex(f"console_job:{job_id}", CONSOLE_JOB_RESULT_TTL_SECONDS, json.dumps(result))


def handle_agent_install_job(redis_client: "redis.Redis", raw_payload: bytes) -> None:
    try:
        job = json.loads(raw_payload)
    except json.JSONDecodeError:
        return
    job_id = job.get("job_id")
    target = job.get("target")
    if not job_id or not target:
        return

    try:
        result = remote_exec.install_agent(
            job.get("protocol", "ssh"),
            target,
            job.get("username", ""),
            job.get("password"),
            job.get("private_key"),
            job.get("installer_url", ""),
            job.get("linking_key", ""),
        )
        result["status"] = "done"
    except Exception as exc:  # noqa: BLE001 - always report a result, never leave the job hanging
        result = {"status": "done", "success": False, "output": f"error: {exc}"}

    redis_client.setex(f"console_job:{job_id}", CONSOLE_JOB_RESULT_TTL_SECONDS, json.dumps(result))


def poll_scans(api_base_url: str, schema_path: Path, interval: int) -> None:
    while True:
        response = requests.get(
            f"{api_base_url.rstrip('/')}/scans/next",
            headers=_auth_headers(),
            timeout=30,
        )
        response.raise_for_status()
        scan = response.json()
        if not scan:
            time.sleep(interval)
            continue
        try:
            handle_scan(api_base_url, scan, schema_path)
        except Exception as exc:
            print(f"scan {scan.get('id', 'unknown')} failed: {exc}", file=sys.stderr)
            time.sleep(interval)


def post_scan_log(api_base_url: str, scan_id: int, message: str) -> None:
    url = f"{api_base_url.rstrip('/')}/scans/{scan_id}/logs"
    response = requests.post(url, json={"message": message}, headers=_auth_headers(), timeout=30)
    if response.status_code == 404:
        return
    if response.status_code >= 300:
        raise SystemExit(f"Failed to log scan: {response.status_code} {response.text}")


def queue_scans(api_base_url: str, schema_path: Path) -> None:
    redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
    client = redis.Redis.from_url(redis_url)
    tenable_sync_poll_seconds = max(15, int(os.environ.get("TENABLE_SYNC_POLL_SECONDS", "60")))
    last_tenable_sync_check = 0.0
    while True:
        now = time.time()
        if now - last_tenable_sync_check >= tenable_sync_poll_seconds:
            try:
                process_tenable_sync_jobs(api_base_url)
            except Exception as exc:
                print(f"tenable auto-sync poll failed: {exc}", file=sys.stderr)
            last_tenable_sync_check = time.time()
        try:
            result = client.blpop(
                ["scan_queue", "ping_queue", "agent_status_queue", "agent_install_queue"], timeout=5
            )
        except redis.exceptions.ConnectionError as exc:
            print(f"redis connection error: {exc}", file=sys.stderr)
            time.sleep(2)
            client = redis.Redis.from_url(redis_url)
            continue
        if not result:
            continue
        queue_name, raw_payload = result
        if queue_name == b"ping_queue":
            try:
                handle_ping_job(client, raw_payload)
            except Exception as exc:
                print(f"ping job failed: {exc}", file=sys.stderr)
            continue
        if queue_name == b"agent_status_queue":
            try:
                handle_agent_status_job(client, raw_payload)
            except Exception as exc:
                print(f"agent status job failed: {exc}", file=sys.stderr)
            continue
        if queue_name == b"agent_install_queue":
            try:
                handle_agent_install_job(client, raw_payload)
            except Exception as exc:
                print(f"agent install job failed: {exc}", file=sys.stderr)
            continue

        scan_id = int(raw_payload)
        response = requests.get(
            f"{api_base_url.rstrip('/')}/scans/{scan_id}",
            headers=_auth_headers(),
            timeout=30,
        )
        try:
            if response.status_code == 404:
                print(f"scan {scan_id} not found, skipping", file=sys.stderr)
                continue
            response.raise_for_status()
            scan = response.json()
            handle_scan(api_base_url, scan, schema_path)
        except Exception as exc:
            print(f"scan {scan_id} failed: {exc}", file=sys.stderr)


TOOL_BINARIES = {
    "wapiti": "/usr/bin/wapiti",
    "osv": "/usr/local/bin/osv-scanner",
    "nuclei": "/usr/local/bin/nuclei",
    "vulnapi": "/usr/bin/vulnapi",
    "sarif": "/usr/local/bin/osv-scanner",
}


def build_safe_args(tool: str, metadata: dict) -> list[str] | None:
    binary = TOOL_BINARIES.get(tool)
    if not binary:
        return None
    if tool == "wapiti":
        target_url = metadata.get("target_url")
        report_path = metadata.get("report_path")
        if target_url and report_path:
            return [binary, "-u", target_url, "-f", "json", "-o", report_path]
    if tool == "osv":
        target_path = metadata.get("target_path")
        report_path = metadata.get("report_path")
        if target_path and report_path:
            return [binary, "--format", "json", "--output", report_path, target_path]
    if tool == "vulnapi":
        target_url = metadata.get("target_url")
        report_path = metadata.get("report_path")
        if target_url and report_path:
            if target_url.endswith(".json") or "openapi" in target_url:
                openapi_url = target_url
            else:
                openapi_url = f"{target_url.rstrip('/')}/.well-known/openapi.json"
            return [
                binary,
                "scan",
                "openapi",
                openapi_url,
                "--report-format=json",
                "--report-transport=file",
                f"--report-file={report_path}",
            ]
    if tool == "sarif":
        target_path = metadata.get("target_path")
        report_path = metadata.get("report_path")
        if target_path and report_path:
            return [binary, "--format", "sarif", "--output", report_path, target_path]
    if tool == "nuclei":
        target_url = metadata.get("target_url")
        report_path = metadata.get("report_path")
        if target_url and report_path:
            rate_limit = os.environ.get("NUCLEI_RATE_LIMIT", "50")
            concurrency = os.environ.get("NUCLEI_CONCURRENCY", "10")
            return [
                binary,
                "-u",
                target_url,
                "-jsonl",
                "-o",
                report_path,
                "-rate-limit",
                rate_limit,
                "-c",
                concurrency,
            ]
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["ingest", "poll", "queue"], default="queue")
    parser.add_argument("--tool", choices=["vulnapi", "wapiti", "osv", "sarif", "nuclei"])
    parser.add_argument("--input")
    parser.add_argument("--schema", default="/app/shared/schema/finding.schema.json")
    parser.add_argument("--api-base", default=os.environ.get("API_BASE_URL", "http://localhost:8001"))
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--project-id")
    args = parser.parse_args()

    schema_path = Path(args.schema)

    if args.mode == "poll":
        poll_scans(args.api_base, schema_path, args.interval)
        return
    if args.mode == "queue":
        queue_scans(args.api_base, schema_path)
        return

    if not args.tool or not args.input:
        raise SystemExit("--tool and --input are required in ingest mode")

    payload_path = Path(args.input)
    if not payload_path.exists():
        raise SystemExit(f"File not found: {payload_path}")

    with payload_path.open("r", encoding="utf-8") as handle:
        report = json.load(handle)

    project_id = args.project_id or os.environ.get("PROJECT_ID")
    if not project_id:
        raise SystemExit("--project-id or PROJECT_ID is required in ingest mode")

    findings = parse_findings(args.tool, report)
    findings = inject_project_id(findings, project_id)

    if schema_path.exists():
        schema = load_schema(schema_path)
        errors = validate_findings(findings, schema)
        if errors:
            raise SystemExit("Schema validation failed:\n" + "\n".join(errors[:20]))

    post_ingest(args.api_base, args.tool, report, findings)
    print(f"Ingested {len(findings)} findings for {args.tool}")


if __name__ == "__main__":
    main()
