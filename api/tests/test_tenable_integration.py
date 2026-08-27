import os

import app.main as main_module


def _set_csrf_headers(client):
    csrf = client.cookies.get("csrf_token")
    if csrf:
        client.headers.update(
            {
                "X-CSRF-Token": csrf,
                "Origin": "http://localhost:3000",
            }
        )


def _tenable_snapshot(*, updated=False):
    assets = [
        {
            "id": "asset-1",
            "hostname": ["srv-web-01.prod.local" if updated else "srv-web-01"],
            "ipv4": ["10.10.1.10"],
        },
        {
            "id": "asset-2",
            "hostname": ["db-01"],
            "ipv4": ["10.10.1.20"],
        },
        {
            "id": "asset-3",
            "hostname": ["cache-01"],
            "ipv4": ["10.10.1.30"],
        },
    ]
    vulnerabilities = [
        {
            "asset": {"uuid": "asset-1", "hostname": [assets[0]["hostname"][0]], "ipv4": ["10.10.1.10"]},
            "plugin": {
                "id": 1001,
                "name": "OpenSSH Outdated Version",
                "description": "OpenSSH requiere actualización.",
                "solution": "Actualizar el paquete OpenSSH.",
                "cve": ["CVE-2024-0001"],
                "see_also": ["https://example.com/openssh"],
                "cvss3_base_score": 9.8 if updated else 8.8,
                "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
            "severity": "critical" if updated else "high",
            "state": "OPEN",
            "port": 22,
            "protocol": "tcp",
            "last_found": "2026-04-22T10:00:00Z",
        },
    ]
    if not updated:
        vulnerabilities.append(
            {
                "asset": {"uuid": "asset-2", "hostname": ["db-01"], "ipv4": ["10.10.1.20"]},
                "plugin": {
                    "id": 2002,
                    "name": "PostgreSQL Weak Password",
                    "description": "La configuración de autenticación es débil.",
                    "solution": "Reforzar credenciales y políticas.",
                    "cve": ["CVE-2024-0002"],
                    "cvss3_base_score": 5.5,
                    "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                },
                "severity_id": 2,
                "state": "REOPENED",
                "port": 5432,
                "protocol": "tcp",
                "last_found": "2026-04-22T11:00:00Z",
            }
        )
    return {"assets": assets, "vulnerabilities": vulnerabilities}


def _tenable_snapshot_with_was():
    snapshot = _tenable_snapshot()
    snapshot["was_vulnerabilities"] = [
        {
            "vuln_id": "was-vuln-1",
            "scan_id": "was-scan-1",
            "plugin_id": 98001,
            "created_at": "2026-04-23T09:00:00Z",
            "uri": "https://app.example.com/login",
            "severity": "high",
            "details": {
                "proof": "Reflected payload was observed in the response.",
                "selector_url": "https://app.example.com/login",
            },
            "plugin": {
                "plugin_id": 98001,
                "name": "Reflected Cross-Site Scripting",
                "description": "The web application reflects user-controlled input.",
                "solution": "Encode output and validate input.",
                "see_also": ["https://owasp.org/www-community/attacks/xss/"],
                "cwe": ["CWE-79"],
                "owasp": ["A03:2021"],
                "cvss3_base_score": 6.1,
                "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            },
        }
    ]
    return snapshot


class TestTenableVmIntegration:
    def test_get_tenable_vm_defaults(self, auth_with_profile, project_id):
        resp = auth_with_profile.get(f"/projects/{project_id}/integrations/tenable-vm")
        assert resp.status_code == 200
        data = resp.json()
        assert data["project_id"] == project_id
        assert data["enabled"] is False
        assert data["configured"] is False
        assert data["base_url"] == "https://cloud.tenable.com"
        assert data["has_secret_key"] is False
        assert data["sync_enabled"] is False
        assert data["sync_interval_minutes"] == 60
        assert data["last_sync_status"] is None

    def test_save_and_read_tenable_vm_configuration(self, auth_with_profile, project_id):
        resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com/",
                "sync_enabled": True,
                "sync_interval_minutes": 30,
                "access_key": "ACCESS-12345678",
                "secret_key": "SECRET-12345678",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["enabled"] is True
        assert data["configured"] is True
        assert data["base_url"] == "https://cloud.tenable.com"
        assert data["sync_enabled"] is True
        assert data["sync_interval_minutes"] == 30
        assert data["has_secret_key"] is True
        assert data["access_key_masked"].startswith("ACCE")
        assert "12345678" not in data["access_key_masked"]

        reload_resp = auth_with_profile.get(f"/projects/{project_id}/integrations/tenable-vm")
        assert reload_resp.status_code == 200
        reload_data = reload_resp.json()
        assert reload_data["configured"] is True
        assert reload_data["last_test_status"] is None

    def test_test_tenable_vm_connection(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-TEST-KEY",
                "secret_key": "SECRET-TEST-KEY",
            },
        )
        assert save_resp.status_code == 200

        def fake_test_connection(*, base_url, access_key, secret_key, timeout=15):
            assert base_url == "https://cloud.tenable.com"
            assert access_key == "ACCESS-TEST-KEY"
            assert secret_key == "SECRET-TEST-KEY"
            assert timeout == 15
            return "Conexión exitosa. Scanners visibles: 2."

        monkeypatch.setattr(main_module.tenable, "test_connection", fake_test_connection)

        resp = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/test")
        assert resp.status_code == 200
        data = resp.json()
        assert data["message"] == "Conexión exitosa. Scanners visibles: 2."
        assert data["integration"]["last_test_status"] == "success"
        assert data["integration"]["last_test_message"] == "Conexión exitosa. Scanners visibles: 2."

    def test_sync_tenable_vm_imports_assets_and_findings(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-SYNC-KEY",
                "secret_key": "SECRET-SYNC-KEY",
            },
        )
        assert save_resp.status_code == 200

        def fake_fetch_inventory_snapshot(*, base_url, access_key, secret_key, timeout=30, wait_timeout=180):
            assert base_url == "https://cloud.tenable.com"
            assert access_key == "ACCESS-SYNC-KEY"
            assert secret_key == "SECRET-SYNC-KEY"
            assert timeout == 30
            assert wait_timeout == 180
            return _tenable_snapshot()

        monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", fake_fetch_inventory_snapshot)

        resp = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/sync")
        assert resp.status_code == 200
        data = resp.json()
        assert data["assets_total"] == 3
        assert data["assets_created"] == 3
        assert data["findings_total"] == 2
        assert data["findings_created"] == 2
        assert data["findings_fixed"] == 0

        assets_resp = auth_with_profile.get(f"/assets?project_id={project_id}")
        findings_resp = auth_with_profile.get(f"/findings?project_id={project_id}")
        assert assets_resp.status_code == 200
        assert findings_resp.status_code == 200

        assets = assets_resp.json()["items"]
        findings = findings_resp.json()["items"]
        assert {asset["name"] for asset in assets} == {"srv-web-01", "db-01", "cache-01"}
        assert {asset["uri"] for asset in assets} == {"10.10.1.10", "10.10.1.20", "10.10.1.30"}

        findings_by_title = {item["title"]: item for item in findings}
        assert findings_by_title["OpenSSH Outdated Version"]["rule_id"] == "1001"
        assert findings_by_title["OpenSSH Outdated Version"]["severity"] == "high"
        assert findings_by_title["PostgreSQL Weak Password"]["severity"] == "medium"
        assert findings_by_title["PostgreSQL Weak Password"]["status"] == "open"

    def test_sync_tenable_imports_was_assets_and_findings(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-SYNC-KEY",
                "secret_key": "SECRET-SYNC-KEY",
            },
        )
        assert save_resp.status_code == 200

        monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", lambda **kwargs: _tenable_snapshot_with_was())

        resp = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/sync")
        assert resp.status_code == 200
        data = resp.json()
        assert data["assets_total"] == 4
        assert data["findings_total"] == 3

        assets_resp = auth_with_profile.get(f"/assets?project_id={project_id}")
        findings_resp = auth_with_profile.get(f"/findings?project_id={project_id}")
        assert assets_resp.status_code == 200
        assert findings_resp.status_code == 200

        assets = assets_resp.json()["items"]
        was_asset = next(asset for asset in assets if asset["uri"] == "https://app.example.com/login")
        assert was_asset["type"] == "web_app"
        assert "tenable_was" in was_asset["tags"]

        findings = findings_resp.json()["items"]
        findings_by_title = {item["title"]: item for item in findings}
        was_finding = findings_by_title["Reflected Cross-Site Scripting"]
        assert was_finding["asset_id"] == was_asset["id"]
        assert was_finding["severity"] == "high"
        assert was_finding["cwe"] == "CWE-79"

    def test_sync_tenable_vm_updates_and_closes_missing_findings(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-SYNC-KEY",
                "secret_key": "SECRET-SYNC-KEY",
            },
        )
        assert save_resp.status_code == 200

        snapshots = [_tenable_snapshot(), _tenable_snapshot(updated=True)]

        def fake_fetch_inventory_snapshot(*, base_url, access_key, secret_key, timeout=30, wait_timeout=180):
            del base_url, access_key, secret_key, timeout, wait_timeout
            return snapshots.pop(0)

        monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", fake_fetch_inventory_snapshot)

        first_sync = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/sync")
        assert first_sync.status_code == 200

        second_sync = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/sync")
        assert second_sync.status_code == 200
        second_payload = second_sync.json()
        assert second_payload["assets_updated"] >= 1
        assert second_payload["findings_updated"] >= 1
        assert second_payload["findings_fixed"] == 1

        assets_resp = auth_with_profile.get(f"/assets?project_id={project_id}")
        findings_resp = auth_with_profile.get(f"/findings?project_id={project_id}")
        assert assets_resp.status_code == 200
        assert findings_resp.status_code == 200

        assets = assets_resp.json()["items"]
        findings = findings_resp.json()["items"]
        assert any(asset["name"] == "srv-web-01.prod.local" and asset["uri"] == "10.10.1.10" for asset in assets)

        findings_by_title = {item["title"]: item for item in findings}
        assert findings_by_title["OpenSSH Outdated Version"]["severity"] == "critical"
        assert findings_by_title["PostgreSQL Weak Password"]["status"] == "fixed"

    def test_worker_can_list_due_projects_and_run_tenable_sync(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "sync_enabled": True,
                "sync_interval_minutes": 15,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-SYNC-KEY",
                "secret_key": "SECRET-SYNC-KEY",
            },
        )
        assert save_resp.status_code == 200

        monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", lambda **kwargs: _tenable_snapshot())

        due_resp = auth_with_profile.get(
            "/integrations/tenable-vm/sync/due",
            headers={"X-API-Key": os.environ["API_KEY"]},
        )
        assert due_resp.status_code == 200
        due_projects = due_resp.json()
        assert len(due_projects) == 1
        assert due_projects[0]["project_id"] == project_id

        sync_resp = auth_with_profile.post(
            f"/projects/{project_id}/integrations/tenable-vm/sync",
            headers={"X-API-Key": os.environ["API_KEY"]},
        )
        assert sync_resp.status_code == 200

        integration_resp = auth_with_profile.get(f"/projects/{project_id}/integrations/tenable-vm")
        assert integration_resp.status_code == 200
        integration = integration_resp.json()
        assert integration["last_sync_status"] == "success"
        assert integration["last_synced_at"] is not None

    def test_tenable_scan_run_accepts_tool_and_links_findings(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/tenable-vm",
            json={
                "enabled": True,
                "base_url": "https://cloud.tenable.com",
                "access_key": "ACCESS-SCAN-KEY",
                "secret_key": "SECRET-SCAN-KEY",
            },
        )
        assert save_resp.status_code == 200

        monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", lambda **kwargs: _tenable_snapshot())

        run_resp = auth_with_profile.post(
            "/scans/run",
            json={"tool": "tenable_vm", "args": {"project_id": project_id}},
        )
        assert run_resp.status_code == 200
        scan = run_resp.json()
        assert scan["tool"] == "tenable_vm"

        sync_resp = auth_with_profile.post(
            f"/projects/{project_id}/integrations/tenable-vm/sync?scan_id={scan['id']}",
        )
        assert sync_resp.status_code == 200

        findings_resp = auth_with_profile.get(f"/findings?project_id={project_id}")
        assert findings_resp.status_code == 200
        findings = findings_resp.json()["items"]
        assert findings
        assert all(item["scan_id"] == scan["id"] for item in findings)

    def test_other_org_cannot_access_tenable_vm_configuration(self, client, auth_with_profile, project_id):
        resp = client.post(
            "/auth/register",
            json={
                "email": "outsider@example.com",
                "password": "Password123!",
                "organization": "Outsider Org",
            },
        )
        assert resp.status_code == 200

        login_resp = client.post(
            "/auth/login",
            json={
                "email": "outsider@example.com",
                "password": "Password123!",
            },
        )
        assert login_resp.status_code == 200
        _set_csrf_headers(client)

        profile_resp = client.patch(
            "/users/me/profile",
            json={
                "full_name": "Outsider User",
                "phone": "+57 300 9999999",
                "title": "Analyst",
            },
        )
        assert profile_resp.status_code == 200

        denied_resp = client.get(f"/projects/{project_id}/integrations/tenable-vm")
        assert denied_resp.status_code == 403
