import app.main as main_module


def _configure_tenable(auth_client, project_id):
    response = auth_client.put(
        f"/projects/{project_id}/integrations/tenable-vm",
        json={
            "enabled": True,
            "base_url": "https://cloud.tenable.com",
            "access_key": "ACCESS-REMEDIATION",
            "secret_key": "SECRET-REMEDIATION",
        },
    )
    assert response.status_code == 200


def _snapshot():
    return {
        "assets": [
            {"id": "asset-1", "hostname": ["srv-web-01"], "ipv4": ["10.10.1.10"]},
            {"id": "asset-2", "hostname": ["srv-db-01"], "ipv4": ["10.10.1.20"]},
        ],
        "vulnerabilities": [
            {
                "asset": {"uuid": "asset-1", "hostname": ["srv-web-01"], "ipv4": ["10.10.1.10"]},
                "plugin": {"id": 1001, "name": "OpenSSH Outdated Version"},
                "severity": "high",
                "state": "OPEN",
            },
            {
                "asset": {"uuid": "asset-2", "hostname": ["srv-db-01"], "ipv4": ["10.10.1.20"]},
                "plugin": {"id": 2002, "name": "PostgreSQL Weak Password"},
                "severity": "medium",
                "state": "OPEN",
            },
        ],
    }


def test_launch_remediation_scan_derives_targets_and_plugin_ids(auth_with_profile, project_id, monkeypatch):
    _configure_tenable(auth_with_profile, project_id)
    monkeypatch.setattr(main_module.tenable, "fetch_inventory_snapshot", lambda **kwargs: _snapshot())
    sync_response = auth_with_profile.post(f"/projects/{project_id}/integrations/tenable-vm/sync")
    assert sync_response.status_code == 200

    findings_response = auth_with_profile.get(f"/findings?project_id={project_id}")
    findings = sorted(findings_response.json()["items"], key=lambda finding: int(finding["rule_id"]))
    assert [finding["source_tool"] for finding in findings] == ["tenable_vm", "tenable_vm"]
    assert [finding["source_target"] for finding in findings] == ["10.10.1.10", "10.10.1.20"]
    finding_ids = [finding["id"] for finding in findings]
    captured = {}

    def fake_create_and_launch_remediation_scan(**kwargs):
        captured.update(kwargs)
        return {
            "scan_id": 618,
            "schedule_uuid": "schedule-uuid",
            "launch_uuid": "launch-uuid",
            "scan_name": kwargs["scan_name"],
            "template_uuid": "template-uuid",
            "targets": kwargs["targets"],
            "plugin_ids": kwargs["plugin_ids"],
            "scanner_id": 42,
            "scanner_uuid": "scanner-uuid",
            "scanner_name": "Internal Scanner",
        }

    monkeypatch.setattr(
        main_module.tenable,
        "create_and_launch_remediation_scan",
        fake_create_and_launch_remediation_scan,
    )

    response = auth_with_profile.post(
        f"/projects/{project_id}/integrations/tenable-vm/remediation-scans",
        json={"finding_ids": finding_ids},
    )

    assert response.status_code == 202
    payload = response.json()
    assert captured["base_url"] == "https://cloud.tenable.com"
    assert captured["access_key"] == "ACCESS-REMEDIATION"
    assert captured["secret_key"] == "SECRET-REMEDIATION"
    assert captured["targets"] == ["10.10.1.10", "10.10.1.20"]
    assert captured["plugin_ids"] == ["1001", "2002"]
    assert payload["status"] == "launched"
    assert payload["remote_scan_id"] == 618
    assert payload["remote_schedule_uuid"] == "schedule-uuid"
    assert payload["remote_launch_uuid"] == "launch-uuid"
    assert payload["targets"] == ["10.10.1.10", "10.10.1.20"]
    assert payload["plugin_ids"] == ["1001", "2002"]
    assert len(payload["asset_ids"]) == 2


def test_launch_remediation_scan_rejects_manual_finding_before_tenable_call(
    auth_with_profile,
    project_id,
    asset_id,
    monkeypatch,
):
    _configure_tenable(auth_with_profile, project_id)
    finding_response = auth_with_profile.post(
        "/findings/manual",
        json={
            "asset_id": asset_id,
            "title": "Manual numeric rule",
            "severity": "high",
            "status": "open",
            "rule_id": "1001",
        },
    )
    assert finding_response.status_code == 200

    def fail_if_called(**kwargs):
        raise AssertionError(f"Tenable should not be called: {kwargs}")

    monkeypatch.setattr(main_module.tenable, "create_and_launch_remediation_scan", fail_if_called)
    response = auth_with_profile.post(
        f"/projects/{project_id}/integrations/tenable-vm/remediation-scans",
        json={"finding_ids": [finding_response.json()["id"]]},
    )

    assert response.status_code == 400
    assert "no proviene de Tenable VM" in response.json()["detail"]
