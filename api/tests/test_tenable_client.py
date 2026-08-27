from app import tenable


def test_create_and_launch_remediation_scan_uses_targets_plugins_and_scanner_uuid(monkeypatch):
    calls = []

    def fake_request_json_payload(*, method, url, access_key, secret_key, timeout, payload=None):
        assert access_key == "ACCESS"
        assert secret_key == "SECRET"
        assert timeout == 30
        calls.append({"method": method, "url": url, "payload": payload})
        if url.endswith("/editor/remediation/templates"):
            return {
                "templates": [
                    {"uuid": "remediation-template-uuid", "unsupported": False, "is_agent": False}
                ]
            }
        if url.endswith("/scanners"):
            return {
                "scanners": [
                    {
                        "id": 42,
                        "uuid": "scanner-uuid",
                        "name": "Internal Scanner",
                        "status": "on",
                        "type": "managed",
                    }
                ]
            }
        if url.endswith("/scans/remediation"):
            return {"scan": {"id": 618, "uuid": "schedule-uuid"}}
        if url.endswith("/scans/618/launch"):
            return {"scan_uuid": "launch-uuid"}
        raise AssertionError(f"Unexpected Tenable request: {method} {url}")

    monkeypatch.setattr(tenable, "_request_json_payload", fake_request_json_payload)

    result = tenable.create_and_launch_remediation_scan(
        base_url="https://cloud.tenable.com/",
        access_key="ACCESS",
        secret_key="SECRET",
        scan_name="CYWEX Remediation",
        targets=["10.10.1.10", "srv-db.internal", "10.10.1.10"],
        plugin_ids=["1001", "2002", "1001"],
    )

    create_call = next(call for call in calls if call["url"].endswith("/scans/remediation"))
    assert create_call["method"] == "POST"
    assert create_call["payload"] == {
        "uuid": "remediation-template-uuid",
        "settings": {
            "name": "CYWEX Remediation",
            "description": "Validación dirigida de hallazgos seleccionados desde CYWEX.",
            "enabled": False,
            "text_targets": "10.10.1.10,srv-db.internal",
            "scanner_id": "scanner-uuid",
        },
        "enabled_plugins": ["1001", "2002"],
    }
    launch_call = next(call for call in calls if call["url"].endswith("/scans/618/launch"))
    assert launch_call["method"] == "POST"
    assert launch_call["payload"] == {}
    assert result == {
        "scan_id": 618,
        "schedule_uuid": "schedule-uuid",
        "launch_uuid": "launch-uuid",
        "scan_name": "CYWEX Remediation",
        "template_uuid": "remediation-template-uuid",
        "targets": ["10.10.1.10", "srv-db.internal"],
        "plugin_ids": ["1001", "2002"],
        "scanner_id": 42,
        "scanner_uuid": "scanner-uuid",
        "scanner_name": "Internal Scanner",
    }
