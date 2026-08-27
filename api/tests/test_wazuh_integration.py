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


class TestWazuhIntegration:
    def test_get_wazuh_defaults(self, auth_with_profile, project_id):
        resp = auth_with_profile.get(f"/projects/{project_id}/integrations/wazuh")
        assert resp.status_code == 200
        data = resp.json()
        assert data["project_id"] == project_id
        assert data["enabled"] is False
        assert data["mode"] == "api"
        assert data["configured"] is False
        assert data["api"]["base_url"] == "https://localhost:55000"
        assert data["api"]["verify_tls"] is True
        assert data["agent"]["manager_address"] == ""

    def test_save_and_read_wazuh_api_configuration(self, auth_with_profile, project_id):
        resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/wazuh",
            json={
                "enabled": True,
                "mode": "api",
                "api_base_url": "https://wazuh.example.com:55000/",
                "api_username": "wazuh-api",
                "api_password": "SuperSecretPassword",
                "api_verify_tls": False,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["enabled"] is True
        assert data["mode"] == "api"
        assert data["configured"] is True
        assert data["api"]["base_url"] == "https://wazuh.example.com:55000"
        assert data["api"]["username"] == "wazuh-api"
        assert data["api"]["has_password"] is True
        assert data["api"]["verify_tls"] is False

        reload_resp = auth_with_profile.get(f"/projects/{project_id}/integrations/wazuh")
        assert reload_resp.status_code == 200
        reload_data = reload_resp.json()
        assert reload_data["configured"] is True
        assert reload_data["last_test_status"] is None

    def test_test_wazuh_api_connection(self, auth_with_profile, project_id, monkeypatch):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/wazuh",
            json={
                "enabled": True,
                "mode": "api",
                "api_base_url": "https://wazuh.example.com:55000",
                "api_username": "admin",
                "api_password": "SecretPassword",
                "api_verify_tls": True,
            },
        )
        assert save_resp.status_code == 200

        def fake_test_api_connection(*, base_url, username, password, verify_tls=True, timeout=15):
            assert base_url == "https://wazuh.example.com:55000"
            assert username == "admin"
            assert password == "SecretPassword"
            assert verify_tls is True
            assert timeout == 15
            return "Conexión exitosa con Wazuh API. Manager detectado: wazuh-manager."

        monkeypatch.setattr(main_module.wazuh, "test_api_connection", fake_test_api_connection)

        resp = auth_with_profile.post(f"/projects/{project_id}/integrations/wazuh/test")
        assert resp.status_code == 200
        data = resp.json()
        assert data["message"] == "Conexión exitosa con Wazuh API. Manager detectado: wazuh-manager."
        assert data["integration"]["last_test_status"] == "success"

    def test_save_and_validate_wazuh_agent_configuration(self, auth_with_profile, project_id):
        save_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/wazuh",
            json={
                "enabled": True,
                "mode": "agent",
                "agent_manager_address": "wazuh-manager.internal",
                "agent_name": "web-prod-01",
                "agent_group": "linux",
                "agent_registration_password": "EnrollSecret",
            },
        )
        assert save_resp.status_code == 200
        save_data = save_resp.json()
        assert save_data["mode"] == "agent"
        assert save_data["configured"] is True
        assert save_data["agent"]["manager_address"] == "wazuh-manager.internal"
        assert save_data["agent"]["agent_name"] == "web-prod-01"
        assert save_data["agent"]["has_registration_password"] is True

        test_resp = auth_with_profile.post(f"/projects/{project_id}/integrations/wazuh/test")
        assert test_resp.status_code == 200
        test_data = test_resp.json()
        assert test_data["integration"]["last_test_status"] == "success"
        assert "Configuración de agente Wazuh válida" in test_data["message"]

    def test_other_org_cannot_access_wazuh_configuration(self, client, auth_with_profile, project_id):
        resp = client.post(
            "/auth/register",
            json={
                "email": "outsider-wazuh@example.com",
                "password": "Password123!",
                "organization": "Outsider Wazuh Org",
            },
        )
        assert resp.status_code == 200

        login_resp = client.post(
            "/auth/login",
            json={
                "email": "outsider-wazuh@example.com",
                "password": "Password123!",
            },
        )
        assert login_resp.status_code == 200
        _set_csrf_headers(client)

        profile_resp = client.patch(
            "/users/me/profile",
            json={
                "full_name": "Outsider Wazuh User",
                "phone": "+57 300 8888888",
                "title": "Analyst",
            },
        )
        assert profile_resp.status_code == 200

        denied_resp = client.get(f"/projects/{project_id}/integrations/wazuh")
        assert denied_resp.status_code == 403
