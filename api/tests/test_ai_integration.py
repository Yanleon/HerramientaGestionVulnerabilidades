class TestAIIntegration:
    def test_get_update_test_and_delete_ai_integration(self, auth_with_profile, project_id):
        get_resp = auth_with_profile.get(f"/projects/{project_id}/integrations/ai-remediation")
        assert get_resp.status_code == 200
        initial = get_resp.json()
        assert initial["provider"] == "auto"
        assert initial["enabled"] is False

        update_resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/ai-remediation",
            json={"enabled": True, "provider": "heuristic", "model": ""},
        )
        assert update_resp.status_code == 200
        updated = update_resp.json()
        assert updated["enabled"] is True
        assert updated["provider"] == "heuristic"

        test_resp = auth_with_profile.post(f"/projects/{project_id}/integrations/ai-remediation/test")
        assert test_resp.status_code == 200
        tested = test_resp.json()
        assert tested["integration"]["last_test_status"] == "success"

        delete_resp = auth_with_profile.delete(f"/projects/{project_id}/integrations/ai-remediation")
        assert delete_resp.status_code == 200
        deleted = delete_resp.json()
        assert deleted["enabled"] is False
        assert deleted["provider"] == "auto"

    def test_enable_openai_without_api_key_fails(self, auth_with_profile, project_id):
        resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/ai-remediation",
            json={"enabled": True, "provider": "openai", "model": "gpt-4.1-mini"},
        )
        assert resp.status_code == 400

    def test_enable_gemini_without_api_key_fails(self, auth_with_profile, project_id):
        resp = auth_with_profile.put(
            f"/projects/{project_id}/integrations/ai-remediation",
            json={"enabled": True, "provider": "gemini", "model": "gemini-2.5-flash"},
        )
        assert resp.status_code == 400
