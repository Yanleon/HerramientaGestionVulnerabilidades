import os


class TestWorkerServiceApiKey:
    def test_service_api_key_can_access_project_endpoints(self, client, project_id):
        resp = client.get(
            f"/scans?project_id={project_id}",
            headers={"X-API-Key": os.environ["API_KEY"]},
        )
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["items"] == []
