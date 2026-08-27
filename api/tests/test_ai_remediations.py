class TestAIRemediations:
    def test_generate_and_list_ai_remediation(self, auth_with_profile, asset_id):
        create_resp = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "RCE en dependencia CVE-2024-12345",
                "severity": "critical",
                "status": "open",
                "cwe": "CWE-79",
                "description": "Existe una vulnerabilidad explotable en produccion.",
                "references": "https://security.example/advisory",
            },
        )
        assert create_resp.status_code == 200
        finding_id = create_resp.json()["id"]

        generate_resp = auth_with_profile.post(
            f"/findings/{finding_id}/ai-remediations/generate",
            json={"notes": "Afecta modulo de autenticacion"},
        )
        assert generate_resp.status_code == 200
        data = generate_resp.json()
        assert data["finding_id"] == finding_id
        assert data["status"] == "proposed"
        assert data["version_number"] == 1
        assert len(data["immediate_actions"]) >= 1
        assert len(data["patch_actions"]) >= 1
        assert data["confidence"] is not None

        list_resp = auth_with_profile.get(f"/findings/{finding_id}/ai-remediations")
        assert list_resp.status_code == 200
        rows = list_resp.json()
        assert len(rows) >= 1
        assert rows[0]["finding_id"] == finding_id

    def test_review_ai_remediation(self, auth_with_profile, asset_id):
        create_resp = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "SQLi en endpoint de pagos",
                "severity": "high",
                "cwe": "CWE-89",
            },
        )
        assert create_resp.status_code == 200
        finding_id = create_resp.json()["id"]

        generate_resp = auth_with_profile.post(
            f"/findings/{finding_id}/ai-remediations/generate",
            json={},
        )
        assert generate_resp.status_code == 200
        recommendation_id = generate_resp.json()["id"]

        review_resp = auth_with_profile.patch(
            f"/ai-remediations/{recommendation_id}/review",
            json={"status": "approved", "review_note": "Validado por seguridad"},
        )
        assert review_resp.status_code == 200
        reviewed = review_resp.json()
        assert reviewed["status"] == "approved"
        assert reviewed["review_note"] == "Validado por seguridad"
        assert reviewed["reviewed_by_user_id"] is not None

    def test_regenerate_ai_remediation_creates_new_version(self, auth_with_profile, asset_id):
        create_resp = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "Path Traversal en backup",
                "severity": "high",
                "cwe": "CWE-22",
            },
        )
        assert create_resp.status_code == 200
        finding_id = create_resp.json()["id"]

        generate_resp = auth_with_profile.post(
            f"/findings/{finding_id}/ai-remediations/generate",
            json={},
        )
        assert generate_resp.status_code == 200
        first = generate_resp.json()
        assert first["version_number"] == 1

        regen_resp = auth_with_profile.post(
            f"/ai-remediations/{first['id']}/regenerate",
            json={"notes": "Generar variante para entorno prod"},
        )
        assert regen_resp.status_code == 200
        second = regen_resp.json()
        assert second["version_number"] == 2
        assert second["parent_recommendation_id"] == first["id"]

    def test_review_ai_remediation_rejects_invalid_status(self, auth_with_profile, asset_id):
        create_resp = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "IDOR en API de cuentas",
                "severity": "medium",
                "cwe": "CWE-639",
            },
        )
        assert create_resp.status_code == 200
        finding_id = create_resp.json()["id"]

        generate_resp = auth_with_profile.post(
            f"/findings/{finding_id}/ai-remediations/generate",
            json={},
        )
        assert generate_resp.status_code == 200
        recommendation_id = generate_resp.json()["id"]

        invalid_resp = auth_with_profile.patch(
            f"/ai-remediations/{recommendation_id}/review",
            json={"status": "done"},
        )
        assert invalid_resp.status_code == 422
