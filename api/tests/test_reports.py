class TestExecutiveReports:
    def test_get_report_template_defaults(self, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        resp = auth_with_profile.get(f"/orgs/{org_id}/report-template")
        assert resp.status_code == 200
        data = resp.json()
        assert data["org_id"] == org_id
        assert data["title"] == ""
        assert data["executive_summary"] == ""

    def test_update_report_template(self, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        resp = auth_with_profile.put(
            f"/orgs/{org_id}/report-template",
            json={
                "title": "Informe Ejecutivo",
                "subtitle": "Campaña Q2",
                "prepared_by": "Equipo Purple",
                "confidentiality_notice": "Uso exclusivo del cliente",
                "executive_summary": "Se identificaron riesgos relevantes.",
                "scope": "Aplicación web y API.",
                "methodology": "Revisión manual y automatizada.",
                "footer_note": "Documento generado por CYWEX.",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["title"] == "Informe Ejecutivo"
        assert data["subtitle"] == "Campaña Q2"
        assert data["prepared_by"] == "Equipo Purple"

    def test_download_executive_pdf(self, auth_with_profile, project_id, asset_id):
        create_finding = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "SQL Injection",
                "severity": "high",
                "description": "Hallazgo de prueba",
                "recommendation": "Aplicar consultas parametrizadas",
            },
        )
        assert create_finding.status_code == 200

        resp = auth_with_profile.get(f"/projects/{project_id}/reports/executive-pdf")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/pdf")
        assert resp.content.startswith(b"%PDF")

    def test_report_summary_and_technical_pdf(self, auth_with_profile, project_id, asset_id):
        finding = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_id,
                "title": "Exposure Test",
                "severity": "critical",
                "status": "open",
                "description": "Hallazgo critico para reporte",
            },
        )
        assert finding.status_code == 200

        summary = auth_with_profile.get(
            f"/projects/{project_id}/reports/summary?variant=technical&severity=critical&status=open"
        )
        assert summary.status_code == 200
        payload = summary.json()
        assert payload["variant"] == "technical"
        assert payload["findings_total"] >= 1
        assert payload["severity_filter"] == ["critical"]
        assert payload["status_filter"] == ["open"]

        pdf = auth_with_profile.get(
            f"/projects/{project_id}/reports/pdf?variant=technical&severity=critical&status=open"
        )
        assert pdf.status_code == 200
        assert pdf.headers["content-type"].startswith("application/pdf")
        assert pdf.content.startswith(b"%PDF")
