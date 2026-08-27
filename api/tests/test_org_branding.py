TINY_PNG_DATA_URL = (
    "data:image/png;base64,"
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO7Z9WQAAAAASUVORK5CYII="
)


class TestOrganizationBranding:
    def test_get_branding_defaults(self, auth_with_profile):
        orgs_resp = auth_with_profile.get("/orgs")
        assert orgs_resp.status_code == 200
        org_id = orgs_resp.json()[0]["id"]

        resp = auth_with_profile.get(f"/orgs/{org_id}/branding")
        assert resp.status_code == 200
        data = resp.json()
        assert data["org_id"] == org_id
        assert data["brand_name"] == ""
        assert data["accent_color"] == ""
        assert data["logo_data_url"] is None

    def test_update_branding(self, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        resp = auth_with_profile.put(
            f"/orgs/{org_id}/branding",
            json={
                "brand_name": "Acme Security",
                "description": "SOC y ciberseguridad ofensiva.",
                "website_url": "acme.example.com",
                "support_email": "support@acme.example.com",
                "accent_color": "#112233",
                "logo_data_url": TINY_PNG_DATA_URL,
                "favicon_data_url": TINY_PNG_DATA_URL,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["brand_name"] == "Acme Security"
        assert data["description"] == "SOC y ciberseguridad ofensiva."
        assert data["website_url"] == "https://acme.example.com"
        assert data["support_email"] == "support@acme.example.com"
        assert data["accent_color"] == "#112233"
        assert data["logo_data_url"].startswith("data:image/png;base64,")
        assert data["favicon_data_url"].startswith("data:image/png;base64,")

    def test_reset_branding(self, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        update_resp = auth_with_profile.put(
            f"/orgs/{org_id}/branding",
            json={
                "brand_name": "Brand to clear",
                "logo_data_url": TINY_PNG_DATA_URL,
            },
        )
        assert update_resp.status_code == 200

        resp = auth_with_profile.delete(f"/orgs/{org_id}/branding")
        assert resp.status_code == 200
        data = resp.json()
        assert data["brand_name"] == ""
        assert data["logo_data_url"] is None
        assert data["favicon_data_url"] is None

    def test_other_org_cannot_access_branding(self, client, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]

        resp = client.post(
            "/auth/register",
            json={
                "email": "branding-outsider@example.com",
                "password": "Password123!",
                "organization": "Branding Outsider Org",
            },
        )
        assert resp.status_code == 200

        login_resp = client.post(
            "/auth/login",
            json={
                "email": "branding-outsider@example.com",
                "password": "Password123!",
            },
        )
        assert login_resp.status_code == 200

        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf, "Origin": "http://localhost:3000"})

        profile_resp = client.patch(
            "/users/me/profile",
            json={
                "full_name": "Branding Outsider",
                "phone": "+57 300 2222222",
                "title": "Analyst",
            },
        )
        assert profile_resp.status_code == 200

        denied_resp = client.get(f"/orgs/{org_id}/branding")
        assert denied_resp.status_code == 403
