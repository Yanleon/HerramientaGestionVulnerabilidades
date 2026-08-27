class TestMultiTenant:
    def _login_other_user(self, client):
        resp = client.post(
            "/auth/register",
            json={
                "email": "other@example.com",
                "password": "Password123!",
                "organization": "Other Org",
            },
        )
        assert resp.status_code == 200
        resp = client.post(
            "/auth/login",
            json={
                "email": "other@example.com",
                "password": "Password123!",
            },
        )
        assert resp.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update(
                {
                    "X-CSRF-Token": csrf,
                    "Origin": "http://localhost:3000",
                }
            )
        return client

    def test_cannot_access_other_org_project(self, client, auth_with_profile, project_id):
        other_client = self._login_other_user(client)
        resp = other_client.patch(
            "/users/me/profile",
            json={
                "full_name": "Other User",
                "phone": "+57 300 0000000",
                "title": "Analyst",
            },
        )
        assert resp.status_code == 200
        resp = other_client.get(f"/findings?project_id={project_id}")
        assert resp.status_code == 403

    def test_cannot_access_other_org_assets(self, client, auth_with_profile, project_id):
        other_client = self._login_other_user(client)
        resp = other_client.patch(
            "/users/me/profile",
            json={
                "full_name": "Other User",
                "phone": "+57 300 0000000",
                "title": "Analyst",
            },
        )
        assert resp.status_code == 200
        resp = other_client.get(f"/assets?project_id={project_id}")
        assert resp.status_code == 403

    def test_owner_can_delete_project_with_related_data(self, auth_with_profile, project_id):
        asset_resp = auth_with_profile.post(
            "/assets",
            json={
                "project_id": project_id,
                "name": "Delete Test App",
                "uri": "https://delete.example.com",
                "type": "web_app",
                "owner_email": "owner@example.com",
                "environment": "prod",
                "criticality": "alta",
                "tags": [],
            },
        )
        assert asset_resp.status_code == 200
        finding_resp = auth_with_profile.post(
            "/findings/manual",
            json={
                "asset_id": asset_resp.json()["id"],
                "title": "Delete me",
                "severity": "medium",
                "status": "open",
                "description": "Finding to delete with project",
            },
        )
        assert finding_resp.status_code == 200
        comment_resp = auth_with_profile.post(
            f"/findings/{finding_resp.json()['id']}/comments",
            json={"message": "Comment to delete"},
        )
        assert comment_resp.status_code == 200

        delete_resp = auth_with_profile.delete(f"/projects/{project_id}")
        assert delete_resp.status_code == 200

        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        projects_resp = auth_with_profile.get(f"/orgs/{org_id}/projects")
        assert projects_resp.status_code == 200
        assert all(project["id"] != project_id for project in projects_resp.json())

    def test_owner_can_delete_org(self, auth_with_profile):
        org_id = auth_with_profile.get("/orgs").json()[0]["id"]
        project_resp = auth_with_profile.post(f"/orgs/{org_id}/projects", json={"name": "Org Delete Project"})
        assert project_resp.status_code == 200

        delete_resp = auth_with_profile.delete(f"/orgs/{org_id}")
        assert delete_resp.status_code == 200

        orgs_resp = auth_with_profile.get("/orgs")
        assert orgs_resp.status_code == 200
        assert all(org["id"] != org_id for org in orgs_resp.json())

    def test_superadmin_can_delete_test_user(self, client, auth_with_profile):
        profile_resp = auth_with_profile.get("/users/me")
        assert profile_resp.status_code == 200
        admin_id = profile_resp.json()["id"]

        from conftest import TestingSessionLocal

        db = TestingSessionLocal()
        try:
            from app import models

            admin = db.get(models.User, admin_id)
            admin.is_superadmin = True
            db.add(admin)
            db.commit()
        finally:
            db.close()

        resp = client.post(
            "/auth/register",
            json={
                "email": "delete-user@example.com",
                "password": "Password123!",
                "organization": "Delete User Org",
            },
        )
        assert resp.status_code == 200
        target_id = resp.json()["user"]["id"]

        login_resp = client.post(
            "/auth/login",
            json={"email": "test@example.com", "password": "TestPassword123!"},
        )
        assert login_resp.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf, "Origin": "http://localhost:3000"})

        delete_resp = client.delete(f"/admin/users/{target_id}")
        assert delete_resp.status_code == 200

        users_resp = client.get("/admin/users")
        assert users_resp.status_code == 200
        assert all(user["id"] != target_id for user in users_resp.json())

    def test_superadmin_cannot_delete_self(self, client, auth_with_profile):
        profile_resp = auth_with_profile.get("/users/me")
        assert profile_resp.status_code == 200
        admin_id = profile_resp.json()["id"]

        from conftest import TestingSessionLocal

        db = TestingSessionLocal()
        try:
            from app import models

            admin = db.get(models.User, admin_id)
            admin.is_superadmin = True
            db.add(admin)
            db.commit()
        finally:
            db.close()

        resp = client.delete(f"/admin/users/{admin_id}")
        assert resp.status_code == 400
