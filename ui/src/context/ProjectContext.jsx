import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { useAuth } from "./AuthContext";
import { API_BASE, authFetch, unwrapItems } from "../utils/api";

const ProjectContext = createContext(null);

export function ProjectProvider({ children }) {
  const { user } = useAuth();
  const isAuthenticated = Boolean(user);
  const lastUserIdRef = useRef(null);
  const [orgs, setOrgs] = useState([]);
  const [projects, setProjects] = useState([]);
  const [currentRole, setCurrentRole] = useState("");
  const [orgId, setOrgId] = useState(() => localStorage.getItem("vi_selectedOrg") || "");
  const [projectId, setProjectId] = useState(() => localStorage.getItem("vi_selectedProject") || "");

  useEffect(() => {
    if (orgId) {
      localStorage.setItem("vi_selectedOrg", orgId);
    } else {
      localStorage.removeItem("vi_selectedOrg");
    }
  }, [orgId]);

  useEffect(() => {
    if (projectId) {
      localStorage.setItem("vi_selectedProject", projectId);
    } else {
      localStorage.removeItem("vi_selectedProject");
    }
  }, [projectId]);

  const fetchOrgs = useCallback(async () => {
    if (!isAuthenticated) {
      setOrgs([]);
      setOrgId("");
      return;
    }
    try {
      const resp = await authFetch(`${API_BASE}/orgs`);
      if (resp.ok) {
        const data = await resp.json();
        setOrgs(unwrapItems(data));
      }
    } catch (error) {
      console.error("Error loading orgs:", error);
    }
  }, [isAuthenticated]);

  const fetchProjects = useCallback(async (oid) => {
    if (!oid) {
      setProjects([]);
      setProjectId("");
      return;
    }
    try {
      const resp = await authFetch(`${API_BASE}/orgs/${oid}/projects`);
      if (resp.ok) {
        const data = await resp.json();
        setProjects(unwrapItems(data));
      }
    } catch (error) {
      console.error("Error loading projects:", error);
    }
  }, []);

  const fetchCurrentRole = useCallback(async (oid) => {
    if (!oid || !user) {
      setCurrentRole("");
      return;
    }
    if (user.is_superadmin) {
      setCurrentRole("superadmin");
      return;
    }
    try {
      const resp = await authFetch(`${API_BASE}/orgs/${oid}/members`);
      if (!resp.ok) {
        setCurrentRole("");
        return;
      }
      const data = await resp.json();
      const members = unwrapItems(data);
      const membership = members.find((member) => Number(member.user_id) === Number(user.id));
      setCurrentRole(membership?.role || "");
    } catch (error) {
      console.error("Error loading current role:", error);
      setCurrentRole("");
    }
  }, [user]);

  const createOrg = useCallback(async (name) => {
    const resp = await authFetch(`${API_BASE}/orgs`, {
      method: "POST",
      body: JSON.stringify({ name }),
    });
    if (!resp.ok) {
      throw new Error("Error creating org");
    }
    const data = await resp.json();
    setOrgs((prev) => [...prev, data]);
    setOrgId(String(data.id));
    return data;
  }, []);

  const createProject = useCallback(async (oid, name) => {
    const resp = await authFetch(`${API_BASE}/orgs/${oid}/projects`, {
      method: "POST",
      body: JSON.stringify({ name }),
    });
    if (!resp.ok) {
      throw new Error("Error creating project");
    }
    const data = await resp.json();
    setProjects((prev) => [...prev, data]);
    setProjectId(String(data.id));
    return data;
  }, []);

  const deleteOrg = useCallback(async (oid) => {
    const resp = await authFetch(`${API_BASE}/orgs/${oid}`, { method: "DELETE" });
    if (!resp.ok) {
      const error = await resp.json().catch(() => ({}));
      throw new Error(error.detail || "Error deleting org");
    }
    setOrgs((prev) => prev.filter((org) => String(org.id) !== String(oid)));
    setProjects((prev) => prev.filter((project) => String(project.organization_id) !== String(oid)));
    if (String(orgId) === String(oid)) {
      setOrgId("");
      setProjectId("");
    }
  }, [orgId]);

  const deleteProject = useCallback(async (pid) => {
    const resp = await authFetch(`${API_BASE}/projects/${pid}`, { method: "DELETE" });
    if (!resp.ok) {
      const error = await resp.json().catch(() => ({}));
      throw new Error(error.detail || "Error deleting project");
    }
    setProjects((prev) => prev.filter((project) => String(project.id) !== String(pid)));
    if (String(projectId) === String(pid)) {
      setProjectId("");
    }
  }, [projectId]);

  useEffect(() => {
    fetchOrgs();
  }, [fetchOrgs]);

  useEffect(() => {
    if (orgId) {
      fetchProjects(orgId);
      fetchCurrentRole(orgId);
    } else {
      setCurrentRole("");
    }
  }, [orgId, fetchProjects, fetchCurrentRole]);

  useEffect(() => {
    if (orgs.length > 0 && !orgId) {
      setOrgId(String(orgs[0].id));
    }
  }, [orgs, orgId]);

  useEffect(() => {
    const currentUserId = user?.id ?? null;
    if (currentUserId && lastUserIdRef.current && lastUserIdRef.current !== currentUserId) {
      setOrgs([]);
      setProjects([]);
      setOrgId("");
      setProjectId("");
    }
    lastUserIdRef.current = currentUserId;
  }, [user]);

  useEffect(() => {
    if (!orgs.length || !orgId) {
      return;
    }
    const hasOrg = orgs.some((org) => String(org.id) === String(orgId));
    if (!hasOrg) {
      setOrgId(String(orgs[0].id));
      setProjectId("");
    }
  }, [orgs, orgId]);

  useEffect(() => {
    if (!projects.length || !projectId) {
      return;
    }
    const hasProject = projects.some((project) => String(project.id) === String(projectId));
    if (!hasProject) {
      setProjectId(String(projects[0].id));
    }
  }, [projects, projectId]);

  const value = {
    orgs,
    setOrgs,
    fetchOrgs,
    createOrg,
    deleteOrg,
    projects,
    setProjects,
    fetchProjects,
    createProject,
    deleteProject,
    currentRole,
    fetchCurrentRole,
    orgId,
    setOrgId,
    projectId,
    setProjectId,
  };

  return <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>;
}

export function useProject() {
  const ctx = useContext(ProjectContext);
  if (!ctx) {
    throw new Error("useProject must be used within ProjectProvider");
  }
  return ctx;
}
