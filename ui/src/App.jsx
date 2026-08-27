import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import { BrandingProvider } from "./context/BrandingContext";
import { ProjectProvider } from "./context/ProjectContext";
import { ThemeProvider } from "./context/ThemeContext";
import { ProtectedRoute } from "./components/layout/ProtectedRoute";
import { AppLayout } from "./components/layout/AppLayout";

import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import CompleteProfilePage from "./pages/CompleteProfilePage";
import RotatePasswordPage from "./pages/RotatePasswordPage";
import ForgotPasswordPage from "./pages/ForgotPasswordPage";
import ResetPasswordPage from "./pages/ResetPasswordPage";
import DashboardPage from "./pages/DashboardPage";
import VulnHardeningHubPage from "./pages/VulnHardeningHubPage";
import FindingsPage from "./pages/FindingsPage";
import AssignedFindingsPage from "./pages/AssignedFindingsPage";
import AssignmentsPage from "./pages/AssignmentsPage";
import AssignmentDetailPage from "./pages/AssignmentDetailPage";
import AssetsPage from "./pages/AssetsPage";
import ScansPage from "./pages/ScansPage";
import SoftwarePage from "./pages/SoftwarePage";
import AgentsPage from "./pages/AgentsPage";
import ConsolePage from "./pages/ConsolePage";
import IntegrationsPage from "./pages/IntegrationsPage";
import DesignPage from "./pages/DesignPage";
import ReportsPage from "./pages/ReportsPage";
import RemediationPage from "./pages/RemediationPage";
import TeamPage from "./pages/TeamPage";
import AuditPage from "./pages/AuditPage";
import ProfilePage from "./pages/ProfilePage";
import AdminClientsPage from "./pages/AdminClientsPage";
import AdminUsersPage from "./pages/AdminUsersPage";

const publicRoutes = [
  ["/login", <LoginPage />],
  ["/register", <RegisterPage />],
  ["/forgot-password", <ForgotPasswordPage />],
  ["/reset-password", <ResetPasswordPage />],
  ["/rotate-password", <RotatePasswordPage />],
];

const protectedRoutes = [
  ["/", <Navigate to="/dashboard" replace />],
  ["/dashboard", <DashboardPage />],
  ["/complete-profile", <Navigate to="/profile" replace />],
  ["/vulnerabilidades", <VulnHardeningHubPage />],
  ["/findings", <FindingsPage />],
  ["/assigned-findings", <AssignedFindingsPage />],
  ["/assignments", <AssignmentsPage />],
  ["/assignments/:userId", <AssignmentDetailPage />],
  ["/assets", <AssetsPage />],
  ["/scans", <ScansPage />],
  ["/software", <SoftwarePage />],
  ["/agentes", <AgentsPage />],
  ["/consola", <ConsolePage />],
  ["/reports", <ReportsPage />],
  ["/remediation", <RemediationPage />],
  ["/integrations", <IntegrationsPage />],
  ["/design", <DesignPage />],
  ["/team", <TeamPage />],
  ["/audit", <AuditPage />],
  ["/admin/clients", <AdminClientsPage />],
  ["/admin/users", <AdminUsersPage />],
  ["/profile", <ProfilePage />],
];

export default function App() {
  return (
    <BrowserRouter>
      <ThemeProvider>
        <AuthProvider>
          <ProjectProvider>
            <BrandingProvider>
              <Routes>
                {publicRoutes.map(([path, element]) => (
                  <Route key={path} path={path} element={element} />
                ))}
                {protectedRoutes.map(([path, element]) => (
                  <Route
                    key={path}
                    path={path}
                    element={
                      <ProtectedRoute>
                        <AppLayout>{element}</AppLayout>
                      </ProtectedRoute>
                    }
                  />
                ))}
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </BrandingProvider>
          </ProjectProvider>
        </AuthProvider>
      </ThemeProvider>
    </BrowserRouter>
  );
}
