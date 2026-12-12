import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';

const LoginPage = lazy(() => import('./pages/LoginPage').then((m) => ({ default: m.LoginPage })));
const DashboardPage = lazy(() => import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })));
const SingleAnalyzerPage = lazy(() =>
  import('./pages/SingleAnalyzerPage').then((m) => ({ default: m.SingleAnalyzerPage })),
);
const BulkAnalyzerPage = lazy(() =>
  import('./pages/BulkAnalyzerPage').then((m) => ({ default: m.BulkAnalyzerPage })),
);
const HistoryPage = lazy(() => import('./pages/HistoryPage').then((m) => ({ default: m.HistoryPage })));
const CategoriesPage = lazy(() => import('./pages/CategoriesPage').then((m) => ({ default: m.CategoriesPage })));
const VendorsPage = lazy(() => import('./pages/VendorsPage').then((m) => ({ default: m.VendorsPage })));
const ThreatsPage = lazy(() => import('./pages/ThreatsPage').then((m) => ({ default: m.ThreatsPage })));
const DomainIPPage = lazy(() => import('./pages/DomainIPPage').then((m) => ({ default: m.DomainIPPage })));
const BlockingPage = lazy(() => import('./pages/BlockingPage').then((m) => ({ default: m.BlockingPage })));
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const ApiManagementPage = lazy(() =>
  import('./pages/GovernancePages').then((m) => ({ default: m.ApiManagementPage })),
);
const SystemHealthPage = lazy(() =>
  import('./pages/GovernancePages').then((m) => ({ default: m.SystemHealthPage })),
);
const SettingsAndLimitsPage = lazy(() =>
  import('./pages/GovernancePages').then((m) => ({ default: m.SettingsAndLimitsPage })),
);
const UsersPage = lazy(() => import('./pages/GovernancePages').then((m) => ({ default: m.UsersPage })));
const AuditLogsPage = lazy(() => import('./pages/GovernancePages').then((m) => ({ default: m.AuditLogsPage })));

const PageLoader: React.FC = () => (
  <div className="glass-panel rounded-2xl p-10 text-center text-sm text-[#C4B5FD]">
    Loading security intelligence module...
  </div>
);

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen aegis-ambient-bg flex items-center justify-center text-[#C4B5FD] text-sm">
        Initializing THREATCHECK Security Session...
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Suspense fallback={<PageLoader />}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <Layout />
                </ProtectedRoute>
              }
            >
              <Route index element={<DashboardPage />} />
              <Route path="analyze" element={<SingleAnalyzerPage />} />
              <Route path="bulk" element={<BulkAnalyzerPage />} />
              <Route path="history" element={<HistoryPage />} />
              <Route path="categories" element={<CategoriesPage />} />
              <Route path="vendors" element={<VendorsPage />} />
              <Route path="threats" element={<ThreatsPage />} />
              <Route path="domain-ip" element={<DomainIPPage />} />
              <Route path="blocking" element={<BlockingPage />} />
              <Route path="reports" element={<ReportsPage />} />
              <Route path="api-management" element={<ApiManagementPage />} />
              <Route path="health" element={<SystemHealthPage />} />
              <Route path="rules-limits" element={<SettingsAndLimitsPage mode="limits" />} />
              <Route path="users" element={<UsersPage />} />
              <Route path="audit-logs" element={<AuditLogsPage />} />
              <Route path="settings" element={<SettingsAndLimitsPage mode="settings" />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
