import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useAuth } from './state/auth';
import { LoginGate } from './components/LoginGate';
import { Layout } from './components/Layout';
import { ErrorBoundary } from './components/ErrorBoundary';
import { OverviewPage } from './pages/OverviewPage';
import { SandboxesPage } from './pages/SandboxesPage';
import { SandboxDetailPage } from './pages/sandbox/SandboxDetailPage';
import { NodesPage } from './pages/NodesPage';
import { ImagesPage } from './pages/ImagesPage';
import { ProfilesPage } from './pages/ProfilesPage';
import { TypesPage } from './pages/TypesPage';
import { AuditMetricsPage } from './pages/AuditMetricsPage';

export function App() {
  const { loading, authenticated } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#f8fafc] dark:bg-[#0b0d12] text-xs font-mono text-slate-500">
        Connecting to rsandboxd control plane…
      </div>
    );
  }

  if (!authenticated) {
    return <LoginGate />;
  }

  return (
    <Layout>
      <ErrorBoundary resetKey={location.pathname}>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/sandboxes" element={<SandboxesPage />} />
          <Route path="/sandboxes/:id" element={<SandboxDetailPage />} />
          <Route path="/nodes" element={<NodesPage />} />
          <Route path="/images" element={<ImagesPage />} />
          <Route path="/profiles" element={<ProfilesPage />} />
          <Route path="/types" element={<TypesPage />} />
          <Route path="/audit" element={<AuditMetricsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </ErrorBoundary>
    </Layout>
  );
}
