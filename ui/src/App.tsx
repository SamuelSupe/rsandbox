import { Suspense, lazy } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useAuth } from './state/auth';
import { LoginGate } from './components/LoginGate';
import { Layout } from './components/Layout';
import { ErrorBoundary } from './components/ErrorBoundary';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const SandboxesPage = lazy(() => import('./pages/SandboxesPage').then((m) => ({ default: m.SandboxesPage })));
const SandboxDetailPage = lazy(() => import('./pages/sandbox/SandboxDetailPage').then((m) => ({ default: m.SandboxDetailPage })));
const NodesPage = lazy(() => import('./pages/NodesPage').then((m) => ({ default: m.NodesPage })));
const ImagesPage = lazy(() => import('./pages/ImagesPage').then((m) => ({ default: m.ImagesPage })));
const ProfilesPage = lazy(() => import('./pages/ProfilesPage').then((m) => ({ default: m.ProfilesPage })));
const TypesPage = lazy(() => import('./pages/TypesPage').then((m) => ({ default: m.TypesPage })));
const AuditMetricsPage = lazy(() => import('./pages/AuditMetricsPage').then((m) => ({ default: m.AuditMetricsPage })));

const routeFallback = (
  <div className="py-12 text-center text-xs font-mono text-slate-500">
    Loading view…
  </div>
);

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
    return (
      <ErrorBoundary resetKey={location.pathname}>
        <LoginGate />
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary resetKey={location.pathname}>
      <Layout>
        <ErrorBoundary resetKey={location.pathname}>
          <Suspense fallback={routeFallback}>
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
          </Suspense>
        </ErrorBoundary>
      </Layout>
    </ErrorBoundary>
  );
}
