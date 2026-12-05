import React from 'react';
import { HashRouter, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { I18nProvider } from './i18n/I18nContext';
import { BottlenecksPage } from './pages/BottlenecksPage';
import { ByoaHubPage } from './pages/ByoaHubPage';
import { CritiquesPage } from './pages/CritiquesPage';
import { DagPage } from './pages/DagPage';
import { DashboardPage } from './pages/DashboardPage';
import { DecomposePage } from './pages/DecomposePage';
import { GraveyardPage } from './pages/GraveyardPage';
import { LeaderboardPage } from './pages/LeaderboardPage';
import { LeasesPage } from './pages/LeasesPage';
import { LedgerPage } from './pages/LedgerPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { ProfilePage } from './pages/ProfilePage';
import { RegistryPage } from './pages/RegistryPage';
import { SettingsPage } from './pages/SettingsPage';
import { SubmissionsPage } from './pages/SubmissionsPage';
import { SubmitPage } from './pages/SubmitPage';
import { TaskDetailPage } from './pages/TaskDetailPage';
import { TasksPage } from './pages/TasksPage';
import { TrajectoryExportPage } from './pages/TrajectoryExportPage';
import { DataProviderProvider } from './services/dataProvider';

export const AppRoutes: React.FC = () => (
  <Layout>
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route path="/bottlenecks" element={<BottlenecksPage />} />
      <Route path="/dag" element={<DagPage />} />
      <Route path="/decompose" element={<DecomposePage />} />
      <Route path="/tasks" element={<TasksPage />} />
      <Route path="/tasks/:taskId" element={<TaskDetailPage />} />
      <Route path="/leases" element={<LeasesPage />} />
      <Route path="/submit" element={<SubmitPage />} />
      <Route path="/submit/:taskId" element={<SubmitPage />} />
      <Route path="/byoa" element={<ByoaHubPage />} />
      <Route path="/leaderboard" element={<LeaderboardPage />} />
      <Route path="/registry" element={<RegistryPage />} />
      <Route path="/graveyard" element={<GraveyardPage />} />
      <Route path="/critiques" element={<CritiquesPage />} />
      <Route path="/trajectory" element={<TrajectoryExportPage />} />
      <Route path="/submissions" element={<SubmissionsPage />} />
      <Route path="/ledger" element={<LedgerPage />} />
      <Route path="/profile/:contributorId" element={<ProfilePage />} />
      <Route path="/settings" element={<SettingsPage />} />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  </Layout>
);

export const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <I18nProvider>
        <DataProviderProvider>
          <HashRouter>
            <AppRoutes />
          </HashRouter>
        </DataProviderProvider>
      </I18nProvider>
    </ErrorBoundary>
  );
};

export default App;
