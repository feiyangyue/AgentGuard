import { Drawer, Toast } from './components/Drawer';
import { Sidebar } from './components/Sidebar';
import { TitleBar } from './components/TitleBar';
import { useAgentGuard } from './hooks/useAgentGuard';
import { AssetsView } from './views/AssetsView';
import { ComplianceView } from './views/ComplianceView';
import { DashboardView } from './views/DashboardView';
import { InfraView } from './views/InfraView';
import { PlanView } from './views/PlanView';
import { PoliciesView } from './views/PoliciesView';
import { RedTeamView } from './views/RedTeamView';
import { ReportsView } from './views/ReportsView';
import { ScanView } from './views/ScanView';

export default function App() {
  const state = useAgentGuard();
  return (
    <div className="app">
      <TitleBar state={state} />
      <div className="shell">
        <Sidebar state={state} />
        <main className="main">
          {state.view === 'dash' && <DashboardView state={state} />}
          {state.view === 'infra' && <InfraView state={state} />}
          {state.view === 'scan' && <ScanView state={state} />}
          {state.view === 'redteam' && <RedTeamView state={state} />}
          {state.view === 'plan' && <PlanView state={state} />}
          {state.view === 'assets' && <AssetsView state={state} />}
          {state.view === 'policies' && <PoliciesView state={state} />}
          {state.view === 'compliance' && <ComplianceView state={state} />}
          {state.view === 'reports' && <ReportsView state={state} />}
        </main>
      </div>
      <Drawer state={state} />
      <Toast msg={state.toastMsg} />
    </div>
  );
}
