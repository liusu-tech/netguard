import { ArrowRight } from 'lucide-react';
import { ClientDiscoveryBar } from './ClientDiscoveryBar';
import { HomeDiagnosticsPanel } from './HomeDiagnosticsPanel';
import { SankeyFlowChart } from './SankeyFlowChart';
import type {
  ConnectionsSnapshot,
  DiscoveredClient,
  HomeDiagnosticsReport,
  IpHistoryEntry,
  IsolationTransitionProgress,
  LocalDeviceFingerprint,
  NavTab,
  SanitizedNodeSummary,
  StatusSnapshot,
} from '../lib/types';

interface OverviewViewProps {
  status: StatusSnapshot | null;
  activeNode: SanitizedNodeSummary | null;
  clients: DiscoveredClient[];
  connections: ConnectionsSnapshot;
  diagnostics: HomeDiagnosticsReport | null;
  diagnosticsBusy: boolean;
  ipHistory: IpHistoryEntry[];
  deviceFp: LocalDeviceFingerprint;
  hideIp: boolean;
  restoreExternalTun: boolean;
  busy: boolean;
  transitionProgress?: IsolationTransitionProgress | null;
  alignedSession?: { timezone: string; language: string } | null;
  onToggleHideIp: (hide: boolean) => void;
  onRunDiagnostics: () => Promise<void>;
  onClearHistory: () => Promise<void>;
  onLaunchAlignedBrowser?: () => Promise<void>;
  onLaunchAlignedTerminal?: () => Promise<void>;
  onClearAlignedSession?: () => void;
  onToggleRestoreExternalTun: (val: boolean) => void;
  onRefreshClients: () => Promise<void>;
  onImportFromClient: (clientId: string, nodeNames: string[]) => Promise<boolean>;
  onEnable: () => Promise<void>;
  onRotate: () => Promise<void>;
  onDisable: () => Promise<void>;
  onNavigate: (tab: NavTab) => void;
}

export function OverviewView({
  status,
  activeNode,
  clients,
  connections,
  diagnostics,
  diagnosticsBusy,
  ipHistory,
  deviceFp,
  hideIp,
  restoreExternalTun,
  busy,
  transitionProgress = null,
  alignedSession = null,
  onToggleHideIp,
  onRunDiagnostics,
  onClearHistory,
  onLaunchAlignedBrowser,
  onLaunchAlignedTerminal,
  onClearAlignedSession,
  onToggleRestoreExternalTun,
  onRefreshClients,
  onImportFromClient,
  onEnable,
  onRotate,
  onDisable,
  onNavigate,
}: OverviewViewProps) {
  const isActive = status?.phase === 'Active';

  return (
    <div className="space-y-4">
      {/* Hero Composite Score + Multi-Exit + Risk/DNS/WebRTC + Availability + Device + IP History */}
      <HomeDiagnosticsPanel
        status={status}
        activeNode={activeNode}
        connections={connections}
        diagnostics={diagnostics}
        diagnosticsBusy={diagnosticsBusy}
        ipHistory={ipHistory}
        deviceFp={deviceFp}
        hideIp={hideIp}
        busy={busy}
        transitionProgress={transitionProgress}
        alignedSession={alignedSession}
        onToggleHideIp={onToggleHideIp}
        onRunDiagnostics={onRunDiagnostics}
        onClearHistory={onClearHistory}
        onLaunchAlignedBrowser={onLaunchAlignedBrowser}
        onLaunchAlignedTerminal={onLaunchAlignedTerminal}
        onClearAlignedSession={onClearAlignedSession}
        onEnable={onEnable}
        onRotate={onRotate}
        onDisable={onDisable}
      />

      {/* One-click Client Discovery & Zero-Leak Handover */}
      <ClientDiscoveryBar
        clients={clients}
        isActive={isActive}
        busy={busy}
        restoreExternalTun={restoreExternalTun}
        onToggleRestoreExternalTun={onToggleRestoreExternalTun}
        onRefresh={onRefreshClients}
        onImport={onImportFromClient}
      />

      {/* Sankey Flow Preview Card linking directly to Connections tab */}
      <section className="space-y-2">
        <div className="flex items-center justify-between px-0.5">
          <h3 className="text-sm font-semibold">实时连接流向总览</h3>
          <button
            type="button"
            onClick={() => onNavigate('connections')}
            className="inline-flex items-center gap-1 text-xs text-[var(--accent)] hover:underline cursor-pointer"
          >
            打开完整连接面板
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
        <SankeyFlowChart
          connections={connections.connections.filter(
            (c) => c.state === 'Active' || c.state === 'Blocked',
          )}
          selection={null}
          onSelect={() => onNavigate('connections')}
        />
      </section>
    </div>
  );
}
