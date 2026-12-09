import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Loader2, Play } from 'lucide-react';
import { Sidebar } from './components/Sidebar';
import { Topbar } from './components/Topbar';
import { OverviewView } from './components/OverviewView';
import { ProxiesView } from './components/ProxiesView';
import { ConnectionsView } from './components/ConnectionsView';
import { LanPolicyCard } from './components/LanPolicyCard';
import { AuditView } from './components/AuditView';
import { LogsView } from './components/LogsView';
import { useAppStore } from './store/app';
import { isMockForced, isTauriRuntime } from './lib/backend';

export function App() {
  const {
    activeTab,
    status,
    engines,
    clients,
    nodes,
    connections,
    connectionsPaused,
    diagnostics,
    diagnosticsBusy,
    ipHistory,
    deviceFp,
    hideIp,
    logs,
    selectedEngine,
    selectedNodeIds,
    restoreExternalTunOnDisable,
    enginesDir,
    daemonStarting,
    installingEngine,
    transitionProgress,
    alignedSession,
    busy,
    error,
    setActiveTab,
    setConnectionsPaused,
    setHideIp,
    boot,
    startDaemon,
    refreshEngines,
    openEnginesDir,
    downloadEngine,
    runDiagnostics,
    clearIpHistory,
    launchAlignedBrowser,
    launchAlignedTerminal,
    clearAlignedSession,
    refreshConnections,
    closeConnection,
    closeAllConnections,
    refreshClients,
    importFromClient,
    setRestoreExternalTun,
    selectEngine,
    toggleNode,
    importNodes,
    importFromClipboard,
    updateLanPolicy,
    enable,
    rotate,
    disable,
    emergencyRestore,
  } = useAppStore();

  const [dark, setDark] = useState(false);
  const [focusSearchToken, setFocusSearchToken] = useState(0);
  const [connTabFilter, setConnTabFilter] = useState<'Active' | 'Closed' | 'Blocked'>('Active');

  useEffect(() => {
    void boot();
  }, [boot]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshConnections();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [refreshConnections]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  const isActive = status?.phase === 'Active';
  const isMock = !isTauriRuntime() || isMockForced();

  const activeNode = useMemo(() => {
    const pickedId = status?.proxyProbe.activeNodeId ?? selectedNodeIds[0];
    return nodes.find((n) => n.id === pickedId) ?? nodes[0] ?? null;
  }, [nodes, selectedNodeIds, status?.proxyProbe.activeNodeId]);

  const handleModeSwitch = async (mode: 'strict' | 'lan' | 'normal') => {
    if (mode === 'normal') {
      if (status && status.phase !== 'Normal') {
        await disable();
      }
      return;
    }
    if (status) {
      const targetLanMode = mode === 'strict' ? 'InboundRemoteOnly' : 'AllowListedPeers';
      if (status.lanPolicy.mode !== targetLanMode) {
        await updateLanPolicy({ ...status.lanPolicy, mode: targetLanMode });
      }
    }
    if (!isActive) {
      await enable();
    }
  };

  return (
    <div className="h-screen w-screen overflow-hidden flex bg-[var(--bg)] text-[var(--fg)] transition-colors">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        status={status}
        activeNode={activeNode}
        activeConnectionsCount={connections.activeCount}
        blockedCount={connections.blockedCount}
        isMock={isMock}
      />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <Topbar
          activeTab={activeTab}
          status={status}
          totalDownloadBps={connections.totalDownloadBps}
          totalUploadBps={connections.totalUploadBps}
          blockedAlerts={connections.blockedCount}
          busy={busy}
          transitionProgress={transitionProgress}
          dark={dark}
          onToggleDark={() => setDark((prev) => !prev)}
          onQuickSearch={() => {
            setActiveTab('connections');
            setConnTabFilter('Active');
            setFocusSearchToken((v) => v + 1);
          }}
          onOpenAlerts={() => {
            setActiveTab('connections');
            setConnTabFilter('Blocked');
          }}
          onSelectMode={(m) => void handleModeSwitch(m)}
        />

        <main className="flex-1 overflow-y-auto px-6 py-5">
          <div className="max-w-[1360px] mx-auto space-y-4">
            {daemonStarting && (
              <div className="flex items-center gap-2 rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-700 dark:text-sky-300">
                <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
                <span>
                  {deviceFp.osBrowser.startsWith('macOS')
                    ? '正在启动 NetGuard 特权守护进程（请在系统管理员 / Touch ID 弹窗中确认授权）...'
                    : '正在启动 NetGuard 便携后台守护进程（请在系统 UAC 弹窗中点击「是」授权）...'}
                </span>
              </div>
            )}

            {error && !daemonStarting && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span className="break-all">{error}</span>
                </div>
                {!status && !isMock && (
                  <button
                    type="button"
                    onClick={() => void startDaemon()}
                    className="inline-flex items-center gap-1.5 shrink-0 rounded-lg bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-[var(--accent-fg)] cursor-pointer hover:opacity-90"
                  >
                    <Play className="w-3.5 h-3.5" />
                    一键启动守护进程
                  </button>
                )}
              </div>
            )}

            {activeTab === 'overview' && (
              <OverviewView
                status={status}
                activeNode={activeNode}
                clients={clients}
                connections={connections}
                diagnostics={diagnostics}
                diagnosticsBusy={diagnosticsBusy}
                ipHistory={ipHistory}
                deviceFp={deviceFp}
                hideIp={hideIp}
                restoreExternalTun={restoreExternalTunOnDisable}
                busy={busy}
                transitionProgress={transitionProgress}
                alignedSession={alignedSession}
                onToggleHideIp={setHideIp}
                onRunDiagnostics={runDiagnostics}
                onClearHistory={clearIpHistory}
                onLaunchAlignedBrowser={launchAlignedBrowser}
                onLaunchAlignedTerminal={launchAlignedTerminal}
                onClearAlignedSession={clearAlignedSession}
                onToggleRestoreExternalTun={setRestoreExternalTun}
                onRefreshClients={refreshClients}
                onImportFromClient={importFromClient}
                onEnable={enable}
                onRotate={rotate}
                onDisable={disable}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'proxies' && (
              <ProxiesView
                engines={engines}
                enginesDir={enginesDir}
                installingEngine={installingEngine}
                clients={clients}
                nodes={nodes}
                selectedEngine={selectedEngine}
                selectedNodeIds={selectedNodeIds}
                isActive={isActive}
                busy={busy}
                restoreExternalTun={restoreExternalTunOnDisable}
                onToggleRestoreExternalTun={setRestoreExternalTun}
                onRefreshClients={refreshClients}
                onRefreshEngines={refreshEngines}
                onOpenEnginesDir={openEnginesDir}
                onDownloadEngine={downloadEngine}
                onImportFromClient={importFromClient}
                onSelectEngine={selectEngine}
                onToggleNode={toggleNode}
                onImportNodes={importNodes}
                onImportFromClipboard={importFromClipboard}
                onApplyHotSwitch={rotate}
              />
            )}

            {activeTab === 'connections' && (
              <ConnectionsView
                snapshot={connections}
                paused={connectionsPaused}
                focusSearchToken={focusSearchToken}
                initialFilter={connTabFilter}
                onTogglePaused={setConnectionsPaused}
                onCloseOne={closeConnection}
                onCloseAll={closeAllConnections}
              />
            )}

            {activeTab === 'lan' && status && (
              <div className="space-y-4">
                <div>
                  <h2 className="text-xl font-semibold tracking-tight">局域网与放行</h2>
                  <p className="text-xs text-[var(--fg-muted)] mt-0.5">
                    精细放行同网段其他电脑、NAS、SSH/RDP 远程会话，同时内核最高优先级强制阻断物理网卡 DNS 53/853 泄漏
                  </p>
                </div>
                <LanPolicyCard
                  lanPolicy={status.lanPolicy}
                  lanRemoteCidrs={status.lanRemoteCidrs}
                  remoteSessionWarnings={status.remoteSessionWarnings}
                  busy={busy}
                  onUpdate={updateLanPolicy}
                />
              </div>
            )}

            {activeTab === 'audit' && (
              <AuditView
                status={status}
                busy={busy}
                onEmergencyRestore={emergencyRestore}
              />
            )}

            {activeTab === 'logs' && <LogsView logs={logs} />}
          </div>
        </main>
      </div>
    </div>
  );
}
