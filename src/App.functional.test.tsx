import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it } from 'vitest';
import { Sidebar } from './components/Sidebar';
import { Topbar } from './components/Topbar';
import { OverviewView } from './components/OverviewView';
import { ProxiesView } from './components/ProxiesView';
import { ConnectionsView } from './components/ConnectionsView';
import { LanPolicyCard } from './components/LanPolicyCard';
import { AuditView } from './components/AuditView';
import { LogsView } from './components/LogsView';
import { useAppStore } from './store/app';

describe('NetGuard Frontend Full Functional Workflows', () => {
  beforeEach(async () => {
    useAppStore.setState({
      activeTab: 'connections',
      connectionsPaused: false,
      error: null,
      busy: false,
    });
    await useAppStore.getState().boot();
  });

  it('completes discover -> import 2-hop node -> enable -> hot-switch -> LAN update -> disable workflow', async () => {
    const store = useAppStore.getState();
    expect(store.clients.length).toBeGreaterThanOrEqual(2);
    expect(store.engines.map((e) => e.kind)).toEqual(['Xray', 'V2Ray', 'Mihomo', 'CustomBinary']);

    // 1. Import 2-hop active residential ISP node from Clash Verge Rev
    const clash = store.clients.find((c) => c.clientKind === 'ClashVergeRev')!;
    const importOk = await useAppStore
      .getState()
      .importFromClient(clash.clientId, [clash.activeNodeName!]);
    expect(importOk).toBe(true);
    expect(useAppStore.getState().nodes[0].hopCount).toBe(2);

    // 2. Enable strict isolation
    await useAppStore.getState().enable();
    expect(useAppStore.getState().status?.phase).toBe('Active');
    expect(useAppStore.getState().status?.guardState).toBe('Confirmed');
    expect(useAppStore.getState().status?.captureState).toBe('TunReady');

    // 3. Hot-switch engine Xray -> Mihomo without leaving Active phase
    useAppStore.getState().selectEngine('Mihomo');
    await useAppStore.getState().rotate();
    expect(useAppStore.getState().status?.phase).toBe('Active');
    expect(useAppStore.getState().status?.activeEngine).toBe('Mihomo');

    // 4. Live LAN policy update: accept LAN computer, reject public CIDR
    const currentLan = useAppStore.getState().status!.lanPolicy;
    const lanOk = await useAppStore.getState().updateLanPolicy({
      ...currentLan,
      customRules: [
        ...currentLan.customRules,
        {
          id: 'test-lan-pc',
          label: '测试局域网电脑',
          targetCidr: '192.168.1.123',
          direction: 'Bidirectional',
          proto: 'Tcp',
          ports: { kind: 'ports', ports: [22, 3389, 8080] },
          enabled: true,
        },
      ],
    });
    expect(lanOk).toBe(true);
    expect(
      useAppStore
        .getState()
        .status?.lanPolicy.customRules.some((r) => r.targetCidr === '192.168.1.123/32'),
    ).toBe(true);

    const lanBad = await useAppStore.getState().updateLanPolicy({
      ...useAppStore.getState().status!.lanPolicy,
      customRules: [
        {
          id: 'bad-public',
          label: 'Public Leak',
          targetCidr: '8.8.8.8/32',
          direction: 'Outbound',
          proto: 'Tcp',
          ports: { kind: 'any' },
          enabled: true,
        },
      ],
    });
    expect(lanBad).toBe(false);
    expect(useAppStore.getState().error).toContain('安全拒绝');

    // 5. Disable isolation cleanly
    await useAppStore.getState().disable();
    expect(useAppStore.getState().status?.phase).toBe('Normal');
    expect(useAppStore.getState().status?.guardState).toBe('Inactive');
  });

  it('tracks live connections, honors pause, and closes single & all sessions', async () => {
    await useAppStore.getState().enable();
    const initial = useAppStore.getState().connections;
    expect(initial.activeCount).toBeGreaterThan(0);
    expect(initial.blockedCount).toBeGreaterThan(0);

    // Pause stops refresh mutations
    useAppStore.getState().setConnectionsPaused(true);
    const bytesBefore = useAppStore.getState().connections.connections[0].downloadBytes;
    await useAppStore.getState().refreshConnections();
    expect(useAppStore.getState().connections.connections[0].downloadBytes).toBe(bytesBefore);

    // Close one active connection
    const firstActive = useAppStore
      .getState()
      .connections.connections.find((c) => c.state === 'Active')!;
    await useAppStore.getState().closeConnection(firstActive.id);
    expect(useAppStore.getState().connections.activeCount).toBe(initial.activeCount - 1);

    // Close all remaining active connections
    await useAppStore.getState().closeAllConnections();
    expect(useAppStore.getState().connections.activeCount).toBe(0);
    expect(useAppStore.getState().connections.totalDownloadBps).toBe(0);
  });

  it('renders all shell components and 6 views with valid Sankey SVG and zero inline styles (strict CSP)', async () => {
    await useAppStore.getState().enable();
    await useAppStore.getState().runDiagnostics();
    const s = useAppStore.getState();
    expect(s.diagnostics).not.toBeNull();
    expect(s.diagnostics!.score.total).toBeGreaterThanOrEqual(85);
    expect(s.ipHistory.length).toBeGreaterThan(0);

    const noop = async () => {};
    const noopBool = async () => true;

    const views: [string, string][] = [
      [
        'sidebar',
        renderToStaticMarkup(
          <Sidebar
            activeTab="overview"
            onSelectTab={() => {}}
            status={s.status}
            activeNode={s.nodes[0]}
            activeConnectionsCount={s.connections.activeCount}
            blockedCount={s.connections.blockedCount}
            isMock
          />,
        ),
      ],
      [
        'topbar',
        renderToStaticMarkup(
          <Topbar
            activeTab="overview"
            status={s.status}
            totalDownloadBps={s.connections.totalDownloadBps}
            totalUploadBps={s.connections.totalUploadBps}
            blockedAlerts={s.connections.blockedCount}
            busy={false}
            dark={false}
            onToggleDark={() => {}}
            onQuickSearch={() => {}}
            onOpenAlerts={() => {}}
            onSelectMode={() => {}}
          />,
        ),
      ],
      [
        'overview',
        renderToStaticMarkup(
          <OverviewView
            status={s.status}
            activeNode={s.nodes[0]}
            clients={s.clients}
            connections={s.connections}
            diagnostics={s.diagnostics}
            diagnosticsBusy={false}
            ipHistory={s.ipHistory}
            deviceFp={s.deviceFp}
            hideIp={false}
            restoreExternalTun
            busy={false}
            transitionProgress={{
              action: 'enabling',
              step: 3,
              totalSteps: 5,
              stageLabel: '正在锁定 WFP 内核防火墙...',
              detail: '封堵物理网卡直连与 IPv6',
              steps: ['校验节点', '授权预编译', '锁定防火墙', '挂载隧道', '确认连通'],
            }}
            alignedSession={{ timezone: 'America/Los_Angeles', language: 'en-US' }}
            onToggleHideIp={() => {}}
            onRunDiagnostics={noop}
            onClearHistory={noop}
            onToggleRestoreExternalTun={() => {}}
            onRefreshClients={noop}
            onImportFromClient={noopBool}
            onEnable={noop}
            onRotate={noop}
            onDisable={noop}
            onNavigate={() => {}}
          />,
        ),
      ],
      [
        'overview-masked-ip',
        renderToStaticMarkup(
          <OverviewView
            status={s.status}
            activeNode={s.nodes[0]}
            clients={s.clients}
            connections={s.connections}
            diagnostics={s.diagnostics}
            diagnosticsBusy={false}
            ipHistory={s.ipHistory}
            deviceFp={s.deviceFp}
            hideIp
            restoreExternalTun
            busy={false}
            transitionProgress={{
              action: 'enabling',
              step: 3,
              totalSteps: 5,
              stageLabel: '正在锁定 WFP 内核防火墙...',
              detail: '封堵物理网卡直连与 IPv6',
              steps: ['校验节点', '授权预编译', '锁定防火墙', '挂载隧道', '确认连通'],
            }}
            alignedSession={{ timezone: 'America/Los_Angeles', language: 'en-US' }}
            onToggleHideIp={() => {}}
            onRunDiagnostics={noop}
            onClearHistory={noop}
            onToggleRestoreExternalTun={() => {}}
            onRefreshClients={noop}
            onImportFromClient={noopBool}
            onEnable={noop}
            onRotate={noop}
            onDisable={noop}
            onNavigate={() => {}}
          />,
        ),
      ],
      [
        'proxies',
        renderToStaticMarkup(
          <ProxiesView
            engines={s.engines}
            enginesDir="C:\\Program Files\\NetGuard\\engines"
            installingEngine={null}
            clients={s.clients}
            nodes={s.nodes}
            selectedEngine={s.selectedEngine}
            selectedNodeIds={s.selectedNodeIds}
            isActive
            busy={false}
            restoreExternalTun
            onToggleRestoreExternalTun={() => {}}
            onRefreshClients={noop}
            onRefreshEngines={noop}
            onOpenEnginesDir={noop}
            onDownloadEngine={async () => {}}
            onImportFromClient={noopBool}
            onSelectEngine={() => {}}
            onToggleNode={() => {}}
            onImportNodes={noopBool}
            onImportFromClipboard={noopBool}
            onApplyHotSwitch={noop}
          />,
        ),
      ],
      [
        'connections',
        renderToStaticMarkup(
          <ConnectionsView
            snapshot={s.connections}
            paused={false}
            focusSearchToken={0}
            onTogglePaused={() => {}}
            onCloseOne={noop}
            onCloseAll={noop}
          />,
        ),
      ],
      [
        'lan',
        renderToStaticMarkup(
          <LanPolicyCard
            lanPolicy={s.status!.lanPolicy}
            lanRemoteCidrs={s.status!.lanRemoteCidrs}
            remoteSessionWarnings={s.status!.remoteSessionWarnings}
            busy={false}
            onUpdate={noopBool}
          />,
        ),
      ],
      [
        'audit',
        renderToStaticMarkup(
          <AuditView status={s.status} busy={false} onEmergencyRestore={noop} />,
        ),
      ],
      ['logs', renderToStaticMarkup(<LogsView logs={s.logs} />)],
    ];

    for (const [name, html] of views) {
      expect(html.length, `${name} rendered empty`).toBeGreaterThan(200);
      // Production strict CSP forbids inline style="" attributes (`style-src 'self'`).
      expect(html, `${name} contains forbidden inline style`).not.toMatch(/\sstyle="/);
    }

    const overviewHtml = views.find(([n]) => n === 'overview')![1];
    expect(overviewHtml).toContain('综合评分 / 100');
    expect(overviewHtml).toContain('多出口分流一致性探测');
    expect(overviewHtml).toContain('Claude 支持地区');
    expect(overviewHtml).toContain('DNS 泄露检测');
    expect(overviewHtml).toContain('WebRTC / UDP 泄露检测');
    expect(overviewHtml).toContain('claude.ai');
    expect(overviewHtml).toContain('出口 IP 历史变动记录');

    const maskedHtml = views.find(([n]) => n === 'overview-masked-ip')![1];
    expect(maskedHtml).toContain('.*.*');
    expect(maskedHtml).not.toContain('198.51.100.56');

    const connHtml = views.find(([n]) => n === 'connections')![1];
    expect(connHtml).toContain('发起进程');
    expect(connHtml).toContain('命中隔离策略');
    expect(connHtml).toContain('出口通道');
    expect(connHtml).toContain('<svg');
    expect(connHtml).toContain('<path');
    expect(connHtml).toContain('Google Chrome Helper');
    expect(connHtml).toContain('US-LAX-Residential-01');

    const lanHtml = views.find(([n]) => n === 'lan')![1];
    expect(lanHtml).toContain('192.168.1.88/32');
    expect(lanHtml).toContain('强制阻断物理口 DNS');

    const auditHtml = views.find(([n]) => n === 'audit')![1];
    expect(auditHtml).toContain('平台实测保护能力矩阵');
    expect(auditHtml).toContain('执行应急恢复');
  });
});
