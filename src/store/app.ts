import { create } from 'zustand';
import { getBackend, isMockForced, isTauriRuntime } from '../lib/backend';
import { collectLocalDeviceFingerprint, probeLocalWebRtcCandidates } from '../lib/device';
import type {
  AuditLogEntry,
  ConnectionsSnapshot,
  DiscoveredClient,
  EngineInfo,
  EngineKind,
  HomeDiagnosticsReport,
  ImportRequest,
  IpHistoryEntry,
  IsolationTransitionProgress,
  LanPolicy,
  LocalDeviceFingerprint,
  NavTab,
  SanitizedNodeSummary,
  StatusSnapshot,
} from '../lib/types';

function initialTab(): NavTab {
  if (typeof window === 'undefined') return 'overview';
  const param = (new URLSearchParams(window.location.search).get('tab') ?? '').toLowerCase();
  const valid: NavTab[] = ['overview', 'proxies', 'connections', 'lan', 'audit', 'logs'];
  return valid.includes(param as NavTab) ? (param as NavTab) : 'overview';
}

function nowTimeStr(): string {
  const d = new Date();
  return [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((v) => String(v).padStart(2, '0'))
    .join(':');
}

const INITIAL_LOGS: AuditLogEntry[] = [
  {
    id: 'log-boot-1',
    timestamp: '20:58:12',
    level: 'info',
    source: 'guard-discovery',
    message: '扫描本机代理客户端：发现 Clash Verge Rev（TUN 运行中，2跳住宅节点可用）与 v2rayN。',
  },
  {
    id: 'log-boot-2',
    timestamp: '20:59:04',
    level: 'success',
    source: 'guard-engine',
    message: 'WAL 状态一致性校验完成，零特权沙箱引擎（Xray / V2Ray / Mihomo）校验就绪。',
  },
  {
    id: 'log-boot-3',
    timestamp: '21:00:18',
    level: 'warn',
    source: 'nft-watchdog',
    message: '已阻断 3 次物理网卡直连 DNS（53/853）与非代理 UDP 泄漏尝试，Fail-Closed 防护完整。',
  },
];

interface AppState {
  activeTab: NavTab;
  status: StatusSnapshot | null;
  engines: EngineInfo[];
  clients: DiscoveredClient[];
  nodes: SanitizedNodeSummary[];
  connections: ConnectionsSnapshot;
  connectionsPaused: boolean;
  diagnostics: HomeDiagnosticsReport | null;
  diagnosticsBusy: boolean;
  ipHistory: IpHistoryEntry[];
  deviceFp: LocalDeviceFingerprint;
  hideIp: boolean;
  logs: AuditLogEntry[];
  selectedEngine: EngineKind;
  selectedNodeIds: string[];
  restoreExternalTunOnDisable: boolean;
  enginesDir: string;
  daemonStarting: boolean;
  installingEngine: EngineKind | null;
  transitionProgress: IsolationTransitionProgress | null;
  alignedSession: { timezone: string; language: string } | null;
  busy: boolean;
  error: string | null;
  setActiveTab: (tab: NavTab) => void;
  setConnectionsPaused: (paused: boolean) => void;
  setHideIp: (hide: boolean) => void;
  boot: () => Promise<void>;
  startDaemon: () => Promise<void>;
  refreshEngines: () => Promise<void>;
  openEnginesDir: () => Promise<void>;
  downloadEngine: (engine: EngineKind) => Promise<void>;
  runDiagnostics: () => Promise<void>;
  clearIpHistory: () => Promise<void>;
  launchAlignedBrowser: () => Promise<void>;
  launchAlignedTerminal: () => Promise<void>;
  clearAlignedSession: () => void;
  refreshConnections: () => Promise<void>;
  closeConnection: (id: string) => Promise<void>;
  closeAllConnections: () => Promise<void>;
  refreshClients: () => Promise<void>;
  importFromClient: (clientId: string, nodeNames: string[]) => Promise<boolean>;
  setRestoreExternalTun: (value: boolean) => void;
  selectEngine: (engine: EngineKind) => void;
  toggleNode: (id: string) => void;
  importNodes: (request: ImportRequest) => Promise<boolean>;
  importFromClipboard: (sourceFormat: ImportRequest['sourceFormat']) => Promise<boolean>;
  updateLanPolicy: (lanPolicy: LanPolicy) => Promise<boolean>;
  enable: () => Promise<void>;
  rotate: () => Promise<void>;
  disable: () => Promise<void>;
  emergencyRestore: () => Promise<void>;
}

const EMPTY_CONNECTIONS: ConnectionsSnapshot = {
  totalDownloadBps: 0,
  totalUploadBps: 0,
  activeCount: 0,
  closedCount: 0,
  blockedCount: 0,
  connections: [],
};

let unsubscribeStatusListener: (() => void) | null = null;

function isMacHost(osBrowser?: string, platform?: string): boolean {
  if (platform === 'macos') return true;
  if (osBrowser && osBrowser.startsWith('macOS')) return true;
  if (typeof navigator !== 'undefined' && (navigator.userAgent || '').includes('Mac')) {
    return true;
  }
  return false;
}

function buildEnableSteps(isMac: boolean): string[] {
  return [
    '校验节点与引擎',
    '授权并预编译规则',
    isMac ? '锁定 PF 内核防火墙' : '锁定内核防火墙',
    isMac ? '挂载 utun 隧道与路由' : '挂载 TUN 隧道与路由',
    '确认隧道连通就绪',
  ];
}

const ROTATE_STEPS = [
  '扩展新旧节点并集规则',
  '无感热切沙箱核心并探测',
  '原子收紧防火墙策略',
];

const DISABLE_STEPS = [
  '停止核心并清理隧道路由',
  '恢复系统 DNS 解析策略',
  '解除内核防火墙恢复直连',
];

function deriveAlignedLang(countryCode?: string | null): string {
  const cc = (countryCode ?? 'US').trim().toUpperCase();
  if (cc === 'JP') return 'ja-JP';
  if (cc === 'KR') return 'ko-KR';
  if (cc === 'DE' || cc === 'AT' || cc === 'CH') return 'de-DE';
  if (cc === 'FR') return 'fr-FR';
  if (cc === 'TW' || cc === 'HK') return 'zh-TW';
  return 'en-US';
}

function formatError(err: unknown, fallback: string): string {
  if (typeof err === 'string' && err.trim().length > 0) {
    return err.trim();
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  return fallback;
}

export const useAppStore = create<AppState>((set, get) => {
  const pushLog = (level: AuditLogEntry['level'], source: string, message: string) => {
    const entry: AuditLogEntry = {
      id: `log-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      timestamp: nowTimeStr(),
      level,
      source,
      message,
    };
    set((state) => ({ logs: [entry, ...state.logs].slice(0, 120) }));
  };

  return {
    activeTab: initialTab(),
    status: null,
    engines: [],
    clients: [],
    nodes: [],
    connections: EMPTY_CONNECTIONS,
    connectionsPaused: false,
    diagnostics: null,
    diagnosticsBusy: false,
    ipHistory: [],
    deviceFp: collectLocalDeviceFingerprint(),
    hideIp: false,
    logs: !isTauriRuntime() || isMockForced() ? INITIAL_LOGS : [],
    selectedEngine: 'Mihomo',
    selectedNodeIds: [],
    restoreExternalTunOnDisable: true,
    enginesDir: '',
    daemonStarting: false,
    installingEngine: null,
    transitionProgress: null,
    alignedSession: null,
    busy: false,
    error: null,

    setActiveTab(tab) {
      set({ activeTab: tab });
    },

    setConnectionsPaused(paused) {
      set({ connectionsPaused: paused });
    },

    setHideIp(hide) {
      set({ hideIp: hide });
    },

    async boot() {
      const backend = getBackend();
      const localFp = collectLocalDeviceFingerprint();
      set({ deviceFp: localFp });

      const enginesDirPromise = backend.getEnginesDir().catch(() => '');

      const loadConnectedState = async () => {
        const [status, engines, clients, nodes, connections, ipHistory, enginesDir] =
          await Promise.all([
            backend.getStatus(),
            backend.listEngines(),
            backend.discoverClients(),
            backend.listNodes(),
            backend.getConnections(),
            backend.getIpHistory(),
            enginesDirPromise,
          ]);
        // 未处于隔离态时，若已安装 Mihomo 核心则默认优先选用（原生 gVisor TUN + 0ms Fake-IP）；隔离态下保持显示当前运行核心。
        const mihomoInstalled = engines.find(
          (e) => e.kind === 'Mihomo' && e.available,
        );
        const currentInstalled = engines.find(
          (e) => e.kind === status.activeEngine && e.available,
        );
        const firstInstalled = engines.find(
          (e) => e.available && e.kind !== 'CustomBinary',
        );
        const preferredEngine =
          status.phase !== 'Normal'
            ? (currentInstalled?.kind ?? mihomoInstalled?.kind ?? firstInstalled?.kind ?? status.activeEngine)
            : (mihomoInstalled?.kind ?? currentInstalled?.kind ?? firstInstalled?.kind ?? status.activeEngine);
        set({
          status,
          engines,
          clients,
          nodes,
          connections,
          ipHistory,
          enginesDir,
          selectedEngine: preferredEngine,
          selectedNodeIds: nodes.length > 0 ? nodes.slice(0, 8).map((n) => n.id) : [],
          error: null,
          daemonStarting: false,
        });
        if (unsubscribeStatusListener) {
          unsubscribeStatusListener();
          unsubscribeStatusListener = null;
        }
        unsubscribeStatusListener = backend.subscribeStatus((next) => set({ status: next }));
        await get().runDiagnostics();
      };

      let attemptedEnsure = false;
      try {
        // 真实 Tauri 环境下优先核验后台守护进程在线且版本一致（若残留旧版守护进程则自动平滑升级替换）。
        if (isTauriRuntime() && !isMockForced()) {
          attemptedEnsure = true;
          set({ daemonStarting: true, error: null });
          const msg = await backend.ensureDaemon();
          if (msg.includes('升级') || msg.includes('成功')) {
            pushLog('success', 'guard-daemon', msg);
          }
        }
        await loadConnectedState();
      } catch (firstErr) {
        if (isTauriRuntime() && !isMockForced() && !attemptedEnsure) {
          set({ daemonStarting: true, error: null });
          try {
            const msg = await backend.ensureDaemon();
            pushLog('success', 'guard-daemon', msg);
            await loadConnectedState();
            return;
          } catch (startErr) {
            const enginesDir = await enginesDirPromise;
            set({
              daemonStarting: false,
              enginesDir,
              error: formatError(startErr, formatError(firstErr, '无法读取守护进程状态')),
            });
            void get().runDiagnostics();
            return;
          }
        }
        const enginesDir = await enginesDirPromise;
        set({
          daemonStarting: false,
          enginesDir,
          error: formatError(firstErr, '无法读取守护进程状态'),
        });
        void get().runDiagnostics();
      }
    },

    async startDaemon() {
      const backend = getBackend();
      set({ daemonStarting: true, error: null });
      try {
        const msg = await backend.ensureDaemon();
        pushLog('success', 'guard-daemon', msg);
        set({ daemonStarting: false });
        await get().boot();
      } catch (err) {
        set({
          daemonStarting: false,
          error: formatError(err, '启动特权守护进程失败，请确认已完成系统管理员授权'),
        });
      }
    },

    async refreshEngines() {
      try {
        const [engines, enginesDir] = await Promise.all([
          getBackend().listEngines(),
          getBackend().getEnginesDir().catch(() => get().enginesDir),
        ]);
        set({ engines, enginesDir, error: null });
        const readyCount = engines.filter(
          (e) => e.available && e.kind !== 'CustomBinary',
        ).length;
        pushLog('info', 'guard-drivers', `重新扫描代理核心完成：检测到 ${readyCount} 个可用托管核心。`);
      } catch (err) {
        set({ error: formatError(err, '刷新代理引擎列表失败') });
      }
    },

    async openEnginesDir() {
      try {
        const dir = await getBackend().openEnginesDir();
        set({ enginesDir: dir });
        pushLog('info', 'guard-drivers', `已打开代理核心目录：${dir}`);
      } catch (err) {
        set({ error: formatError(err, '无法打开代理核心目录') });
      }
    },

    async downloadEngine(engine) {
      set({ installingEngine: engine, error: null });
      pushLog('info', 'guard-drivers', `正在从官方 GitHub Release 下载 ${engine} 代理核心...`);
      try {
        const engines = await getBackend().downloadEngine(engine);
        const installed = engines.find((e) => e.kind === engine && e.available);
        set({
          engines,
          installingEngine: null,
          selectedEngine: installed ? engine : get().selectedEngine,
        });
        pushLog(
          'success',
          'guard-drivers',
          `${engine} 官方核心安装就绪（${installed?.version ?? '已识别'}）。`,
        );
      } catch (err) {
        const msg = formatError(err, `下载 ${engine} 核心失败`);
        set({ installingEngine: null, error: msg });
        pushLog('error', 'guard-drivers', msg);
      }
    },

    async runDiagnostics() {
      set({ diagnosticsBusy: true });
      try {
        const backend = getBackend();
        const fp = collectLocalDeviceFingerprint();
        const aligned = get().alignedSession;
        const effectiveTz = aligned?.timezone ?? fp.timezone;
        const effectiveLang = aligned?.language ?? fp.language;
        const [report, rtcIps] = await Promise.all([
          backend.runDiagnostics(effectiveTz, effectiveLang),
          probeLocalWebRtcCandidates(),
        ]);
        const ipHistory = await backend.getIpHistory();
        set({
          diagnostics: report,
          ipHistory,
          deviceFp: { ...fp, webrtcCandidateIps: rtcIps },
          diagnosticsBusy: false,
        });
        pushLog(
          report.score.total >= 75 ? 'success' : 'warn',
          'guard-probe',
          `环境综合体检完成：${report.score.total} 分（${report.score.grade}），出口 ${report.ipAttributes.ip ?? '未知'}。`,
        );
      } catch (err) {
        set({ diagnosticsBusy: false });
        pushLog('error', 'guard-probe', formatError(err, '环境综合体检失败'));
      }
    },

    async launchAlignedBrowser() {
      const diag = get().diagnostics;
      const targetTz = diag?.ipAttributes.timezone ?? 'America/Los_Angeles';
      const targetCc = diag?.ipAttributes.countryCode ?? 'US';
      const targetLang = deriveAlignedLang(targetCc);
      try {
        const msg = await getBackend().launchAlignedBrowser(targetTz, targetCc);
        set({ alignedSession: { timezone: targetTz, language: targetLang }, error: null });
        pushLog('success', 'guard-env', msg);
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '启动防关联隔离浏览器失败');
        set({ error: msg });
        pushLog('error', 'guard-env', msg);
      }
    },

    async launchAlignedTerminal() {
      const diag = get().diagnostics;
      const targetTz = diag?.ipAttributes.timezone ?? 'America/Los_Angeles';
      const targetCc = diag?.ipAttributes.countryCode ?? 'US';
      const targetLang = deriveAlignedLang(targetCc);
      try {
        const msg = await getBackend().launchAlignedTerminal(targetTz, targetCc);
        set({ alignedSession: { timezone: targetTz, language: targetLang }, error: null });
        pushLog('success', 'guard-env', msg);
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '启动防关联终端失败');
        set({ error: msg });
        pushLog('error', 'guard-env', msg);
      }
    },

    clearAlignedSession() {
      set({ alignedSession: null });
      void get().runDiagnostics();
    },

    async clearIpHistory() {
      try {
        await getBackend().clearIpHistory();
        set({ ipHistory: [] });
        pushLog('info', 'guard-probe', '已清除本地出口 IP 历史记录。');
      } catch (err) {
        set({ error: formatError(err, '清除 IP 历史失败') });
      }
    },

    async refreshConnections() {
      if (get().connectionsPaused) return;
      try {
        const connections = await getBackend().getConnections();
        set({ connections });
      } catch {
        // Keep last good snapshot without flashing disruptive banner during background poll.
      }
    },

    async closeConnection(id) {
      try {
        const connections = await getBackend().closeConnection(id);
        set({ connections });
        pushLog('info', 'guard-tun', `已手动断开连接会话 ${id}。`);
      } catch (err) {
        set({ error: formatError(err, '断开连接失败') });
      }
    },

    async closeAllConnections() {
      try {
        const connections = await getBackend().closeAllConnections();
        set({ connections });
        pushLog('warn', 'guard-tun', '已断开全部活跃 TUN 连接会话。');
      } catch (err) {
        set({ error: formatError(err, '全部断开失败') });
      }
    },

    async refreshClients() {
      try {
        const clients = await getBackend().discoverClients();
        set({ clients, error: null });
        pushLog('info', 'guard-discovery', `重新扫描完成，发现 ${clients.length} 个本机代理软件。`);
      } catch (err) {
        set({ error: formatError(err, '扫描本机代理软件失败') });
      }
    },

    async importFromClient(clientId, nodeNames) {
      set({ busy: true, error: null });
      try {
        const restore = get().restoreExternalTunOnDisable;
        const nodes = await getBackend().importFromClient(clientId, nodeNames, restore);
        const newlySelected = nodes
          .filter((n) => nodeNames.includes(n.name))
          .map((n) => n.id)
          .slice(0, 8);
        set({
          nodes,
          selectedNodeIds:
            newlySelected.length > 0 ? newlySelected : nodes.slice(0, 1).map((n) => n.id),
          busy: false,
        });
        pushLog(
          'success',
          'guard-discovery',
          `已从本机代理软件导入 ${nodeNames.length} 个节点（零泄漏交接已就绪）。`,
        );
        return true;
      } catch (err) {
        set({ busy: false, error: formatError(err, '从本机软件导入节点失败') });
        return false;
      }
    },

    setRestoreExternalTun(value) {
      set({ restoreExternalTunOnDisable: value });
    },

    selectEngine(engine) {
      set({ selectedEngine: engine });
    },

    toggleNode(id) {
      const current = get().selectedNodeIds;
      const exists = current.includes(id);
      const next = exists ? current.filter((item) => item !== id) : [...current, id].slice(0, 8);
      set({ selectedNodeIds: next });
    },

    async importNodes(request) {
      set({ busy: true, error: null });
      try {
        const nodes = await getBackend().importNodes(request);
        const selected = get().selectedNodeIds;
        set({
          nodes,
          selectedNodeIds: selected.length > 0 ? selected : nodes.length > 0 ? [nodes[0].id] : [],
          busy: false,
        });
        pushLog('success', 'guard-policy', `成功导入配置（格式：${request.sourceFormat}）。`);
        return true;
      } catch (err) {
        set({ busy: false, error: formatError(err, '导入节点失败') });
        return false;
      }
    },

    async importFromClipboard(sourceFormat) {
      set({ busy: true, error: null });
      try {
        const nodes = await getBackend().importFromClipboard(sourceFormat);
        const selected = get().selectedNodeIds;
        set({
          nodes,
          selectedNodeIds: selected.length > 0 ? selected : nodes.length > 0 ? [nodes[0].id] : [],
          busy: false,
        });
        pushLog(
          'success',
          'guard-policy',
          '已由原生后端直接从系统剪贴板导入节点（零前端明文驻留）。',
        );
        return true;
      } catch (err) {
        set({ busy: false, error: formatError(err, '从剪贴板导入节点失败') });
        return false;
      }
    },

    async updateLanPolicy(lanPolicy) {
      const version = get().status?.policyVersion ?? 0;
      set({ busy: true, error: null });
      try {
        const status = await getBackend().updateLanPolicy(version, lanPolicy);
        set({ status, busy: false });
        pushLog(
          'success',
          'guard-firewall',
          `局域网策略已更新（模式：${lanPolicy.mode}，规则数：${lanPolicy.customRules.length}）。`,
        );
        return true;
      } catch (err) {
        const msg = formatError(err, '更新局域网策略失败');
        set({ busy: false, error: msg });
        pushLog('error', 'guard-firewall', msg);
        return false;
      }
    },

    async enable() {
      const backend = getBackend();
      const isMac = isMacHost(get().deviceFp.osBrowser, get().status?.capabilities.platform);
      const enableSteps = buildEnableSteps(isMac);
      const fwLabel = isMac ? 'PF' : 'WFP';
      const tunLabel = isMac ? 'utun' : 'ng0';
      set({
        busy: true,
        error: null,
        transitionProgress: {
          action: 'enabling',
          step: 1,
          totalSteps: 5,
          stageLabel: '正在校验主备节点与沙箱核心...',
          detail: '自动匹配已就绪代理引擎并校验物理首跳路由配置',
          steps: enableSteps,
        },
      });

      let pollTimer: number | undefined;
      try {
        let { selectedEngine, selectedNodeIds, engines, clients } = get();

        // 若当前选中的引擎尚未安装，优先回退到已安装的 Mihomo 或首个可用托管引擎。
        const chosenInfo = engines.find((e) => e.kind === selectedEngine);
        if (chosenInfo && !chosenInfo.available) {
          const fallback =
            engines.find((e) => e.kind === 'Mihomo' && e.available) ??
            engines.find((e) => e.available && e.kind !== 'CustomBinary');
          if (fallback) {
            selectedEngine = fallback.kind;
            set({ selectedEngine });
          }
        }

        // 零配置开箱即用：若尚未手动选择节点，自动从首个已扫描到的本机代理软件（如运行中的 FlClash / Clash Verge / v2rayN）导入主备节点池！
        if (selectedNodeIds.length === 0) {
          const bestClient = clients.find((c) => c.nodes.some((n) => n.supported));
          if (bestClient) {
            const active = bestClient.nodes.find((n) => n.isActive && n.supported);
            const orderedNames = [
              ...(active ? [active.name] : []),
              ...bestClient.nodes
                .filter((n) => n.supported && n.name !== active?.name)
                .map((n) => n.name),
            ].slice(0, 8);
            if (orderedNames.length > 0) {
              const imported = await backend.importFromClient(
                bestClient.clientId,
                orderedNames,
                get().restoreExternalTunOnDisable,
              );
              selectedNodeIds = imported
                .filter((n) => orderedNames.includes(n.name))
                .map((n) => n.id)
                .slice(0, 8);
              if (selectedNodeIds.length === 0 && imported.length > 0) {
                selectedNodeIds = [imported[0].id];
              }
              set({ nodes: imported, selectedNodeIds });
              pushLog(
                'info',
                'guard-discovery',
                `已自动从 ${bestClient.displayName} 同步 ${selectedNodeIds.length} 个主备节点。`,
              );
            }
          }
        }

        set({
          transitionProgress: {
            action: 'enabling',
            step: 2,
            totalSteps: 5,
            stageLabel: '等待管理员授权并预编译内核策略...',
            detail: isMac
              ? '如弹出系统管理员 / Touch ID 授权提示，请确认授权以继续执行'
              : '如弹出系统 UAC 授权提示，请点击「是」继续执行',
            steps: enableSteps,
          },
        });

        if (typeof window !== 'undefined') {
          const startedAt = Date.now();
          pollTimer = window.setInterval(() => {
            void backend
              .getStatus()
              .then((live) => {
                const cur = get().transitionProgress;
                if (!cur || cur.action !== 'enabling') return;
                if (live.phase === 'Prepared' && cur.step < 3) {
                  set({
                    status: live,
                    transitionProgress: {
                      ...cur,
                      step: 3,
                      stageLabel: `正在锁定 ${fwLabel} 内核防火墙...`,
                      detail: '优先封堵物理网卡直连与 IPv6，确保零空窗防泄漏',
                    },
                  });
                } else if (
                  (live.phase === 'Armed' || live.phase === 'Activating') &&
                  cur.step < 4
                ) {
                  set({
                    status: live,
                    transitionProgress: {
                      ...cur,
                      step: 4,
                      stageLabel: `正在拉起 ${selectedEngine} 并挂载 ${tunLabel} 虚拟网卡...`,
                      detail: '注入 /2 全局压制路由、隧道 DNS 并探测远端节点连通性',
                    },
                  });
                } else if (Date.now() - startedAt > 1400 && cur.step === 2) {
                  set({
                    transitionProgress: {
                      ...cur,
                      step: 3,
                      stageLabel: `正在锁定 ${fwLabel} 防火墙并初始化隧道...`,
                      detail: `内核过滤规则提交中，正在准备虚拟网卡 ${tunLabel}`,
                    },
                  });
                } else if (Date.now() - startedAt > 2800 && cur.step === 3) {
                  set({
                    transitionProgress: {
                      ...cur,
                      step: 4,
                      stageLabel: `正在建立 ${selectedEngine} 加密隧道并验证连通...`,
                      detail: '正在握手远端代理节点并配置全局隧道 DNS 收口',
                    },
                  });
                }
              })
              .catch(() => {});
          }, 300);
        }

        const status = await backend.enableIsolation(selectedEngine, selectedNodeIds);
        set({
          transitionProgress: {
            action: 'enabling',
            step: 5,
            totalSteps: 5,
            stageLabel: '严格隔离已就绪，正在同步实时连接...',
            detail: '即将自动执行三路出口收敛与纯净度综合体检',
            steps: enableSteps,
          },
        });
        const connections = await backend.getConnections();
        const warnMsg = status.errorCode ? (status.message ?? null) : null;
        set({
          status,
          connections,
          busy: false,
          transitionProgress: null,
          error: warnMsg,
        });
        pushLog(
          warnMsg ? 'warn' : 'success',
          'guard-engine',
          warnMsg ?? `严格隔离已激活（引擎：${selectedEngine}，先锁墙后接管 ${tunLabel}）。`,
        );
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '启动隔离失败');
        const latestStatus = await backend.getStatus().catch(() => get().status);
        set({
          status: latestStatus,
          busy: false,
          transitionProgress: null,
          error: msg,
        });
        pushLog('error', 'guard-engine', msg);
      } finally {
        if (pollTimer !== undefined && typeof window !== 'undefined') {
          window.clearInterval(pollTimer);
        }
      }
    },

    async rotate() {
      const { selectedEngine, selectedNodeIds } = get();
      set({
        busy: true,
        error: null,
        transitionProgress: {
          action: 'rotating',
          step: 2,
          totalSteps: 3,
          stageLabel: `正在无感热切至 ${selectedEngine}...`,
          detail: '内核防火墙全程保持锁闭，正在验证新节点连通性并原子切换',
          steps: ROTATE_STEPS,
        },
      });
      try {
        const status = await getBackend().rotateOrSwitch(selectedEngine, selectedNodeIds);
        const connections = await getBackend().getConnections();
        set({ status, connections, busy: false, transitionProgress: null });
        pushLog('success', 'guard-engine', `隔离态零断流热切至 ${selectedEngine} 完成。`);
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '热切换失败');
        set({ busy: false, transitionProgress: null, error: msg });
        pushLog('error', 'guard-engine', msg);
      }
    },

    async disable() {
      set({
        busy: true,
        error: null,
        transitionProgress: {
          action: 'disabling',
          step: 2,
          totalSteps: 3,
          stageLabel: '正在安全退出严格隔离并恢复网络...',
          detail: '依次停止代理核心、清理专属路由、还原 DNS 后解除内核防火墙',
          steps: DISABLE_STEPS,
        },
      });
      try {
        const status = await getBackend().disableIsolation();
        set({ status, busy: false, transitionProgress: null, alignedSession: null });
        pushLog('info', 'guard-engine', '已退出严格隔离并恢复正常网络模式。');
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '恢复正常网络失败');
        set({ busy: false, transitionProgress: null, error: msg });
        pushLog('error', 'guard-engine', msg);
      }
    },

    async emergencyRestore() {
      set({ busy: true, error: null });
      try {
        const status = await getBackend().emergencyRestore();
        set({ status, busy: false });
        pushLog('warn', 'guard-engine', '已执行应急恢复：内核规则、路由与 DNS 全部回退。');
        void get().runDiagnostics();
      } catch (err) {
        const msg = formatError(err, '应急恢复失败');
        set({ busy: false, error: msg });
        pushLog('error', 'guard-engine', msg);
      }
    },
  };
});
