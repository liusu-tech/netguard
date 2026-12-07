import type { Backend } from './backend';
import type {
  ConnectionsSnapshot,
  DiscoveredClient,
  EngineInfo,
  EngineKind,
  HomeDiagnosticsReport,
  ImportRequest,
  IpHistoryEntry,
  LanPolicy,
  LiveConnection,
  Phase,
  RemoteSessionWarning,
  SanitizedNodeSummary,
  StatusSnapshot,
} from './types';

const DEFAULT_ENGINES: EngineInfo[] = [
  {
    kind: 'Xray',
    tier: 'Level1Managed',
    binaryPath: '/usr/bin/xray',
    version: 'Xray 25.8.3 (MPL-2.0)',
    available: true,
    captureMode: 'UnifiedTunSocks5',
    sha256Prefix: 'bd86732f9a10',
  },
  {
    kind: 'V2Ray',
    tier: 'Level1Managed',
    binaryPath: '/usr/bin/v2ray',
    version: 'V2Ray 5.37.0 (MIT)',
    available: true,
    captureMode: 'UnifiedTunSocks5',
    sha256Prefix: '71c20e4a891d',
  },
  {
    kind: 'Mihomo',
    tier: 'Level1Managed',
    binaryPath: '/usr/bin/verge-mihomo',
    version: 'Mihomo v1.19.33 (外置独立进程)',
    available: true,
    captureMode: 'UnifiedTunSocks5',
    sha256Prefix: '9a05d14c33e1',
  },
  {
    kind: 'CustomBinary',
    tier: 'Level2CustomSandbox',
    binaryPath: '/usr/local/lib/netguard/custom',
    version: '任意代理二进制 + 原生配置沙箱',
    available: true,
    captureMode: 'UnifiedTunSocks5',
  },
];

const DEFAULT_CLIENTS: DiscoveredClient[] = [
  {
    clientId: 'ClashVergeRev:/home/user/.local/share/clash-verge/clash-verge.yaml',
    clientKind: 'ClashVergeRev',
    displayName: 'Clash Verge Rev',
    configPath: '~/.local/share/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml',
    localSocksPort: 7897,
    tunCurrentlyEnabled: true,
    canAutoHandover: true,
    activeNodeName: 'US-LAX-Residential-01',
    nodes: [
      {
        index: 1,
        name: 'US-LAX-Residential-01',
        protocol: 'vless',
        isActive: true,
        latencyMs: 175,
        hopCount: 2,
        supported: true,
      },
      {
        index: 2,
        name: '[vless]日本东京-低延迟中转',
        protocol: 'vless',
        isActive: false,
        latencyMs: 62,
        hopCount: 1,
        supported: true,
      },
      {
        index: 3,
        name: '[trojan]新加坡-备用出口',
        protocol: 'trojan',
        isActive: false,
        latencyMs: 89,
        hopCount: 1,
        supported: true,
      },
    ],
  },
  {
    clientId: 'V2RayN:/home/user/.local/share/v2rayN/binConfigs/config.json',
    clientKind: 'V2RayN',
    displayName: 'v2rayN',
    configPath: '~/.local/share/v2rayN/binConfigs/config.json',
    localSocksPort: 10808,
    tunCurrentlyEnabled: false,
    canAutoHandover: false,
    activeNodeName: 'Xray-Tokyo-Reality',
    nodes: [
      {
        index: 1,
        name: 'Xray-Tokyo-Reality',
        protocol: 'vless',
        isActive: true,
        latencyMs: 74,
        hopCount: 1,
        supported: true,
      },
    ],
  },
];

const DEFAULT_NODES: SanitizedNodeSummary[] = [
  {
    id: 'node-la-res-56',
    name: 'US-LAX-Residential-01',
    protocol: 'vless',
    transport: 'tcp',
    pinnedIp: '198.51.100.56',
    port: 8443,
    sni: 'us-res-la56.example.net',
    tlsVerified: true,
    hopCount: 2,
    chainEntryIp: '203.0.113.10',
    chainEntryName: '日本东京-低延迟中转',
  },
  {
    id: 'node-tokyo-01',
    name: 'Tokyo-01 · VLESS Reality',
    protocol: 'vless',
    transport: 'tcp',
    pinnedIp: '203.0.113.10',
    port: 443,
    sni: 'edge-jp.example.net',
    tlsVerified: true,
    hopCount: 1,
  },
];

function createInitialConnections(primaryNode: string, backupNode: string): LiveConnection[] {
  const now = Math.floor(Date.now() / 1000);
  const items: LiveConnection[] = [
    {
      id: 'c-1',
      host: 'rr3---sn-i3b7kn6s.googlevideo.com:443',
      process: 'Google Chrome Helper',
      pid: 4821,
      protocol: 'TCP',
      rule: '2跳住宅链式出口 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 3_774_873,
      uploadBps: 439_296,
      downloadBytes: 545_259_520,
      uploadBytes: 18_450_112,
      startedAtUnix: now - 204,
      durationSecs: 204,
    },
    {
      id: 'c-2',
      host: 'rr3---sn-i3b7kn6s.googlevideo.com:443',
      process: 'Google Chrome Helper',
      pid: 4821,
      protocol: 'TCP',
      rule: '2跳住宅链式出口 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 3_670_016,
      uploadBps: 252_928,
      downloadBytes: 66_374_860,
      uploadBytes: 4_812_900,
      startedAtUnix: now - 521,
      durationSecs: 521,
    },
    {
      id: 'c-3',
      host: 'chatgpt.com:443',
      process: 'Google Chrome Helper',
      pid: 4821,
      protocol: 'TCP',
      rule: '2跳住宅链式出口 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 3_145_728,
      uploadBps: 190_464,
      downloadBytes: 288_358_400,
      uploadBytes: 12_440_210,
      startedAtUnix: now - 508,
      durationSecs: 508,
    },
    {
      id: 'c-4',
      host: 'api.anthropic.com:443',
      process: 'claude',
      pid: 6104,
      protocol: 'TCP',
      rule: '2跳住宅链式出口 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 2_831_155,
      uploadBps: 315_392,
      downloadBytes: 458_227_712,
      uploadBytes: 34_109_200,
      startedAtUnix: now - 159,
      durationSecs: 159,
    },
    {
      id: 'c-5',
      host: 'api2.cursor.sh:443',
      process: 'Cursor Helper',
      pid: 5390,
      protocol: 'TCP',
      rule: 'TUN 强制代理 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 2_621_440,
      uploadBps: 248_832,
      downloadBytes: 649_068_544,
      uploadBytes: 29_102_000,
      startedAtUnix: now - 626,
      durationSecs: 626,
    },
    {
      id: 'c-6',
      host: 'github.com:443',
      process: 'git-remote-https',
      pid: 7022,
      protocol: 'TCP',
      rule: 'TUN 强制代理 (ng0)',
      outbound: backupNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 2_516_582,
      uploadBps: 248_832,
      downloadBytes: 262_144_000,
      uploadBytes: 19_200_120,
      startedAtUnix: now - 74,
      durationSecs: 74,
    },
    {
      id: 'c-7',
      host: 'registry-1.docker.io:443',
      process: 'dockerd',
      pid: 1412,
      protocol: 'TCP',
      rule: '容器桥接隔离 (docker0)',
      outbound: backupNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 2_204_800,
      uploadBps: 118_400,
      downloadBytes: 192_410_000,
      uploadBytes: 3_920_000,
      startedAtUnix: now - 312,
      durationSecs: 312,
    },
    {
      id: 'c-8',
      host: 'ap-gew4.spotify.com:443',
      process: 'Spotify',
      pid: 6789,
      protocol: 'TCP',
      rule: 'TUN 强制代理 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Active',
      downloadBps: 1_182_000,
      uploadBps: 64_512,
      downloadBytes: 84_934_656,
      uploadBytes: 2_310_400,
      startedAtUnix: now - 842,
      durationSecs: 842,
    },
    {
      id: 'c-9',
      host: '192.168.1.10:445',
      process: 'smbclient / NAS',
      pid: 3180,
      protocol: 'TCP',
      rule: 'LAN 白名单放行 (192.168.1.10)',
      outbound: 'LAN 直连 · 192.168.1.0/24',
      outboundKind: 'LanDirect',
      state: 'Active',
      downloadBps: 1_945_600,
      uploadBps: 210_944,
      downloadBytes: 142_606_336,
      uploadBytes: 24_811_520,
      startedAtUnix: now - 410,
      durationSecs: 410,
    },
    {
      id: 'c-10',
      host: '192.168.1.88:3389',
      process: 'xfreerdp / ssh',
      pid: 2944,
      protocol: 'TCP',
      rule: 'LAN 远程防锁死护栏',
      outbound: 'LAN 直连 · 192.168.1.0/24',
      outboundKind: 'LanDirect',
      state: 'Active',
      downloadBps: 428_000,
      uploadBps: 92_160,
      downloadBytes: 38_400_120,
      uploadBytes: 11_200_400,
      startedAtUnix: now - 1120,
      durationSecs: 1120,
    },
    {
      id: 'c-11',
      host: '1.1.1.1:53 (DoH/TCP)',
      process: 'systemd-resolved',
      pid: 892,
      protocol: 'DNS',
      rule: 'DNS 隧道接管 (127.77.0.1)',
      outbound: primaryNode,
      outboundKind: 'DnsTunnel',
      state: 'Active',
      downloadBps: 28_672,
      uploadBps: 14_336,
      downloadBytes: 1_842_000,
      uploadBytes: 912_400,
      startedAtUnix: now - 950,
      durationSecs: 950,
    },
    {
      id: 'c-12',
      host: '192.168.1.1:53 (UDP直连尝试)',
      process: 'telemetry-agent',
      pid: 7411,
      protocol: 'UDP',
      rule: 'Fail-Closed 阻断物理 DNS 泄漏',
      outbound: '内核阻断 (DROP)',
      outboundKind: 'Blocked',
      state: 'Blocked',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 0,
      uploadBytes: 2_840,
      startedAtUnix: now - 95,
      durationSecs: 95,
    },
    {
      id: 'c-13',
      host: '142.250.190.78:443 (QUIC/UDP)',
      process: 'Google Chrome Helper',
      pid: 4821,
      protocol: 'UDP',
      rule: 'Fail-Closed 阻断非代理直连',
      outbound: '内核阻断 (DROP)',
      outboundKind: 'Blocked',
      state: 'Blocked',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 0,
      uploadBytes: 14_920,
      startedAtUnix: now - 48,
      durationSecs: 48,
    },
    {
      id: 'c-14',
      host: '8.8.8.8:853 (DoT直连尝试)',
      process: 'unknown-container',
      pid: 8290,
      protocol: 'TCP',
      rule: 'Fail-Closed 阻断物理 DNS 泄漏',
      outbound: '内核阻断 (DROP)',
      outboundKind: 'Blocked',
      state: 'Blocked',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 0,
      uploadBytes: 1_920,
      startedAtUnix: now - 22,
      durationSecs: 22,
    },
    {
      id: 'c-15',
      host: 'objects.githubusercontent.com:443',
      process: 'git-remote-https',
      pid: 6811,
      protocol: 'TCP',
      rule: 'TUN 强制代理 (ng0)',
      outbound: backupNode,
      outboundKind: 'Proxied',
      state: 'Closed',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 42_180_000,
      uploadBytes: 890_000,
      startedAtUnix: now - 610,
      durationSecs: 42,
    },
    {
      id: 'c-16',
      host: 'ipinfo.io:443',
      process: 'curl',
      pid: 7102,
      protocol: 'TCP',
      rule: '2跳住宅链式出口 (ng0)',
      outbound: primaryNode,
      outboundKind: 'Proxied',
      state: 'Closed',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 18_420,
      uploadBytes: 1_240,
      startedAtUnix: now - 330,
      durationSecs: 2,
    },
    {
      id: 'c-17',
      host: 'crates.io:443',
      process: 'cargo',
      pid: 5901,
      protocol: 'TCP',
      rule: 'TUN 强制代理 (ng0)',
      outbound: backupNode,
      outboundKind: 'Proxied',
      state: 'Closed',
      downloadBps: 0,
      uploadBps: 0,
      downloadBytes: 18_944_000,
      uploadBytes: 620_000,
      startedAtUnix: now - 900,
      durationSecs: 19,
    },
  ];
  return items;
}

function summarizeConnections(connections: LiveConnection[]): ConnectionsSnapshot {
  let totalDownloadBps = 0;
  let totalUploadBps = 0;
  let activeCount = 0;
  let closedCount = 0;
  let blockedCount = 0;
  for (const c of connections) {
    if (c.state === 'Active') {
      activeCount += 1;
      totalDownloadBps += c.downloadBps;
      totalUploadBps += c.uploadBps;
    } else if (c.state === 'Closed') {
      closedCount += 1;
    } else {
      blockedCount += 1;
    }
  }
  return {
    totalDownloadBps,
    totalUploadBps,
    activeCount,
    closedCount,
    blockedCount,
    connections: structuredClone(connections),
  };
}

function parseQuery(): { phase: Phase; engine: EngineKind } {
  if (typeof window === 'undefined') {
    return { phase: 'Normal', engine: 'Xray' };
  }
  const params = new URLSearchParams(window.location.search);
  const phaseParam = (params.get('phase') ?? 'normal').toLowerCase();
  const engineParam = (params.get('engine') ?? 'xray').toLowerCase();

  const phaseMap: Record<string, Phase> = {
    normal: 'Normal',
    armed: 'Armed',
    active: 'Active',
    faulted: 'Faulted',
    disabling: 'Disabling',
  };
  const engineMap: Record<string, EngineKind> = {
    xray: 'Xray',
    v2ray: 'V2Ray',
    mihomo: 'Mihomo',
    singbox: 'SingBox',
    custom: 'CustomBinary',
  };

  return {
    phase: phaseMap[phaseParam] ?? 'Normal',
    engine: engineMap[engineParam] ?? 'Xray',
  };
}

function isPrivateIpv4Cidr(raw: string): string | null {
  const trimmed = raw.trim();
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(trimmed);
  if (!match) return null;
  const octets = [match[1], match[2], match[3], match[4]].map(Number);
  if (octets.some((o) => o < 0 || o > 255)) return null;
  const prefix = match[5] !== undefined ? Number(match[5]) : 32;
  if (prefix < 8 || prefix > 32) return null;
  const [a, b] = octets;
  const validPrivate =
    (a === 10 && prefix >= 8) ||
    (a === 172 && b >= 16 && b <= 31 && prefix >= 12) ||
    (a === 192 && b === 168 && prefix >= 16) ||
    (a === 169 && b === 254 && prefix >= 16);
  if (!validPrivate) return null;
  return `${octets.join('.')}/${prefix}`;
}

function evaluateMockSessions(lanPolicy: LanPolicy): RemoteSessionWarning[] {
  const active = [
    { peerIp: '192.168.1.42', localPort: 22 },
    { peerIp: '192.168.1.88', localPort: 3389 },
  ];
  return active.map((s) => {
    const byMode =
      lanPolicy.mode === 'AllowLocalSubnet' ||
      lanPolicy.inboundRemotePorts.includes(s.localPort);
    const byCustom = lanPolicy.customRules.some(
      (r) =>
        r.enabled &&
        (r.direction === 'InboundReply' || r.direction === 'Bidirectional') &&
        r.targetCidr.startsWith(`${s.peerIp}/`),
    );
    return { ...s, coveredByLanAllowlist: byMode || byCustom };
  });
}

const DEFAULT_LAN_POLICY: LanPolicy = {
  mode: 'AllowListedPeers',
  inboundRemotePorts: [22, 3389, 3390, 5900],
  customRules: [
    {
      id: 'rule-dev-pc',
      label: '办公室开发机 (Linux/Mac)',
      targetCidr: '192.168.1.88/32',
      direction: 'Bidirectional',
      proto: 'Tcp',
      ports: { kind: 'ports', ports: [22, 3389, 8080] },
      enabled: true,
    },
    {
      id: 'rule-nas',
      label: '局域网 NAS / 文件共享',
      targetCidr: '192.168.1.10/32',
      direction: 'Outbound',
      proto: 'Tcp',
      ports: { kind: 'ports', ports: [445, 5000, 5001] },
      enabled: true,
    },
  ],
  blockLanDns: true,
  allowLanIcmp: true,
};

export function createMockBackend(): Backend {
  const initial = parseQuery();
  let nodes = [...DEFAULT_NODES];
  let connections = createInitialConnections(nodes[0].name, nodes[1].name);
  let sampleTick = 0;
  let ipHistory: IpHistoryEntry[] = [
    {
      id: 'hist-1',
      checkedAtUnix: Math.floor(Date.now() / 1000) - 920,
      checkedAtLabel: '23:54:12',
      phase: 'Active',
      engine: 'Xray',
      nodeName: 'US-LAX-Residential-01',
      exitIp: '198.51.100.56',
      countryCode: 'US',
      city: 'Los Angeles',
      ipType: 'Residential',
      score: 93,
      tier: 'excellent',
    },
    {
      id: 'hist-2',
      checkedAtUnix: Math.floor(Date.now() / 1000) - 2400,
      checkedAtLabel: '23:29:40',
      phase: 'Active',
      engine: 'Mihomo',
      nodeName: 'Tokyo-01 · VLESS Reality',
      exitIp: '203.0.113.10',
      countryCode: 'JP',
      city: 'Tokyo',
      ipType: 'Datacenter',
      score: 76,
      tier: 'good',
    },
  ];

  const initialLanPolicy = structuredClone(DEFAULT_LAN_POLICY);
  let snapshot: StatusSnapshot = {
    phase: initial.phase,
    guardState: initial.phase === 'Normal' ? 'Inactive' : 'Confirmed',
    captureState: initial.phase === 'Active' ? 'TunReady' : 'Stopped',
    captureMode: 'UnifiedTunSocks5',
    activeEngine: initial.engine,
    accessTier: initial.engine === 'CustomBinary' ? 'Level2CustomSandbox' : 'Level1Managed',
    proxyProbe:
      initial.phase === 'Active'
        ? { state: 'Reachable', latencyMs: 64, activeNodeId: nodes[0].id }
        : initial.phase === 'Faulted'
          ? { state: 'Unreachable' }
          : { state: 'Unknown' },
    uptimeSeconds: initial.phase === 'Active' ? 428 : null,
    policyVersion: initial.phase === 'Normal' ? 0 : 3,
    activeOperationId: null,
    lanRemoteCidrs: ['192.168.1.0/24'],
    lanPolicy: initialLanPolicy,
    remoteSessionWarnings: evaluateMockSessions(initialLanPolicy),
    firewallCounters: {
      allowedDialerPackets: initial.phase === 'Active' ? 1842 : 0,
      allowedLanReplyPackets: initial.phase === 'Active' ? 312 : 0,
      droppedOutboundPackets: initial.phase === 'Normal' ? 0 : 19,
      droppedForwardPackets: initial.phase === 'Normal' ? 0 : 4,
    },
    capabilities: {
      platform: 'linux',
      runtimeBlock: 'Verified',
      crashFailClosed: 'Verified',
      bootPreLogin: 'Verified',
      lanRemotePreserve: 'Verified',
      hotEngineSwitch: 'Verified',
      containerIsolation: 'Verified',
    },
    errorCode: initial.phase === 'Faulted' ? 'PROXY_UNREACHABLE' : null,
    message:
      initial.phase === 'Faulted'
        ? '代理不可用，公网直连仍保持内核阻断。'
        : initial.phase === 'Active'
          ? '严格隔离运行中，所有公网流量经由统一 TUN 转发至受控引擎。'
          : '正常网络模式（Mock 预览）。',
  };

  const listeners = new Set<(next: StatusSnapshot) => void>();
  const emit = () => {
    const copy = structuredClone(snapshot);
    listeners.forEach((fn) => fn(copy));
  };

  return {
    async getStatus() {
      return structuredClone(snapshot);
    },
    async listEngines() {
      return structuredClone(DEFAULT_ENGINES);
    },
    async discoverClients() {
      return structuredClone(DEFAULT_CLIENTS);
    },
    async importFromClient(clientId: string, nodeNames: string[], _restoreTunOnDisable: boolean) {
      const client = DEFAULT_CLIENTS.find((c) => c.clientId === clientId);
      if (!client) {
        throw new Error('未找到对应的本机代理客户端配置');
      }
      const picked = client.nodes.filter((n) => nodeNames.includes(n.name));
      if (picked.length === 0) {
        throw new Error('请至少选择一个节点');
      }
      const imported: SanitizedNodeSummary[] = picked.map((item, idx) => ({
        id: `client-${client.clientKind.toLowerCase()}-${item.index}`,
        name: item.name,
        protocol: item.protocol,
        transport: 'tcp',
        pinnedIp: `203.0.113.${20 + idx}`,
        port: item.hopCount > 1 ? 8443 : 443,
        sni: `node-${item.index}.example.net`,
        tlsVerified: true,
        hopCount: item.hopCount,
        chainEntryIp: item.hopCount > 1 ? '203.0.113.10' : null,
        chainEntryName: item.hopCount > 1 ? '自动锁定中转首跳' : null,
      }));
      const existingIds = new Set(imported.map((n) => n.id));
      nodes = [...imported, ...nodes.filter((n) => !existingIds.has(n.id))];
      return structuredClone(nodes);
    },
    async listNodes() {
      return structuredClone(nodes);
    },
    async importNodes(request: ImportRequest) {
      if (!request.payload.trim()) {
        throw new Error('导入内容不能为空');
      }
      const added: SanitizedNodeSummary = {
        id: `node-imported-${nodes.length + 1}`,
        name: `Imported (${request.sourceFormat})`,
        protocol: 'vless',
        transport: 'tcp',
        pinnedIp: '203.0.113.88',
        port: 443,
        sni: 'imported.example.net',
        tlsVerified: true,
      };
      nodes = [...nodes, added];
      return structuredClone(nodes);
    },
    async importFromClipboard(sourceFormat: ImportRequest['sourceFormat']) {
      const added: SanitizedNodeSummary = {
        id: `node-clip-${nodes.length + 1}`,
        name: `Clipboard (${sourceFormat})`,
        protocol: 'vless',
        transport: 'tcp',
        pinnedIp: '203.0.113.89',
        port: 443,
        sni: 'clipboard.example.net',
        tlsVerified: true,
      };
      nodes = [...nodes, added];
      return structuredClone(nodes);
    },
    async updateLanPolicy(_expectedVersion: number, lanPolicy: LanPolicy) {
      const normalizedRules = lanPolicy.customRules.map((r) => {
        const cidr = isPrivateIpv4Cidr(r.targetCidr);
        if (!cidr) {
          throw new Error(`安全拒绝：仅允许 RFC1918/链路本地私网地址，禁止放行 ${r.targetCidr}`);
        }
        return { ...r, targetCidr: cidr };
      });
      const nextPolicy: LanPolicy = {
        ...lanPolicy,
        inboundRemotePorts: Array.from(
          new Set(lanPolicy.inboundRemotePorts.filter((p) => p >= 1 && p <= 65535)),
        ).sort((a, b) => a - b),
        customRules: normalizedRules,
      };
      snapshot = {
        ...snapshot,
        lanPolicy: nextPolicy,
        remoteSessionWarnings: evaluateMockSessions(nextPolicy),
        policyVersion: snapshot.policyVersion + 1,
        message:
          snapshot.phase === 'Active'
            ? '局域网排除策略已实时热更新生效（隧道与代理未中断）。'
            : '局域网排除策略已保存，启动隔离时生效。',
      };
      emit();
      return structuredClone(snapshot);
    },
    async enableIsolation(engine: EngineKind, nodeIds: string[]) {
      if (nodeIds.length === 0) {
        throw new Error('请至少选择一个节点');
      }
      const primary = nodes.find((n) => n.id === nodeIds[0]) ?? nodes[0];
      const backup = nodes.find((n) => n.id !== primary.id) ?? primary;
      connections = createInitialConnections(primary.name, backup.name);
      snapshot = {
        ...snapshot,
        phase: 'Active',
        guardState: 'Confirmed',
        captureState: 'TunReady',
        activeEngine: engine,
        accessTier: engine === 'CustomBinary' ? 'Level2CustomSandbox' : 'Level1Managed',
        proxyProbe: { state: 'Reachable', latencyMs: 58, activeNodeId: nodeIds[0] },
        uptimeSeconds: 1,
        policyVersion: snapshot.policyVersion + 1,
        firewallCounters: {
          allowedDialerPackets: 2410,
          allowedLanReplyPackets: 368,
          droppedOutboundPackets: 23,
          droppedForwardPackets: 5,
        },
        errorCode: null,
        message: `隔离已启用（${engine} 零特权运行，统一 TUN 就绪）。`,
      };
      emit();
      return structuredClone(snapshot);
    },
    async rotateOrSwitch(engine: EngineKind, nodeIds: string[]) {
      if (snapshot.phase !== 'Active') {
        throw new Error('仅在隔离运行态支持零中断热切');
      }
      const primary = nodes.find((n) => n.id === nodeIds[0]) ?? nodes[0];
      connections = connections.map((c) =>
        c.outboundKind === 'Proxied' && c.state === 'Active'
          ? { ...c, outbound: primary.name }
          : c,
      );
      snapshot = {
        ...snapshot,
        activeEngine: engine,
        accessTier: engine === 'CustomBinary' ? 'Level2CustomSandbox' : 'Level1Managed',
        proxyProbe: { state: 'Reachable', latencyMs: 52, activeNodeId: nodeIds[0] ?? nodes[0]?.id },
        policyVersion: snapshot.policyVersion + 1,
        message: `已无感热切换至 ${engine}（两阶段防火墙提交完成，TUN 未中断）。`,
      };
      emit();
      return structuredClone(snapshot);
    },
    async disableIsolation() {
      snapshot = {
        ...snapshot,
        phase: 'Normal',
        guardState: 'Inactive',
        captureState: 'Stopped',
        proxyProbe: { state: 'Unknown' },
        uptimeSeconds: null,
        policyVersion: snapshot.policyVersion + 1,
        errorCode: null,
        message: '已恢复正常网络模式。',
      };
      emit();
      return structuredClone(snapshot);
    },
    async emergencyRestore() {
      return this.disableIsolation();
    },
    async getConnections() {
      sampleTick += 1;
      // Gently vary active throughput & increment bytes/duration on polls for realistic UI preview.
      connections = connections.map((c, idx) => {
        if (c.state !== 'Active') return c;
        const wave = 0.92 + (((sampleTick + idx * 3) % 7) * 0.025);
        const dl = Math.round(c.downloadBps * wave);
        const ul = Math.round(c.uploadBps * (0.94 + (((sampleTick + idx) % 5) * 0.03)));
        return {
          ...c,
          downloadBps: dl,
          uploadBps: ul,
          downloadBytes: c.downloadBytes + Math.round(dl * 2),
          uploadBytes: c.uploadBytes + Math.round(ul * 2),
          durationSecs: c.durationSecs + 2,
        };
      });
      if (snapshot.phase === 'Active' && snapshot.uptimeSeconds !== null) {
        snapshot = { ...snapshot, uptimeSeconds: snapshot.uptimeSeconds + 2 };
      }
      return summarizeConnections(connections);
    },
    async closeConnection(id: string) {
      connections = connections.map((c) =>
        c.id === id && c.state === 'Active'
          ? { ...c, state: 'Closed', downloadBps: 0, uploadBps: 0 }
          : c,
      );
      return summarizeConnections(connections);
    },
    async closeAllConnections() {
      connections = connections.map((c) =>
        c.state === 'Active' ? { ...c, state: 'Closed', downloadBps: 0, uploadBps: 0 } : c,
      );
      return summarizeConnections(connections);
    },
    async runDiagnostics(clientTimezone?: string, clientLanguage?: string) {
      const active = snapshot.phase === 'Active';
      const nowUnix = Math.floor(Date.now() / 1000);
      const activeNode =
        nodes.find((n) => n.id === snapshot.proxyProbe.activeNodeId) ?? nodes[0];
      const isUsRes = active && Boolean(activeNode?.name.includes('住宅') || activeNode?.hopCount === 2);

      const ip = active ? (activeNode?.pinnedIp ?? '198.51.100.56') : '116.228.89.14';
      const targetTz = active ? (isUsRes ? 'America/Los_Angeles' : 'Asia/Tokyo') : 'Asia/Shanghai';
      const tzMatches =
        !clientTimezone || clientTimezone.toLowerCase() === targetTz.toLowerCase();
      const langMatches =
        !clientLanguage ||
        (active ? clientLanguage.toLowerCase().startsWith('en') : clientLanguage.toLowerCase().startsWith('zh'));

      const envPts = (tzMatches ? 7 : 2) + (langMatches ? 3 : 1);

      const report: HomeDiagnosticsReport = active
        ? {
            checkedAtUnix: nowUnix,
            isolationActive: true,
            ipv6: {
              exposed: false,
              ipv6Address: null,
              kernelIpv6Blocked: true,
              warning: null,
            },
            directCnExit: {
              label: '中国 / 直连对照出口',
              ip,
              location: isUsRes ? 'US · Los Angeles' : 'JP · Tokyo',
              latencyMs: isUsRes ? 174 : 68,
              reachable: true,
              matchesPrimary: true,
              note: '与代理出口完全一致，无国内直连分流泄漏',
            },
            cloudflareExit: {
              label: 'Cloudflare 出口 IP',
              ip,
              location: isUsRes ? 'US · LAX' : 'JP · NRT',
              latencyMs: isUsRes ? 168 : 61,
              reachable: true,
              matchesPrimary: true,
              note: '经由边缘节点正常回显',
            },
            claudeExit: {
              label: 'Claude AI 出口 IP',
              ip,
              location: isUsRes ? 'US · LAX' : 'JP · NRT',
              latencyMs: isUsRes ? 178 : 72,
              reachable: true,
              matchesPrimary: true,
              note: '经由边缘节点正常回显',
            },
            splitLeakDetected: false,
            ipAttributes: {
              ip,
              countryCode: isUsRes ? 'US' : 'JP',
              countryName: isUsRes ? '美国 (United States)' : '日本 (Japan)',
              city: isUsRes ? 'Los Angeles' : 'Tokyo',
              timezone: targetTz,
              ipType: isUsRes ? 'Residential' : 'Datacenter',
              asn: isUsRes ? 'AS7922' : 'AS24940',
              isp: isUsRes ? 'Comcast Cable Communications (住宅宽带)' : 'Hetzner / Cloud Datacenter',
              claudeSupportedRegion: true,
              sourceProvider: 'ipapi.is (Mock)',
            },
            securityFlags: {
              isVpn: false,
              isProxy: false,
              isTor: false,
              isCrawler: false,
              isAbuser: false,
              abuseScore: isUsRes ? 0 : 12,
            },
            services: [
              {
                name: 'claude.ai',
                url: 'https://claude.ai/login',
                reachable: true,
                statusCode: 200,
                latencyMs: isUsRes ? 176 : 112,
                verdict: '可直达',
              },
              {
                name: 'anthropic.com',
                url: 'https://www.anthropic.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: isUsRes ? 162 : 104,
                verdict: '可直达',
              },
              {
                name: 'chatgpt.com',
                url: 'https://chatgpt.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: isUsRes ? 169 : 98,
                verdict: '可直达',
              },
              {
                name: 'github.com',
                url: 'https://github.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: isUsRes ? 148 : 82,
                verdict: '可直达',
              },
              {
                name: 'cloudflare.com',
                url: 'https://www.cloudflare.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: isUsRes ? 132 : 58,
                verdict: '可直达',
              },
            ],
            dnsLeak: {
              status: 'Safe',
              physicalDnsBlocked: true,
              droppedDnsPackets: snapshot.firewallCounters.droppedOutboundPackets,
              dnsExitIp: '172.71.94.18',
              dnsExitIsp: 'Cloudflare Resolver',
              dnsExitCountry: isUsRes ? 'United States' : 'Japan',
              summary: '物理口 53/853 已强阻断，全部域名解析收口至代理隧道 DNS。',
            },
            webrtcUdp: {
              status: 'Safe',
              kernelUdpBlocked: true,
              udpExitIp: null,
              summary: '内核与 ng0 TUN 已对非代理 UDP 强制 Fail-Closed 阻断，无 WebRTC 真实 IP 泄漏。',
            },
            score: {
              total: (isUsRes ? 25 + 25 + 20 + 15 + 5 : 25 + 8 + 20 + 15 + 5) + envPts,
              grade:
                (isUsRes ? 90 : 73) + envPts >= 90
                  ? '极佳 · 可信住宅隔离'
                  : '良好 · 可稳定使用',
              tier: (isUsRes ? 90 : 73) + envPts >= 90 ? 'excellent' : 'good',
              cappedReason: null,
              dimensions: [
                {
                  key: 'isolation',
                  label: '内核隔离与零泄漏',
                  score: 25,
                  maxScore: 25,
                  status: 'good',
                  detail: 'Fail-Closed 防火墙已确认，三出口收敛且无 IPv6 泄漏',
                },
                {
                  key: 'ip_purity',
                  label: '出口 IP 纯净度',
                  score: isUsRes ? 25 : 8,
                  maxScore: 25,
                  status: isUsRes ? 'good' : 'warn',
                  detail: isUsRes ? '原生住宅 ISP · 5 项风控标记全绿' : '机房 IDC · 建议换住宅节点',
                },
                {
                  key: 'dns_webrtc',
                  label: 'DNS 与 WebRTC 防泄漏',
                  score: 20,
                  maxScore: 20,
                  status: 'good',
                  detail: 'DNS: Safe · UDP/WebRTC: Safe',
                },
                {
                  key: 'ai_availability',
                  label: 'AI 地区与服务可用性',
                  score: 15,
                  maxScore: 15,
                  status: 'good',
                  detail: '支持地区 · Claude/Anthropic 可达',
                },
                {
                  key: 'env_consistency',
                  label: '时区与语言一致性',
                  score: envPts,
                  maxScore: 10,
                  status: envPts >= 8 ? 'good' : 'warn',
                  detail: tzMatches
                    ? `时区一致 (${targetTz})`
                    : `时区偏差：本机 ${clientTimezone} ≠ 出口 ${targetTz}`,
                },
                {
                  key: 'latency',
                  label: '链路延迟稳定性',
                  score: 5,
                  maxScore: 5,
                  status: 'good',
                  detail: `平均目标 RTT ${isUsRes ? 157 : 91} ms`,
                },
              ],
              recommendations: tzMatches
                ? []
                : [`本机时区 (${clientTimezone}) 与出口 IP 时区 (${targetTz}) 不一致，高风控场景建议对齐浏览器/系统时区。`],
            },
          }
        : {
            checkedAtUnix: nowUnix,
            isolationActive: false,
            ipv6: {
              exposed: true,
              ipv6Address: '240e:390:a120::42',
              kernelIpv6Blocked: false,
              warning: '当前存在公网 IPv6 出口暴露，不建议使用 IPv6 访问 Claude/AI，开启严格隔离将自动阻断。',
            },
            directCnExit: {
              label: '中国 / 直连对照出口',
              ip,
              location: 'CN · Shanghai · 电信',
              latencyMs: 24,
              reachable: true,
              matchesPrimary: true,
              note: '未开启隔离：直连暴露本机宽带 IP',
            },
            cloudflareExit: {
              label: 'Cloudflare 出口 IP',
              ip,
              location: 'CN · 直连',
              latencyMs: 142,
              reachable: true,
              matchesPrimary: true,
              note: '未走隔离隧道',
            },
            claudeExit: {
              label: 'Claude AI 出口 IP',
              ip: null,
              location: null,
              latencyMs: null,
              reachable: false,
              matchesPrimary: false,
              note: '当前网络直连不可达',
            },
            splitLeakDetected: false,
            ipAttributes: {
              ip,
              countryCode: 'CN',
              countryName: '中国 (China)',
              city: 'Shanghai',
              timezone: 'Asia/Shanghai',
              ipType: 'Residential',
              asn: 'AS4134',
              isp: 'China Telecom',
              claudeSupportedRegion: false,
              sourceProvider: 'ipapi.is (Mock)',
            },
            securityFlags: {
              isVpn: false,
              isProxy: false,
              isTor: false,
              isCrawler: false,
              isAbuser: false,
              abuseScore: 0,
            },
            services: [
              {
                name: 'claude.ai',
                url: 'https://claude.ai/login',
                reachable: false,
                statusCode: null,
                latencyMs: null,
                verdict: '不可达 / 超时',
              },
              {
                name: 'anthropic.com',
                url: 'https://www.anthropic.com/',
                reachable: false,
                statusCode: null,
                latencyMs: null,
                verdict: '不可达 / 超时',
              },
              {
                name: 'chatgpt.com',
                url: 'https://chatgpt.com/',
                reachable: false,
                statusCode: null,
                latencyMs: null,
                verdict: '不可达 / 超时',
              },
              {
                name: 'github.com',
                url: 'https://github.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: 312,
                verdict: '可直达',
              },
              {
                name: 'cloudflare.com',
                url: 'https://www.cloudflare.com/',
                reachable: true,
                statusCode: 200,
                latencyMs: 156,
                verdict: '可直达',
              },
            ],
            dnsLeak: {
              status: 'Warning',
              physicalDnsBlocked: false,
              droppedDnsPackets: 0,
              dnsExitIp: '202.96.209.133',
              dnsExitIsp: 'China Telecom DNS',
              dnsExitCountry: 'China',
              summary: '当前未开启内核隔离，物理口 DNS 未强制锁闭。',
            },
            webrtcUdp: {
              status: 'Warning',
              kernelUdpBlocked: false,
              udpExitIp: '192.168.1.42',
              summary: '未开启隔离，浏览器 WebRTC UDP 可能暴露本地网卡候选地址。',
            },
            score: {
              total: 42,
              grade: '高危 · 存在泄漏或高风控',
              tier: 'danger',
              cappedReason: null,
              dimensions: [
                {
                  key: 'isolation',
                  label: '内核隔离与零泄漏',
                  score: 0,
                  maxScore: 25,
                  status: 'bad',
                  detail: '正常网络模式（未启用内核隔离）',
                },
                {
                  key: 'ip_purity',
                  label: '出口 IP 纯净度',
                  score: 25,
                  maxScore: 25,
                  status: 'good',
                  detail: '原生宽带 · 但暴露真实归属',
                },
                {
                  key: 'dns_webrtc',
                  label: 'DNS 与 WebRTC 防泄漏',
                  score: 9,
                  maxScore: 20,
                  status: 'bad',
                  detail: 'DNS: Warning · UDP/WebRTC: Warning',
                },
                {
                  key: 'ai_availability',
                  label: 'AI 地区与服务可用性',
                  score: 0,
                  maxScore: 15,
                  status: 'bad',
                  detail: '非 Claude 支持地区 · 目标不可达',
                },
                {
                  key: 'env_consistency',
                  label: '时区与语言一致性',
                  score: 5,
                  maxScore: 10,
                  status: 'warn',
                  detail: '当前未隔离',
                },
                {
                  key: 'latency',
                  label: '链路延迟稳定性',
                  score: 3,
                  maxScore: 5,
                  status: 'warn',
                  detail: '仅部分非 AI 站点可达',
                },
              ],
              recommendations: [
                '当前尚未开启内核严格隔离，建议点击「启动严格隔离」堵死物理直连口。',
                '当前出口地区不在 Claude 官方支持列表内，请开启隔离并选择海外住宅节点。',
              ],
            },
          };

      const d = new Date();
      const label = [d.getHours(), d.getMinutes(), d.getSeconds()]
        .map((v) => String(v).padStart(2, '0'))
        .join(':');
      const newEntry: IpHistoryEntry = {
        id: `hist-${nowUnix}-${Math.random().toString(16).slice(2, 5)}`,
        checkedAtUnix: nowUnix,
        checkedAtLabel: label,
        phase: snapshot.phase,
        engine: snapshot.activeEngine,
        nodeName: active ? activeNode?.name : '本机直连',
        exitIp: ip,
        countryCode: report.ipAttributes.countryCode,
        city: report.ipAttributes.city,
        ipType: report.ipAttributes.ipType,
        score: report.score.total,
        tier: report.score.tier,
      };
      if (ipHistory[0]?.exitIp !== newEntry.exitIp || ipHistory[0]?.phase !== newEntry.phase) {
        ipHistory = [newEntry, ...ipHistory].slice(0, 50);
      } else {
        ipHistory = [newEntry, ...ipHistory.slice(1)];
      }
      return structuredClone(report);
    },
    async getIpHistory() {
      return structuredClone(ipHistory);
    },
    async clearIpHistory() {
      ipHistory = [];
    },
    async launchAlignedBrowser(timezone: string, countryCode?: string) {
      return `模拟启动独立防关联浏览器（TZ=${timezone}, 国家=${countryCode ?? 'US'}，未修改系统真实设置）`;
    },
    async launchAlignedTerminal(timezone: string, countryCode?: string) {
      return `模拟打开防关联终端（TZ=${timezone}, 国家=${countryCode ?? 'US'}）`;
    },
    async ensureDaemon() {
      return '模拟守护进程已在线';
    },
    async getEnginesDir() {
      return 'C:\\Program Files\\NetGuard\\engines';
    },
    async openEnginesDir() {
      return 'C:\\Program Files\\NetGuard\\engines';
    },
    async downloadEngine(engine) {
      const target = DEFAULT_ENGINES.find((e) => e.kind === engine);
      if (target) {
        target.available = true;
      }
      return structuredClone(DEFAULT_ENGINES);
    },
    subscribeStatus(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}
