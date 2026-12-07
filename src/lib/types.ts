export type NavTab = 'overview' | 'proxies' | 'connections' | 'lan' | 'audit' | 'logs';

export type Phase =
  | 'Normal'
  | 'Prepared'
  | 'Armed'
  | 'Activating'
  | 'Active'
  | 'Rotating'
  | 'Disabling'
  | 'Faulted';

export type GuardState = 'Inactive' | 'Confirmed' | 'Unconfirmed' | 'Tampered';

export type CaptureState = 'Stopped' | 'Starting' | 'TunReady' | 'Failed';

export type CaptureMode = 'UnifiedTunSocks5' | 'NativeTun';

export type EngineKind = 'Xray' | 'V2Ray' | 'Mihomo' | 'SingBox' | 'CustomBinary';

export type AccessTier = 'Level1Managed' | 'Level2CustomSandbox' | 'Level3ExternalCompat';

export type CapabilitySupport = 'Verified' | 'BestEffort' | 'Unsupported';

export interface CapabilityMatrix {
  platform: 'linux' | 'windows' | 'macos';
  runtimeBlock: CapabilitySupport;
  crashFailClosed: CapabilitySupport;
  bootPreLogin: CapabilitySupport;
  lanRemotePreserve: CapabilitySupport;
  hotEngineSwitch: CapabilitySupport;
  containerIsolation: CapabilitySupport;
}

export interface SanitizedNodeSummary {
  id: string;
  name: string;
  protocol: string;
  transport: string;
  pinnedIp: string;
  port: number;
  sni: string;
  tlsVerified: boolean;
  hopCount?: number;
  chainEntryIp?: string | null;
  chainEntryName?: string | null;
}

export type ExternalClientKind =
  | 'ClashVergeRev'
  | 'MihomoParty'
  | 'ClashNyanpasu'
  | 'FlClash'
  | 'ClashXMeta'
  | 'V2RayN'
  | 'Nekoray'
  | 'Hiddify';

export interface DiscoveredNodeItem {
  index: number;
  name: string;
  protocol: string;
  isActive: boolean;
  latencyMs?: number | null;
  hopCount: number;
  supported: boolean;
  rejectReason?: string | null;
}

export interface DiscoveredClient {
  clientId: string;
  clientKind: ExternalClientKind;
  displayName: string;
  configPath: string;
  localSocksPort?: number | null;
  tunCurrentlyEnabled: boolean;
  canAutoHandover: boolean;
  activeNodeName?: string | null;
  nodes: DiscoveredNodeItem[];
}

export interface EngineInfo {
  kind: EngineKind;
  tier: AccessTier;
  binaryPath: string;
  version: string;
  available: boolean;
  captureMode: CaptureMode;
  sha256Prefix?: string;
}

export interface ProxyProbeResult {
  state: 'Unknown' | 'Reachable' | 'Unreachable';
  latencyMs?: number;
  activeNodeId?: string;
}

export interface FirewallCounters {
  allowedDialerPackets: number;
  allowedLanReplyPackets: number;
  droppedOutboundPackets: number;
  droppedForwardPackets: number;
}

export type LanAccessMode = 'InboundRemoteOnly' | 'AllowListedPeers' | 'AllowLocalSubnet';

export type LanDirection = 'InboundReply' | 'Outbound' | 'Bidirectional';

export type LanProto = 'Tcp' | 'Udp' | 'TcpAndUdp';

export type LanPortSpec =
  | { kind: 'any' }
  | { kind: 'ports'; ports: number[] }
  | { kind: 'range'; start: number; end: number };

export interface LanExclusionRule {
  id: string;
  label: string;
  targetCidr: string;
  direction: LanDirection;
  proto: LanProto;
  ports: LanPortSpec;
  enabled: boolean;
}

export interface LanPolicy {
  mode: LanAccessMode;
  inboundRemotePorts: number[];
  customRules: LanExclusionRule[];
  blockLanDns: boolean;
  allowLanIcmp: boolean;
}

export interface RemoteSessionWarning {
  peerIp: string;
  localPort: number;
  coveredByLanAllowlist: boolean;
}

export type ConnectionAction = 'Proxied' | 'LanDirect' | 'DnsTunnel' | 'Blocked';

export type ConnectionState = 'Active' | 'Closed' | 'Blocked';

export interface LiveConnection {
  id: string;
  host: string;
  process: string;
  pid?: number | null;
  protocol: string;
  rule: string;
  outbound: string;
  outboundKind: ConnectionAction;
  state: ConnectionState;
  downloadBps: number;
  uploadBps: number;
  downloadBytes: number;
  uploadBytes: number;
  startedAtUnix: number;
  durationSecs: number;
}

export interface ConnectionsSnapshot {
  totalDownloadBps: number;
  totalUploadBps: number;
  activeCount: number;
  closedCount: number;
  blockedCount: number;
  connections: LiveConnection[];
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'success' | 'warn' | 'error';
  source: string;
  message: string;
}

export interface StatusSnapshot {
  phase: Phase;
  guardState: GuardState;
  captureState: CaptureState;
  captureMode: CaptureMode;
  activeEngine: EngineKind;
  accessTier: AccessTier;
  proxyProbe: ProxyProbeResult;
  uptimeSeconds: number | null;
  policyVersion: number;
  activeOperationId: string | null;
  lanRemoteCidrs: string[];
  lanPolicy: LanPolicy;
  remoteSessionWarnings: RemoteSessionWarning[];
  firewallCounters: FirewallCounters;
  capabilities: CapabilityMatrix;
  errorCode: string | null;
  message: string | null;
  daemonSha256?: string | null;
}

export interface ImportRequest {
  sourceFormat: 'clash_yaml' | 'v2ray_uri' | 'xray_json' | 'singbox_json' | 'custom_raw';
  payload: string;
  targetEngine: EngineKind;
  customBinaryPath?: string;
  localSocksPort?: number;
}

export type IpTypeKind = 'Residential' | 'Business' | 'Mobile' | 'Datacenter' | 'Unknown';

export interface ExitProbe {
  label: string;
  ip?: string | null;
  location?: string | null;
  latencyMs?: number | null;
  reachable: boolean;
  matchesPrimary: boolean;
  note: string;
}

export interface IpAttributes {
  ip?: string | null;
  countryCode?: string | null;
  countryName?: string | null;
  city?: string | null;
  timezone?: string | null;
  ipType: IpTypeKind;
  asn?: string | null;
  isp?: string | null;
  claudeSupportedRegion?: boolean | null;
  sourceProvider: string;
}

export interface IpSecurityFlags {
  isVpn?: boolean | null;
  isProxy?: boolean | null;
  isTor?: boolean | null;
  isCrawler?: boolean | null;
  isAbuser?: boolean | null;
  abuseScore?: number | null;
}

export interface ServiceCheckItem {
  name: string;
  url: string;
  reachable: boolean;
  statusCode?: number | null;
  latencyMs?: number | null;
  verdict: string;
}

export interface DnsLeakReport {
  status: string;
  physicalDnsBlocked: boolean;
  droppedDnsPackets: number;
  dnsExitIp?: string | null;
  dnsExitIsp?: string | null;
  dnsExitCountry?: string | null;
  summary: string;
}

export interface WebRtcUdpReport {
  status: string;
  kernelUdpBlocked: boolean;
  udpExitIp?: string | null;
  summary: string;
}

export interface Ipv6CheckReport {
  exposed: boolean;
  ipv6Address?: string | null;
  kernelIpv6Blocked: boolean;
  warning?: string | null;
}

export interface ScoreDimension {
  key: string;
  label: string;
  score: number;
  maxScore: number;
  status: 'good' | 'warn' | 'bad' | string;
  detail: string;
}

export interface CompositeScore {
  total: number;
  grade: string;
  tier: 'excellent' | 'good' | 'fair' | 'danger' | string;
  cappedReason?: string | null;
  dimensions: ScoreDimension[];
  recommendations: string[];
}

export interface IpHistoryEntry {
  id: string;
  checkedAtUnix: number;
  checkedAtLabel: string;
  phase: Phase;
  engine: EngineKind;
  nodeName?: string | null;
  exitIp: string;
  countryCode?: string | null;
  city?: string | null;
  ipType: IpTypeKind;
  score: number;
  tier: string;
}

export interface HomeDiagnosticsReport {
  checkedAtUnix: number;
  isolationActive: boolean;
  ipv6: Ipv6CheckReport;
  directCnExit: ExitProbe;
  cloudflareExit: ExitProbe;
  claudeExit: ExitProbe;
  splitLeakDetected: boolean;
  ipAttributes: IpAttributes;
  securityFlags: IpSecurityFlags;
  services: ServiceCheckItem[];
  dnsLeak: DnsLeakReport;
  webrtcUdp: WebRtcUdpReport;
  score: CompositeScore;
}

export interface LocalDeviceFingerprint {
  timezone: string;
  language: string;
  osBrowser: string;
  touchSupport: string;
  networkType: string;
  doNotTrack: string;
  webglRenderer: string;
  canvasHash: string;
  webrtcCandidateIps: string[];
}

export interface IsolationTransitionProgress {
  action: 'enabling' | 'rotating' | 'disabling';
  step: number;
  totalSteps: number;
  stageLabel: string;
  detail: string;
  steps: string[];
}
