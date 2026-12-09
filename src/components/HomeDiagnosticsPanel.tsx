import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  Laptop,
  Loader2,
  Power,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  XCircle,
} from 'lucide-react';
import { maskIpForPrivacy } from '../lib/device';
import { formatSpeed, formatUptime } from '../lib/format';
import type {
  ConnectionsSnapshot,
  ExitProbe,
  HomeDiagnosticsReport,
  IpHistoryEntry,
  IpTypeKind,
  IsolationTransitionProgress,
  LocalDeviceFingerprint,
  SanitizedNodeSummary,
  StatusSnapshot,
} from '../lib/types';

interface HomeDiagnosticsPanelProps {
  status: StatusSnapshot | null;
  activeNode: SanitizedNodeSummary | null;
  connections: ConnectionsSnapshot;
  diagnostics: HomeDiagnosticsReport | null;
  diagnosticsBusy: boolean;
  ipHistory: IpHistoryEntry[];
  deviceFp: LocalDeviceFingerprint;
  hideIp: boolean;
  busy: boolean;
  transitionProgress?: IsolationTransitionProgress | null;
  alignedSession?: { timezone: string; language: string } | null;
  onToggleHideIp: (hide: boolean) => void;
  onRunDiagnostics: () => Promise<void>;
  onClearHistory: () => Promise<void>;
  onLaunchAlignedBrowser?: () => Promise<void>;
  onLaunchAlignedTerminal?: () => Promise<void>;
  onClearAlignedSession?: () => void;
  onEnable: () => Promise<void>;
  onRotate: () => Promise<void>;
  onDisable: () => Promise<void>;
}

const RING_R = 46;
const RING_CIRC = 2 * Math.PI * RING_R;

function tierColor(tier: string): { stroke: string; text: string; pill: string } {
  switch (tier) {
    case 'excellent':
      return {
        stroke: '#059669',
        text: 'text-emerald-600 dark:text-emerald-400',
        pill: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
      };
    case 'good':
      return {
        stroke: '#0284c7',
        text: 'text-sky-600 dark:text-sky-400',
        pill: 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
      };
    case 'fair':
      return {
        stroke: '#d97706',
        text: 'text-amber-600 dark:text-amber-400',
        pill: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
      };
    default:
      return {
        stroke: '#e11d48',
        text: 'text-rose-600 dark:text-rose-400',
        pill: 'bg-rose-500/15 text-rose-700 dark:text-rose-300',
      };
  }
}

function ipTypeMeta(kind: IpTypeKind): { label: string; cls: string } {
  switch (kind) {
    case 'Residential':
      return {
        label: '原生住宅 ISP',
        cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
      };
    case 'Mobile':
      return {
        label: '移动蜂窝 IP',
        cls: 'bg-teal-500/15 text-teal-700 dark:text-teal-300',
      };
    case 'Business':
      return {
        label: '商业宽带',
        cls: 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
      };
    case 'Datacenter':
      return {
        label: '机房 IDC',
        cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
      };
    default:
      return {
        label: '未知属性',
        cls: 'bg-[var(--surface-muted)] text-[var(--fg-muted)]',
      };
  }
}

function flagPill(val: boolean | null | undefined): { label: string; cls: string } {
  if (val === false) {
    return {
      label: '否 · 干净',
      cls: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
    };
  }
  if (val === true) {
    return {
      label: '命中风险',
      cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 font-semibold',
    };
  }
  return {
    label: '待检',
    cls: 'bg-[var(--surface-muted)] text-[var(--fg-muted)]',
  };
}

function ExitCard({
  probe,
  hideIp,
  highlightWarn,
}: {
  probe: ExitProbe;
  hideIp: boolean;
  highlightWarn: boolean;
}) {
  return (
    <div
      className={`rounded-lg border p-3 space-y-1 ${
        highlightWarn
          ? 'border-rose-500/40 bg-rose-500/5'
          : 'border-[var(--border)] bg-[var(--bg)]/60'
      }`}
    >
      <div className="flex items-center justify-between gap-1 text-[11px] text-[var(--fg-muted)]">
        <span className="truncate">{probe.label}</span>
        {probe.latencyMs !== null && probe.latencyMs !== undefined && (
          <span className="num text-[10px] shrink-0">{probe.latencyMs} ms</span>
        )}
      </div>
      <div className="font-mono text-sm font-semibold num truncate">
        {probe.ip ? maskIpForPrivacy(probe.ip, hideIp) : '不可达'}
      </div>
      <div className="text-[11px] text-[var(--fg-muted)] truncate">
        {probe.location ?? probe.note}
      </div>
    </div>
  );
}

export function HomeDiagnosticsPanel({
  status,
  activeNode,
  connections,
  diagnostics,
  diagnosticsBusy,
  ipHistory,
  deviceFp,
  hideIp,
  busy,
  transitionProgress = null,
  alignedSession = null,
  onToggleHideIp,
  onRunDiagnostics,
  onClearHistory,
  onLaunchAlignedBrowser,
  onLaunchAlignedTerminal,
  onClearAlignedSession,
  onEnable,
  onRotate,
  onDisable,
}: HomeDiagnosticsPanelProps) {
  const [showScoreBreakdown, setShowScoreBreakdown] = useState(false);
  const [showFingerprintDetail, setShowFingerprintDetail] = useState(false);

  const isActive = status?.phase === 'Active';
  const isBlocked = Boolean(status && status.phase !== 'Normal');
  const score = diagnostics?.score;
  const total = score?.total ?? 0;
  const ringOffset = RING_CIRC * (1 - Math.min(100, Math.max(0, total)) / 100);
  const tone = tierColor(score?.tier ?? 'fair');

  const ipTz = diagnostics?.ipAttributes.timezone ?? null;
  const effectiveTz = alignedSession?.timezone ?? deviceFp.timezone;
  const tzMatched =
    ipTz !== null && effectiveTz.toLowerCase() === ipTz.toLowerCase();
  const webrtcExposed =
    !diagnostics?.webrtcUdp.kernelUdpBlocked && deviceFp.webrtcCandidateIps.length > 0;

  return (
    <div className="space-y-4">
      {/* Live Dynamic Transition Progress Card (Strict Isolation Startup / Hot-Switch / Restore) */}
      {transitionProgress && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-xl border border-sky-500/40 bg-sky-500/8 dark:bg-sky-500/12 p-4 shadow-xs space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="relative flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[var(--accent)]/15 text-[var(--accent)]">
                <Loader2 className="w-4 h-4 animate-spin" />
              </span>
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg)] truncate">
                  {transitionProgress.stageLabel}
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate mt-0.5">
                  {transitionProgress.detail}
                </div>
              </div>
            </div>
            <span className="text-xs font-semibold text-[var(--accent)] num shrink-0">
              步骤 {transitionProgress.step} / {transitionProgress.totalSteps}
            </span>
          </div>

          {/* Segmented animated progress bar (100% CSP-clean Tailwind classes, zero inline style) */}
          <div className="grid grid-flow-col auto-cols-fr gap-1.5">
            {transitionProgress.steps.map((label, idx) => {
              const stepNum = idx + 1;
              const isDone = stepNum < transitionProgress.step;
              const isCurrent = stepNum === transitionProgress.step;
              return (
                <div
                  key={label}
                  className={`h-1.5 rounded-full transition-colors duration-300 ${
                    isDone
                      ? 'bg-emerald-500'
                      : isCurrent
                        ? 'bg-[var(--accent)] animate-pulse'
                        : 'bg-[var(--border)]'
                  }`}
                />
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px]">
            {transitionProgress.steps.map((label, idx) => {
              const stepNum = idx + 1;
              const isDone = stepNum < transitionProgress.step;
              const isCurrent = stepNum === transitionProgress.step;
              return (
                <span
                  key={label}
                  className={`inline-flex items-center gap-1 ${
                    isDone
                      ? 'text-emerald-700 dark:text-emerald-300 font-medium'
                      : isCurrent
                        ? 'text-[var(--accent)] font-semibold'
                        : 'text-[var(--fg-muted)] opacity-70'
                  }`}
                >
                  {isDone ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  ) : isCurrent ? (
                    <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin" />
                  ) : (
                    <span className="w-3.5 h-3.5 rounded-full border border-current inline-flex items-center justify-center text-[9px] num">
                      {stepNum}
                    </span>
                  )}
                  <span>{label}</span>
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* Dynamic Risk Banners (Circuit-breaker leak OR IPv6 exposure) */}
      {score?.cappedReason && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 flex items-center gap-2.5 text-xs text-rose-700 dark:text-rose-300">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span className="font-medium">{score.cappedReason}</span>
        </div>
      )}

      {diagnostics?.ipv6.exposed && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              {diagnostics.ipv6.warning ??
                '当前为 IPv6 暴露环境，不建议采用 IPv6 访问 Claude/AI，开启严格隔离将自动内核阻断。'}
            </span>
          </div>
          {diagnostics.ipv6.ipv6Address && (
            <span className="font-mono text-[11px] opacity-85">
              {maskIpForPrivacy(diagnostics.ipv6.ipv6Address, hideIp)}
            </span>
          )}
        </div>
      )}

      {/* Row 1: Hero 2-column (Left: 0-100 Score Ring + Master Controls | Right: 3-Exit Comparison) */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Composite Score Ring & Master Switch */}
        <div className="xl:col-span-5 rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] flex flex-col justify-between gap-3.5">
          <div className="flex items-center gap-4">
            {/* Pure SVG Ring Gauge (zero inline style="" for strict CSP) */}
            <div className="relative w-[108px] h-[108px] shrink-0">
              <svg
                viewBox="0 0 112 112"
                className="w-full h-full"
                role="img"
                aria-label={`综合环境评分 ${total} 分`}
              >
                <circle
                  cx={56}
                  cy={56}
                  r={RING_R}
                  fill="none"
                  stroke="var(--border)"
                  strokeWidth={8}
                />
                <circle
                  cx={56}
                  cy={56}
                  r={RING_R}
                  fill="none"
                  stroke={tone.stroke}
                  strokeWidth={8}
                  strokeLinecap="round"
                  strokeDasharray={RING_CIRC.toFixed(2)}
                  strokeDashoffset={ringOffset.toFixed(2)}
                  transform="rotate(-90 56 56)"
                />
                <text
                  x={56}
                  y={55}
                  textAnchor="middle"
                  fontSize={28}
                  fontWeight={700}
                  fill="var(--fg)"
                  className="num"
                >
                  {diagnostics ? total : '--'}
                </text>
                <text
                  x={56}
                  y={73}
                  textAnchor="middle"
                  fontSize={10}
                  fill="var(--fg-muted)"
                >
                  综合评分 / 100
                </text>
              </svg>
            </div>

            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${tone.pill}`}>
                  {score?.grade ?? '正在体检...'}
                </span>
                <span className="text-[11px] text-[var(--fg-muted)] num">
                  {isActive
                    ? `隔离运行 ${formatUptime(status?.uptimeSeconds ?? 0)}`
                    : '未开启隔离'}
                </span>
              </div>

              <div className="text-xs text-[var(--fg-muted)] leading-relaxed">
                {diagnostics
                  ? diagnostics.isolationActive
                    ? `防火墙已锁死物理直连 · ${diagnostics.ipAttributes.countryName ?? '出口已识别'} · 物理拦截 ${status?.firewallCounters.droppedOutboundPackets ?? 0} 包`
                    : '正常网络模式：公网直连未隔离，点击下方按钮立即进入内核 Fail-Closed 防护。'
                  : '正在并发检测多出口 IP、纯净度、DNS/WebRTC 泄漏与 Claude 可用性...'}
              </div>

              {score && (
                <button
                  type="button"
                  onClick={() => setShowScoreBreakdown((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--accent)] hover:underline cursor-pointer"
                >
                  {showScoreBreakdown ? '收起 6 维评分明细' : '查看 6 维加扣分明细'}
                  {showScoreBreakdown ? (
                    <ChevronUp className="w-3 h-3" />
                  ) : (
                    <ChevronDown className="w-3 h-3" />
                  )}
                </button>
              )}
            </div>
          </div>

          {showScoreBreakdown && score && (
            <div className="pt-2.5 border-t border-[var(--border)] grid grid-cols-2 gap-2 text-[11px]">
              {score.dimensions.map((dim) => (
                <div
                  key={dim.key}
                  className="rounded-lg border border-[var(--border)] bg-[var(--bg)]/50 px-2.5 py-1.5"
                >
                  <div className="flex items-center justify-between gap-1 font-medium">
                    <span className="truncate">{dim.label}</span>
                    <span
                      className={`num shrink-0 ${
                        dim.status === 'good'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : dim.status === 'warn'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {dim.score}/{dim.maxScore}
                    </span>
                  </div>
                  <div className="text-[10px] text-[var(--fg-muted)] truncate mt-0.5">
                    {dim.detail}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Action toolbar */}
          <div className="pt-2.5 border-t border-[var(--border)] flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy || isActive}
              onClick={() => void onEnable()}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium bg-[var(--accent)] text-[var(--accent-fg)] shadow-xs hover:opacity-95 disabled:opacity-65 cursor-pointer disabled:cursor-not-allowed transition"
            >
              {transitionProgress?.action === 'enabling' ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Power className="w-3.5 h-3.5" />
              )}
              {transitionProgress?.action === 'enabling'
                ? `开启隔离中 (${transitionProgress.step}/${transitionProgress.totalSteps})`
                : isActive
                  ? '严格隔离中'
                  : '启动严格隔离'}
            </button>

            <button
              type="button"
              disabled={busy || !isActive}
              onClick={() => void onRotate()}
              className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium bg-[var(--surface)] border border-[var(--border)] hover:bg-[var(--surface-muted)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed transition"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${transitionProgress?.action === 'rotating' ? 'animate-spin' : ''}`}
              />
              {transitionProgress?.action === 'rotating' ? '热切换中...' : '热切'}
            </button>

            <button
              type="button"
              disabled={busy || !isBlocked}
              onClick={() => void onDisable()}
              className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-rose-600 dark:text-rose-300 hover:bg-rose-100 disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed transition"
            >
              {transitionProgress?.action === 'disabling' && (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              )}
              {transitionProgress?.action === 'disabling' ? '正在恢复...' : '关闭恢复'}
            </button>

            <div className="ml-auto flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => onToggleHideIp(!hideIp)}
                title="隐藏或显示出口 IP（隐私保护）"
                className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-xs border border-[var(--border)] bg-[var(--surface)] hover:bg-[var(--surface-muted)] cursor-pointer"
              >
                {hideIp ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{hideIp ? '已隐藏 IP' : '隐藏 IP'}</span>
              </button>
              <button
                type="button"
                disabled={diagnosticsBusy}
                onClick={() => void onRunDiagnostics()}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs border border-[var(--border)] bg-[var(--surface)] hover:bg-[var(--surface-muted)] disabled:opacity-50 cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${diagnosticsBusy ? 'animate-spin' : ''}`} />
                <span>{diagnosticsBusy ? '检测中' : '重新体检'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right: 3-Exit Comparison (China/Direct vs Cloudflare vs Claude AI) + Live Kernel Strip */}
        <div className="xl:col-span-7 rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] flex flex-col justify-between gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-[var(--accent)]" />
              <h2 className="text-sm font-semibold">多出口分流一致性探测（防真 IP 泄漏）</h2>
            </div>
            {diagnostics && (
              <span
                className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${
                  diagnostics.splitLeakDetected
                    ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                    : diagnostics.isolationActive
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                }`}
              >
                {diagnostics.splitLeakDetected
                  ? '警告：检测到分流直连泄漏'
                  : diagnostics.isolationActive
                    ? '三路出口完全收敛 · 零分流泄漏'
                    : '未隔离 · 当前展示直连出口'}
              </span>
            )}
          </div>

          {diagnostics ? (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <ExitCard
                probe={diagnostics.directCnExit}
                hideIp={hideIp}
                highlightWarn={diagnostics.splitLeakDetected}
              />
              <ExitCard
                probe={diagnostics.cloudflareExit}
                hideIp={hideIp}
                highlightWarn={false}
              />
              <ExitCard
                probe={diagnostics.claudeExit}
                hideIp={hideIp}
                highlightWarn={diagnostics.isolationActive && !diagnostics.claudeExit.reachable}
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {['中国 / 直连对照出口', 'Cloudflare 出口 IP', 'Claude AI 出口 IP'].map((l) => (
                <div
                  key={l}
                  className="rounded-lg border border-[var(--border)] bg-[var(--bg)]/60 p-3 text-xs text-[var(--fg-muted)]"
                >
                  <div>{l}</div>
                  <div className="mt-1 font-mono">探测中...</div>
                </div>
              ))}
            </div>
          )}

          {/* Live Kernel + Throughput Footer Bar */}
          <div className="pt-2.5 border-t border-[var(--border)] grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] num">
            <div>
              <span className="text-[var(--fg-muted)] block">Fail-Closed 防火墙</span>
              <span className="font-semibold text-[var(--fg)]">
                {status?.guardState === 'Confirmed'
                  ? '已确认阻断'
                  : status?.guardState === 'Tampered'
                    ? '篡改已自愈'
                    : '未启用'}
              </span>
            </div>
            <div>
              <span className="text-[var(--fg-muted)] block">统一接管 / IPv6</span>
              <span className="font-semibold text-[var(--fg)]">
                {status?.captureState === 'TunReady'
                  ? status.capabilities.platform === 'macos'
                    ? 'utun 就绪'
                    : 'ng0 就绪'
                  : '未启动'}{' '}
                · {diagnostics?.ipv6.exposed ? 'IPv6 暴露' : 'IPv6 已隔离'}
              </span>
            </div>
            <div>
              <span className="text-[var(--fg-muted)] block">当前引擎 / 节点</span>
              <span className="font-semibold text-[var(--fg)] truncate block">
                {status?.activeEngine ?? 'Xray'} · {activeNode?.hopCount && activeNode.hopCount > 1 ? `${activeNode.hopCount}跳链式` : '直出代理'}
              </span>
            </div>
            <div>
              <span className="text-[var(--fg-muted)] block">实时吞吐 / 活动连接</span>
              <span className="font-semibold">
                <span className="text-[var(--dl)]">↓{formatSpeed(connections.totalDownloadBps)}</span>{' '}
                <span className="text-[var(--fg-muted)]">({connections.activeCount})</span>
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Recommendations Strip (if any deduction exists) */}
      {score && score.recommendations.length > 0 && (
        <section className="rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 space-y-1 text-xs">
          <div className="font-semibold text-amber-800 dark:text-amber-200">
            实时优化建议（修复后可进一步提升综合评分）
          </div>
          <ul className="list-disc pl-4 space-y-0.5 text-[var(--fg-muted)]">
            {score.recommendations.map((rec) => (
              <li key={rec}>{rec}</li>
            ))}
          </ul>
        </section>
      )}

      {/* Row 2: Three-Column Detailed Diagnostics (IP Attributes | 5-Risk + DNS/WebRTC | AI Service Availability) */}
      {diagnostics && (
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Card 1: Exit IP Attributes & Claude Support */}
          <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-sm">
                <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
                <span>出口 IP 属性</span>
              </div>
              {diagnostics.ipAttributes.claudeSupportedRegion !== null &&
                diagnostics.ipAttributes.claudeSupportedRegion !== undefined && (
                  <span
                    className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${
                      diagnostics.ipAttributes.claudeSupportedRegion
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                        : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {diagnostics.ipAttributes.claudeSupportedRegion
                      ? 'Claude 支持地区'
                      : '非 Claude 支持地区'}
                  </span>
                )}
            </div>

            <dl className="space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[var(--fg-muted)]">IP 属性</dt>
                <dd>
                  <span
                    className={`px-2 py-0.5 rounded-full font-medium text-[11px] ${
                      ipTypeMeta(diagnostics.ipAttributes.ipType).cls
                    }`}
                  >
                    {ipTypeMeta(diagnostics.ipAttributes.ipType).label}
                  </span>
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[var(--fg-muted)]">归属地 / 城市</dt>
                <dd className="font-medium text-right truncate">
                  {diagnostics.ipAttributes.countryName ?? '未知'}
                  {diagnostics.ipAttributes.city ? ` · ${diagnostics.ipAttributes.city}` : ''}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[var(--fg-muted)]">ASN 自治域</dt>
                <dd className="font-mono num">{diagnostics.ipAttributes.asn ?? '—'}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[var(--fg-muted)]">运营商 (ISP)</dt>
                <dd className="text-right truncate max-w-[190px]">
                  {diagnostics.ipAttributes.isp ?? '—'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[var(--fg-muted)]">出口时区</dt>
                <dd className="font-mono text-[11px]">
                  {diagnostics.ipAttributes.timezone ?? '—'}
                </dd>
              </div>
              {activeNode?.hopCount && activeNode.hopCount > 1 && (
                <div className="pt-2 border-t border-[var(--border)] text-[11px] text-violet-700 dark:text-violet-300">
                  2 跳链式隔离：防火墙仅放行物理首跳{' '}
                  <span className="font-mono">
                    {maskIpForPrivacy(activeNode.chainEntryIp, hideIp)}
                  </span>
                  ，外部站点仅见末端落地住宅 IP。
                </div>
              )}
            </dl>
          </div>

          {/* Card 2: 5-Item Security Risk Detection + DNS & WebRTC Leak */}
          <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm">安全风险与泄露检测</span>
              <span className="text-[11px] text-[var(--fg-muted)]">
                来源：{diagnostics.ipAttributes.sourceProvider}
              </span>
            </div>

            {/* 5 security flags */}
            <div className="grid grid-cols-2 gap-1.5 text-[11px]">
              {(
                [
                  ['VPN 标记', diagnostics.securityFlags.isVpn],
                  ['代理 (Proxy)', diagnostics.securityFlags.isProxy],
                  ['Tor 节点', diagnostics.securityFlags.isTor],
                  ['爬虫 (Crawler)', diagnostics.securityFlags.isCrawler],
                  ['滥用记录', diagnostics.securityFlags.isAbuser],
                ] as const
              ).map(([label, val]) => {
                const pill = flagPill(val);
                return (
                  <div
                    key={label}
                    className="flex items-center justify-between rounded-md border border-[var(--border)] px-2 py-1"
                  >
                    <span className="text-[var(--fg-muted)]">{label}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${pill.cls}`}>
                      {pill.label}
                    </span>
                  </div>
                );
              })}
            </div>

            {/* DNS Leak */}
            <div className="pt-2.5 border-t border-[var(--border)] space-y-1.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium">DNS 泄露检测</span>
                <span
                  className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${
                    diagnostics.dnsLeak.status === 'Safe'
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : diagnostics.dnsLeak.status === 'Leaked'
                        ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                        : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  {diagnostics.dnsLeak.status === 'Safe'
                    ? '无泄漏'
                    : diagnostics.dnsLeak.status === 'Leaked'
                      ? '存在 DNS 泄漏'
                      : '未强制锁闭'}
                </span>
              </div>
              <div className="text-[11px] text-[var(--fg-muted)] flex flex-wrap justify-between gap-1 num">
                <span>
                  DNS 出口：{maskIpForPrivacy(diagnostics.dnsLeak.dnsExitIp, hideIp)}
                  {diagnostics.dnsLeak.dnsExitCountry ? ` (${diagnostics.dnsLeak.dnsExitCountry})` : ''}
                </span>
                <span>物理口阻断：{diagnostics.dnsLeak.physicalDnsBlocked ? '开启' : '关闭'}</span>
              </div>
            </div>

            {/* WebRTC / UDP Leak */}
            <div className="pt-2.5 border-t border-[var(--border)] space-y-1 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium">WebRTC / UDP 泄露检测</span>
                <span
                  className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${
                    diagnostics.webrtcUdp.status === 'Safe' && !webrtcExposed
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  {diagnostics.webrtcUdp.kernelUdpBlocked ? '内核已强阻断' : '未强阻断'}
                </span>
              </div>
              <div className="text-[11px] text-[var(--fg-muted)]">
                {deviceFp.webrtcCandidateIps.length > 0
                  ? `本地 ICE 候选：${deviceFp.webrtcCandidateIps.map((ip) => maskIpForPrivacy(ip, hideIp)).join(', ')}`
                  : diagnostics.webrtcUdp.summary}
              </div>
            </div>
          </div>

          {/* Card 3: Claude / AI Service Availability & Latency */}
          <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-sm">
                <Radio className="w-4 h-4 text-[var(--accent)]" />
                <span>AI 与目标可用性检测</span>
              </div>
              <span className="text-[10px] text-[var(--fg-muted)]">美西 100–240ms 属正常</span>
            </div>

            <div className="space-y-2 text-xs">
              {diagnostics.services.map((svc) => (
                <div
                  key={svc.name}
                  className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg)]/50 px-3 py-2"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {svc.reachable ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                    )}
                    <span className="font-mono font-medium truncate">{svc.name}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 num">
                    <span
                      className={`text-[11px] ${
                        svc.reachable
                          ? 'text-emerald-700 dark:text-emerald-300'
                          : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {svc.verdict}
                    </span>
                    <span className="text-[11px] text-[var(--fg-muted)] w-12 text-right">
                      {svc.latencyMs !== null && svc.latencyMs !== undefined
                        ? `${svc.latencyMs} ms`
                        : '—'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* Row 3: Local Device Environment Consistency & Fingerprint Self-Check */}
      <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Laptop className="w-4 h-4 text-[var(--accent)]" />
            <h3 className="text-sm font-semibold">设备环境一致性与本地指纹自检</h3>
            <span className="text-[11px] text-[var(--fg-muted)]">（100% 本地只读，绝不上传）</span>
            {ipTz && (
              <span
                className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${
                  tzMatched
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                }`}
              >
                {alignedSession
                  ? `防关联会话已对齐 (${alignedSession.timezone} · ${alignedSession.language})`
                  : tzMatched
                    ? `时区一致 (${deviceFp.timezone})`
                    : `时区不匹配：本机 ${deviceFp.timezone} ≠ 出口 ${ipTz}`}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {onLaunchAlignedBrowser && (
              <button
                type="button"
                onClick={() => void onLaunchAlignedBrowser()}
                title="不修改宿主机真实系统时间与字体，为独立浏览器原生覆写系统时区/偏移、语言并屏蔽中文字体探测"
                className="inline-flex items-center gap-1 rounded-lg bg-[var(--accent)] text-[var(--accent-fg)] px-2.5 py-1 text-xs font-medium hover:opacity-95 cursor-pointer"
              >
                <ExternalLink className="w-3 h-3" />
                启动防关联浏览器（对齐时区/语言/字体）
              </button>
            )}
            {onLaunchAlignedTerminal && (
              <button
                type="button"
                onClick={() => void onLaunchAlignedTerminal()}
                title="打开已临时注入出口 TZ 与 LANG 环境变量的终端窗口（供 Claude Code / CLI 使用）"
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-xs hover:bg-[var(--surface-muted)] cursor-pointer"
              >
                <Terminal className="w-3 h-3" />
                防关联终端
              </button>
            )}
            {alignedSession && onClearAlignedSession && (
              <button
                type="button"
                onClick={onClearAlignedSession}
                className="text-[11px] text-[var(--fg-muted)] hover:underline cursor-pointer"
              >
                切回本机真实视图
              </button>
            )}
            <button
              type="button"
              onClick={() => setShowFingerprintDetail((v) => !v)}
              className="inline-flex items-center gap-1 text-xs text-[var(--fg-muted)] hover:text-[var(--fg)] cursor-pointer"
            >
              {showFingerprintDetail ? '收起指纹项' : '展开 WebGL / Canvas 等 8 项'}
              {showFingerprintDetail ? (
                <ChevronUp className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
        </div>

        <div className="text-[11px] text-[var(--fg-muted)] flex flex-wrap items-center justify-between gap-2 rounded-lg bg-[var(--bg)]/60 border border-[var(--border)] px-3 py-2">
          <span>
            真实系统环境：<code className="font-mono">{deviceFp.timezone}</code> ·{' '}
            <code className="font-mono">{deviceFp.language}</code>（始终保持不修改）
          </span>
          <span>
            防关联启动器在引擎底层对齐{' '}
            <code className="font-mono">{ipTz ?? 'America/Los_Angeles'}</code> 时区偏移、语言并屏蔽中文字体枚举
          </span>
        </div>

        {showFingerprintDetail && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs pt-1">
            {(
              [
                ['本机时区', deviceFp.timezone],
                ['系统语言', deviceFp.language],
                ['操作系统 / 引擎', deviceFp.osBrowser],
                ['触屏支持', deviceFp.touchSupport],
                ['网络类型', deviceFp.networkType],
                ['Do Not Track', deviceFp.doNotTrack],
                ['WebGL 渲染器', deviceFp.webglRenderer],
                ['Canvas 指纹摘要', deviceFp.canvasHash],
              ] as const
            ).map(([k, v]) => (
              <div
                key={k}
                className="rounded-lg border border-[var(--border)] bg-[var(--bg)]/50 px-3 py-2"
              >
                <div className="text-[10px] text-[var(--fg-muted)]">{k}</div>
                <div className="font-mono text-[11px] mt-0.5 truncate" title={v}>
                  {v}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Row 4: Local Exit IP History (100% private local storage) */}
      <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-[var(--accent)]" />
            <h3 className="text-sm font-semibold">出口 IP 历史变动记录</h3>
            <span className="text-[11px] text-[var(--fg-muted)] num">
              {ipHistory.length} 条记录 · 仅存本机，100% 隐私友好
            </span>
          </div>
          {ipHistory.length > 0 && (
            <button
              type="button"
              onClick={() => void onClearHistory()}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] px-2.5 py-1 text-xs text-[var(--fg-muted)] hover:text-rose-600 hover:border-rose-300 cursor-pointer"
            >
              <Trash2 className="w-3 h-3" />
              清除记录
            </button>
          )}
        </div>

        {ipHistory.length === 0 ? (
          <div className="text-xs text-[var(--fg-muted)] py-3 text-center">
            暂无本地出口 IP 历史记录。
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-[11px] text-[var(--fg-muted)]">
                  <th className="py-1.5 pr-3 font-medium">时间</th>
                  <th className="py-1.5 px-3 font-medium">出口 IP</th>
                  <th className="py-1.5 px-3 font-medium">归属 / 属性</th>
                  <th className="py-1.5 px-3 font-medium">节点 / 引擎</th>
                  <th className="py-1.5 pl-3 font-medium text-right">综合评分</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]/60">
                {ipHistory.slice(0, 6).map((item) => {
                  const meta = ipTypeMeta(item.ipType);
                  const tc = tierColor(item.tier);
                  return (
                    <tr key={item.id}>
                      <td className="py-2 pr-3 font-mono text-[11px] text-[var(--fg-muted)] num whitespace-nowrap">
                        {item.checkedAtLabel}
                      </td>
                      <td className="py-2 px-3 font-mono font-medium num whitespace-nowrap">
                        {maskIpForPrivacy(item.exitIp, hideIp)}
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <span className="mr-1.5">
                          {item.countryCode ?? '—'}
                          {item.city ? ` · ${item.city}` : ''}
                        </span>
                        <span className={`text-[10px] px-1.5 py-0.5 rounded ${meta.cls}`}>
                          {meta.label}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-[var(--fg-muted)] truncate max-w-[200px]">
                        {item.nodeName ?? item.engine} ({item.phase === 'Active' ? '隔离态' : '直连'})
                      </td>
                      <td className={`py-2 pl-3 text-right font-semibold num ${tc.text}`}>
                        {item.score} 分
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
