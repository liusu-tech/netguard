import { useState } from 'react';
import { Monitor, Plus, ShieldCheck, Trash2, Wifi, X } from 'lucide-react';
import type {
  LanAccessMode,
  LanDirection,
  LanExclusionRule,
  LanPolicy,
  LanPortSpec,
  LanProto,
  RemoteSessionWarning,
} from '../lib/types';

interface Props {
  lanPolicy: LanPolicy;
  lanRemoteCidrs: string[];
  remoteSessionWarnings: RemoteSessionWarning[];
  busy: boolean;
  onUpdate: (next: LanPolicy) => Promise<boolean>;
}

const PRESET_PORTS: Array<{ port: number; label: string }> = [
  { port: 22, label: 'SSH 22' },
  { port: 3389, label: 'RDP 3389' },
  { port: 3390, label: 'GNOME 3390' },
  { port: 5900, label: 'VNC 5900' },
  { port: 445, label: 'SMB 445' },
  { port: 8080, label: 'HTTP 8080' },
];

const MODE_OPTIONS: Array<{ value: LanAccessMode; title: string; desc: string }> = [
  {
    value: 'InboundRemoteOnly',
    title: '仅入站远程管理',
    desc: '最严格：仅允许同网段回包访问本机远程端口，阻断主动连接其他局域网电脑。',
  },
  {
    value: 'AllowListedPeers',
    title: '指定电脑 / 规则（推荐）',
    desc: '放行本机远程端口 + 下方显式添加的其他电脑 IP、NAS 或私网网段。',
  },
  {
    value: 'AllowLocalSubnet',
    title: '同网段局域网互通',
    desc: '允许与直连私网内全部电脑双向通信，仍默认强制阻断物理口 DNS 防泄漏。',
  },
];

function directionLabel(dir: LanDirection): string {
  switch (dir) {
    case 'Bidirectional':
      return '双向';
    case 'Outbound':
      return '仅访问对方';
    case 'InboundReply':
      return '仅入站回包';
  }
}

function portsLabel(spec: LanPortSpec): string {
  switch (spec.kind) {
    case 'any':
      return '全部端口';
    case 'ports':
      return `端口 ${spec.ports.join(', ')}`;
    case 'range':
      return `端口 ${spec.start}-${spec.end}`;
  }
}

function parsePortSpecInput(raw: string): LanPortSpec | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '*' || trimmed.toLowerCase() === 'any') {
    return { kind: 'any' };
  }
  const rangeMatch = /^(\d{1,5})\s*-\s*(\d{1,5})$/.exec(trimmed);
  if (rangeMatch) {
    const start = Number(rangeMatch[1]);
    const end = Number(rangeMatch[2]);
    if (start >= 1 && end <= 65535 && start <= end) {
      return { kind: 'range', start, end };
    }
    return null;
  }
  const parts = trimmed
    .split(/[,，\s]+/)
    .filter(Boolean)
    .map(Number);
  if (parts.length === 0 || parts.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
    return null;
  }
  return { kind: 'ports', ports: Array.from(new Set(parts)).sort((a, b) => a - b) };
}

export function LanPolicyCard({
  lanPolicy,
  lanRemoteCidrs,
  remoteSessionWarnings,
  busy,
  onUpdate,
}: Props) {
  const [customPortInput, setCustomPortInput] = useState('');
  const [showAddRule, setShowAddRule] = useState(false);
  const [ruleLabel, setRuleLabel] = useState('');
  const [ruleCidr, setRuleCidr] = useState('');
  const [ruleDirection, setRuleDirection] = useState<LanDirection>('Bidirectional');
  const [ruleProto, setRuleProto] = useState<LanProto>('Tcp');
  const [rulePortsText, setRulePortsText] = useState('22, 3389, 445');
  const [formError, setFormError] = useState<string | null>(null);

  const toggleInboundPort = (port: number) => {
    const exists = lanPolicy.inboundRemotePorts.includes(port);
    const nextPorts = exists
      ? lanPolicy.inboundRemotePorts.filter((p) => p !== port)
      : [...lanPolicy.inboundRemotePorts, port].sort((a, b) => a - b);
    void onUpdate({ ...lanPolicy, inboundRemotePorts: nextPorts });
  };

  const addCustomInboundPort = () => {
    const num = Number(customPortInput.trim());
    if (!Number.isInteger(num) || num < 1 || num > 65535) {
      setFormError('请输入 1–65535 之间的有效端口号');
      return;
    }
    setFormError(null);
    setCustomPortInput('');
    if (!lanPolicy.inboundRemotePorts.includes(num)) {
      void onUpdate({
        ...lanPolicy,
        inboundRemotePorts: [...lanPolicy.inboundRemotePorts, num].sort((a, b) => a - b),
      });
    }
  };

  const handleAddRule = async () => {
    const label = ruleLabel.trim();
    const targetCidr = ruleCidr.trim();
    if (!label) {
      setFormError('请填写目标设备名称（如“办公室开发机”或“群晖 NAS”）');
      return;
    }
    if (!targetCidr) {
      setFormError('请填写目标私网 IP 或网段（如 192.168.1.88 或 10.20.0.0/24）');
      return;
    }
    const parsedPorts = parsePortSpecInput(rulePortsText);
    if (!parsedPorts) {
      setFormError('端口格式无效：留空或填 * 表示全部，或填 22,445 / 8000-8999');
      return;
    }
    setFormError(null);
    const nextRule: LanExclusionRule = {
      id: `lan-${Date.now().toString(36)}`,
      label,
      targetCidr,
      direction: ruleDirection,
      proto: ruleProto,
      ports: parsedPorts,
      enabled: true,
    };
    const nextMode: LanAccessMode =
      lanPolicy.mode === 'InboundRemoteOnly' ? 'AllowListedPeers' : lanPolicy.mode;
    const ok = await onUpdate({
      ...lanPolicy,
      mode: nextMode,
      customRules: [...lanPolicy.customRules, nextRule],
    });
    if (ok) {
      setRuleLabel('');
      setRuleCidr('');
      setRulePortsText('22, 3389, 445');
      setShowAddRule(false);
    }
  };

  const toggleRule = (id: string) => {
    const nextRules = lanPolicy.customRules.map((r) =>
      r.id === id ? { ...r, enabled: !r.enabled } : r,
    );
    void onUpdate({ ...lanPolicy, customRules: nextRules });
  };

  const removeRule = (id: string) => {
    const nextRules = lanPolicy.customRules.filter((r) => r.id !== id);
    void onUpdate({ ...lanPolicy, customRules: nextRules });
  };

  return (
    <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-5 shadow-xs space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] pb-3">
        <div className="flex items-center gap-2">
          <Wifi className="w-4 h-4 text-[var(--accent)]" />
          <h2 className="text-sm font-semibold">局域网连接排除与防锁死策略（其他电脑 / 自定义端口）</h2>
        </div>
        <div className="text-xs text-[var(--fg-muted)]">
          直连私网网段：
          <span className="font-mono text-[var(--fg)] ml-1">
            {lanRemoteCidrs.length > 0 ? lanRemoteCidrs.join(', ') : '自动探测'}
          </span>
        </div>
      </div>

      {/* Mode Selector */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
        {MODE_OPTIONS.map((opt) => {
          const active = lanPolicy.mode === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              disabled={busy}
              onClick={() => void onUpdate({ ...lanPolicy, mode: opt.value })}
              className={`text-left rounded-lg border p-3 cursor-pointer transition disabled:opacity-50 ${
                active
                  ? 'border-[var(--accent)] bg-[var(--surface-muted)] ring-1 ring-[var(--accent)]/30'
                  : 'border-[var(--border)] hover:bg-[var(--surface-muted)]/60'
              }`}
            >
              <div className="text-xs font-semibold">{opt.title}</div>
              <div className="text-[11px] text-[var(--fg-muted)] mt-1 leading-relaxed">
                {opt.desc}
              </div>
            </button>
          );
        })}
      </div>

      {/* Inbound Remote Ports on This Computer */}
      <div className="space-y-2">
        <div className="text-xs font-medium text-[var(--fg-muted)]">
          本机允许局域网入站访问的端口（不仅限于 22 端口，可自由增删）
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {PRESET_PORTS.map((preset) => {
            const active = lanPolicy.inboundRemotePorts.includes(preset.port);
            return (
              <button
                key={preset.port}
                type="button"
                disabled={busy}
                onClick={() => toggleInboundPort(preset.port)}
                className={`px-2.5 py-1 rounded-full text-xs border cursor-pointer transition ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)] font-medium'
                    : 'border-[var(--border)] bg-[var(--bg)] text-[var(--fg-muted)] hover:text-[var(--fg)]'
                }`}
              >
                {preset.label}
              </button>
            );
          })}
          {lanPolicy.inboundRemotePorts
            .filter((p) => !PRESET_PORTS.some((pr) => pr.port === p))
            .map((port) => (
              <span
                key={port}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs border border-[var(--accent)] bg-[var(--accent)]/15 text-[var(--accent)] font-medium num"
              >
                端口 {port}
                <button
                  type="button"
                  disabled={busy}
                  aria-label={`移除端口 ${port}`}
                  onClick={() => toggleInboundPort(port)}
                  className="hover:opacity-75 cursor-pointer"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
          <div className="inline-flex items-center gap-1.5 ml-auto">
            <input
              type="text"
              value={customPortInput}
              onChange={(e) => setCustomPortInput(e.target.value)}
              placeholder="自定义端口如 2222"
              className="w-32 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1 text-xs num focus:outline-none focus:border-[var(--accent)]"
            />
            <button
              type="button"
              disabled={busy}
              onClick={addCustomInboundPort}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs font-medium hover:opacity-90 cursor-pointer"
            >
              添加端口
            </button>
          </div>
        </div>
      </div>

      {/* Custom LAN Computers / Subnets */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--fg-muted)]">
            <Monitor className="w-3.5 h-3.5 text-[var(--accent)]" />
            <span>局域网其他电脑 / NAS / 私网网段排除规则（支持实时热更新）</span>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setFormError(null);
              setShowAddRule((v) => !v);
            }}
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs font-medium cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            添加局域网电脑 / 网段
          </button>
        </div>

        {formError && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            {formError}
          </div>
        )}

        {showAddRule && (
          <div className="rounded-lg border border-[var(--accent)]/50 bg-[var(--bg)] p-3.5 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2.5 text-xs">
              <label className="space-y-1">
                <span className="text-[var(--fg-muted)]">设备 / 规则名称</span>
                <input
                  type="text"
                  value={ruleLabel}
                  onChange={(e) => setRuleLabel(e.target.value)}
                  placeholder="如：Mac Studio / 测试机"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--fg-muted)]">私网 IP 或 CIDR（禁止公网）</span>
                <input
                  type="text"
                  value={ruleCidr}
                  onChange={(e) => setRuleCidr(e.target.value)}
                  placeholder="192.168.1.88 或 10.20.0.0/24"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--fg-muted)]">允许端口（* 为全部）</span>
                <input
                  type="text"
                  value={rulePortsText}
                  onChange={(e) => setRulePortsText(e.target.value)}
                  placeholder="22,3389,445 或 8000-8999 或 *"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--fg-muted)]">方向</span>
                <select
                  value={ruleDirection}
                  onChange={(e) => setRuleDirection(e.target.value as LanDirection)}
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5"
                >
                  <option value="Bidirectional">双向（本机 ↔ 对方电脑）</option>
                  <option value="Outbound">仅出站（本机 → 对方电脑）</option>
                  <option value="InboundReply">仅入站回包（对方电脑 → 本机）</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--fg-muted)]">协议</span>
                <select
                  value={ruleProto}
                  onChange={(e) => setRuleProto(e.target.value as LanProto)}
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5"
                >
                  <option value="Tcp">TCP</option>
                  <option value="Udp">UDP</option>
                  <option value="TcpAndUdp">TCP + UDP</option>
                </select>
              </label>
              <div className="flex items-end justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddRule(false)}
                  className="rounded-lg border border-[var(--border)] px-3 py-1.5 text-xs cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleAddRule()}
                  className="rounded-lg bg-[var(--accent)] text-[var(--accent-fg)] px-3.5 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-50"
                >
                  保存并应用
                </button>
              </div>
            </div>
          </div>
        )}

        {lanPolicy.customRules.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[var(--border)] px-3 py-3 text-xs text-[var(--fg-muted)]">
            尚未配置其他局域网电脑规则。点击右上角“添加局域网电脑 / 网段”即可精准放行同局域网设备（如 NAS、另一台开发机、打印机）。
          </div>
        ) : (
          <div className="space-y-2">
            {lanPolicy.customRules.map((rule) => (
              <div
                key={rule.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border)] px-3 py-2 text-xs"
              >
                <label className="flex items-center gap-2.5 cursor-pointer min-w-0">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    disabled={busy}
                    onChange={() => toggleRule(rule.id)}
                    className="accent-[var(--accent)]"
                  />
                  <div className="min-w-0">
                    <div className="font-medium truncate">{rule.label}</div>
                    <div className="text-[11px] text-[var(--fg-muted)] font-mono">
                      {rule.targetCidr} · {directionLabel(rule.direction)} · {rule.proto.toUpperCase()} ·{' '}
                      {portsLabel(rule.ports)}
                    </div>
                  </div>
                </label>
                <button
                  type="button"
                  disabled={busy}
                  aria-label={`删除规则 ${rule.label}`}
                  onClick={() => removeRule(rule.id)}
                  className="p-1.5 rounded hover:bg-rose-500/10 text-[var(--fg-muted)] hover:text-rose-600 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Security Toggles + Active Remote Session Warnings */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-[var(--border)]">
        <div className="space-y-2 text-xs">
          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={lanPolicy.blockLanDns}
              disabled={busy}
              onChange={(e) =>
                void onUpdate({ ...lanPolicy, blockLanDns: e.target.checked })
              }
              className="mt-0.5 accent-[var(--accent)]"
            />
            <span>
              <strong className="inline-flex items-center gap-1 font-medium">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                强制阻断物理口 DNS (UDP/TCP 53 &amp; DoT 853)
              </strong>
              <span className="block text-[11px] text-[var(--fg-muted)]">
                强烈建议保持开启：即便放行整个局域网网段，也绝不向本地路由器泄漏 DNS 查询。
              </span>
            </span>
          </label>
          <label className="flex items-center gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={lanPolicy.allowLanIcmp}
              disabled={busy}
              onChange={(e) =>
                void onUpdate({ ...lanPolicy, allowLanIcmp: e.target.checked })
              }
              className="accent-[var(--accent)]"
            />
            <span>允许对放行的局域网电脑使用 Ping (ICMP) 连通性测试</span>
          </label>
        </div>

        <div className="space-y-1.5 text-xs">
          <div className="font-medium text-[var(--fg-muted)]">当前活跃局域网远程会话预检</div>
          {remoteSessionWarnings.length === 0 ? (
            <div className="text-[var(--fg-muted)]">未检测到活跃入站远程会话。</div>
          ) : (
            remoteSessionWarnings.map((item) => (
              <div
                key={`${item.peerIp}:${item.localPort}`}
                className="flex items-center justify-between rounded-lg border border-[var(--border)] px-3 py-1.5"
              >
                <span className="num">
                  {item.peerIp} → 本机端口 {item.localPort}
                </span>
                <span
                  className={`px-2 py-0.5 rounded-full font-medium ${
                    item.coveredByLanAllowlist
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                  }`}
                >
                  {item.coveredByLanAllowlist ? '已受保护' : '未命中白名单（有断联风险）'}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}
