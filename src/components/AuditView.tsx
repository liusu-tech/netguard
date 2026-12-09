import { AlertTriangle, CheckCircle2, RotateCcw, ShieldCheck } from 'lucide-react';
import type { CapabilitySupport, StatusSnapshot } from '../lib/types';

interface AuditViewProps {
  status: StatusSnapshot | null;
  busy: boolean;
  onEmergencyRestore: () => Promise<void>;
}

function capBadge(support: CapabilitySupport): { label: string; cls: string } {
  switch (support) {
    case 'Verified':
      return { label: '已实测验证', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' };
    case 'BestEffort':
      return { label: '尽力兜底', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' };
    case 'Unsupported':
      return { label: '未支持', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' };
  }
}

const INVARIANTS = [
  {
    title: '先锁墙 → 后关外部 TUN → 再启隔离隧道',
    desc: '零直连空窗交接，交接期间无任何公网包可从物理网卡泄漏。',
  },
  {
    title: '2–3 跳住宅链式代理首跳最小放行',
    desc: '内核防火墙仅放行最外层物理中转入口 IP:Port，绝不放行落地住宅节点直连。',
  },
  {
    title: '物理网卡 DNS 53/853 强制阻断优先级最高',
    desc: '即使放行局域网网段或其他电脑，路由器 UDP/TCP 53/853 仍强拦截，防 DNS 泄漏。',
  },
  {
    title: '防篡改看门狗（Watchdog）自动自愈',
    desc: '每 2 秒核验内核表/WFP 过滤器/PF 锚点，检测到外部刷新立即原地恢复 Fail-Closed。',
  },
];

export function AuditView({ status, busy, onEmergencyRestore }: AuditViewProps) {
  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">安全体检</h2>
        <p className="text-xs text-[var(--fg-muted)] mt-0.5">
          核验当前平台的 Fail-Closed 内核保护能力矩阵、安全不变量与应急恢复通道
        </p>
      </div>

      {status && (
        <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
            <h3 className="text-sm font-semibold">
              平台实测保护能力矩阵（
              {status.capabilities.platform === 'macos'
                ? 'macOS'
                : status.capabilities.platform === 'windows'
                  ? 'Windows'
                  : 'Linux'}
              ）
            </h3>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
            {(
              [
                ['运行期防直连', status.capabilities.runtimeBlock],
                ['崩溃保持阻断', status.capabilities.crashFailClosed],
                ['冷启动登录前', status.capabilities.bootPreLogin],
                ['局域网远程保活', status.capabilities.lanRemotePreserve],
                ['隔离态无感热切', status.capabilities.hotEngineSwitch],
                ['容器网络隔离', status.capabilities.containerIsolation],
              ] as const
            ).map(([label, level]) => {
              const badge = capBadge(level);
              return (
                <div
                  key={label}
                  className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--bg)]/50 px-3 py-2.5"
                >
                  <span className="font-medium">{label}</span>
                  <span className={`px-2 py-0.5 rounded-full font-medium text-[11px] ${badge.cls}`}>
                    {badge.label}
                  </span>
                </div>
              );
            })}
          </div>
        </section>
      )}

      <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
        <h3 className="text-sm font-semibold">内核级 Fail-Closed 安全不变量</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {INVARIANTS.map((item) => (
            <div
              key={item.title}
              className="flex items-start gap-2.5 rounded-lg border border-[var(--border)] bg-[var(--bg)]/50 p-3"
            >
              <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
              <div>
                <div className="text-xs font-semibold">{item.title}</div>
                <p className="text-[11px] text-[var(--fg-muted)] mt-0.5">{item.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-xl bg-rose-500/5 border border-rose-500/25 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
          <div>
            <div className="text-xs font-semibold text-rose-700 dark:text-rose-300">
              应急无条件恢复通道（Emergency Restore）
            </div>
            <p className="text-[11px] text-[var(--fg-muted)] mt-0.5">
              如代理节点全部失效且需立刻恢复本机正常网络，可一键强制卸载防火墙表、策略路由与 DNS 锁定。
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void onEmergencyRestore()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 text-white px-3.5 py-2 text-xs font-medium hover:bg-rose-700 disabled:opacity-50 cursor-pointer transition"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          执行应急恢复
        </button>
      </section>
    </div>
  );
}
