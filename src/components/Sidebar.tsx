import {
  Activity,
  ChevronRight,
  FileText,
  Gauge,
  Globe,
  Network,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { NavTab, SanitizedNodeSummary, StatusSnapshot } from '../lib/types';
import { formatUptime } from '../lib/format';

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  status: StatusSnapshot | null;
  activeNode: SanitizedNodeSummary | null;
  activeConnectionsCount: number;
  blockedCount: number;
  isMock: boolean;
}

interface NavItemDef {
  id: NavTab;
  label: string;
  icon: typeof Gauge;
  badge?: number;
}

export function Sidebar({
  activeTab,
  onSelectTab,
  status,
  activeNode,
  activeConnectionsCount,
  blockedCount,
  isMock,
}: SidebarProps) {
  const primaryItems: NavItemDef[] = [
    { id: 'overview', label: '概览', icon: Gauge },
    { id: 'proxies', label: '代理与节点', icon: Globe },
    { id: 'connections', label: '连接', icon: Activity, badge: activeConnectionsCount },
  ];

  const secondaryItems: NavItemDef[] = [
    { id: 'lan', label: '局域网与放行', icon: Network },
    { id: 'audit', label: '安全体检', icon: ShieldCheck, badge: blockedCount > 0 ? blockedCount : undefined },
    { id: 'logs', label: '日志', icon: FileText },
  ];

  const isActive = status?.phase === 'Active';
  const isFaulted = status?.phase === 'Faulted';
  const dotClass = isFaulted
    ? 'bg-rose-500'
    : isActive
      ? 'bg-emerald-500'
      : 'bg-slate-400';
  const stateLabel = isFaulted
    ? '故障保持阻断'
    : isActive
      ? '运行中'
      : '未隔离';

  const renderItem = (item: NavItemDef) => {
    const Icon = item.icon;
    const selected = activeTab === item.id;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onSelectTab(item.id)}
        className={`w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-[13px] cursor-pointer transition ${
          selected
            ? 'bg-[var(--surface)] text-[var(--fg)] font-medium shadow-[0_1px_2px_rgba(15,23,42,0.06)] border border-[var(--border)]'
            : 'text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] border border-transparent'
        }`}
      >
        <span className="flex items-center gap-2.5 min-w-0">
          <Icon
            className={`w-4 h-4 shrink-0 ${
              selected ? 'text-[var(--accent)]' : 'text-[var(--fg-muted)]'
            }`}
          />
          <span className="truncate">{item.label}</span>
        </span>
        {item.badge !== undefined && item.badge > 0 && (
          <span
            className={`text-[11px] num px-1.5 py-0.5 rounded-md ${
              selected
                ? 'text-[var(--accent)] bg-[var(--accent-soft)] font-medium'
                : 'text-[var(--fg-muted)]'
            }`}
          >
            {item.badge}
          </span>
        )}
      </button>
    );
  };

  return (
    <aside className="w-[216px] shrink-0 bg-[var(--sidebar-bg)] border-r border-[var(--border)] flex flex-col select-none">
      {/* Brand header */}
      <div className="h-14 px-4 flex items-center gap-2.5">
        <div className="w-7 h-7 rounded-lg bg-[#162032] dark:bg-teal-500/20 dark:border dark:border-teal-400/30 text-white dark:text-teal-300 flex items-center justify-center shadow-xs">
          <Shield className="w-4 h-4" />
        </div>
        <div className="min-w-0">
          <div className="text-[15px] font-semibold tracking-tight leading-none">NetGuard</div>
          <div className="text-[10px] text-[var(--fg-muted)] mt-0.5 truncate">
            Fail-Closed 网络隔离
          </div>
        </div>
      </div>

      {/* Navigation groups */}
      <nav className="flex-1 px-2.5 py-2 space-y-1 overflow-y-auto" aria-label="主导航">
        <div className="space-y-0.5">{primaryItems.map(renderItem)}</div>
        <div className="my-2.5 mx-2 border-t border-[var(--border)]" />
        <div className="space-y-0.5">{secondaryItems.map(renderItem)}</div>
      </nav>

      {/* Bottom docked status card */}
      <div className="p-2.5">
        <button
          type="button"
          onClick={() => onSelectTab('proxies')}
          className="w-full text-left rounded-xl bg-[var(--surface)] border border-[var(--border)] p-3 shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:border-[var(--border-strong)] cursor-pointer transition space-y-2"
        >
          <div className="flex items-center justify-between gap-1.5">
            <span className="text-xs font-semibold truncate">
              {activeNode?.name ?? `${status?.activeEngine ?? 'Xray'} 引擎`}
            </span>
            <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--fg-muted)]" />
          </div>
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="inline-flex items-center gap-1.5 text-[var(--fg-muted)]">
              <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} />
              <span>{stateLabel}</span>
            </span>
            <span className="flex items-center gap-1.5 num text-[var(--fg-muted)]">
              <span>{isActive ? formatUptime(status?.uptimeSeconds ?? 0) : status?.activeEngine ?? 'Xray'}</span>
              {isMock && (
                <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-300 font-medium text-[10px]">
                  模拟
                </span>
              )}
            </span>
          </div>
        </button>
      </div>
    </aside>
  );
}
