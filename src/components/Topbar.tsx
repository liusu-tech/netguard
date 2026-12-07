import { Bell, Loader2, Moon, Search, Sun } from 'lucide-react';
import type { IsolationTransitionProgress, NavTab, StatusSnapshot } from '../lib/types';
import { formatSpeed } from '../lib/format';

interface TopbarProps {
  activeTab: NavTab;
  status: StatusSnapshot | null;
  totalDownloadBps: number;
  totalUploadBps: number;
  blockedAlerts: number;
  busy: boolean;
  transitionProgress?: IsolationTransitionProgress | null;
  dark: boolean;
  onToggleDark: () => void;
  onQuickSearch: () => void;
  onOpenAlerts: () => void;
  onSelectMode: (mode: 'strict' | 'lan' | 'normal') => void;
}

const TAB_TITLES: Record<NavTab, string> = {
  overview: '概览',
  proxies: '代理与节点',
  connections: '连接',
  lan: '局域网与放行',
  audit: '安全体检',
  logs: '日志',
};

export function Topbar({
  activeTab,
  status,
  totalDownloadBps,
  totalUploadBps,
  blockedAlerts,
  busy,
  transitionProgress = null,
  dark,
  onToggleDark,
  onQuickSearch,
  onOpenAlerts,
  onSelectMode,
}: TopbarProps) {
  const isActive = status?.phase === 'Active';
  const isFaulted = status?.phase === 'Faulted';
  const currentMode: 'strict' | 'lan' | 'normal' = !isActive
    ? 'normal'
    : status?.lanPolicy.mode === 'InboundRemoteOnly'
      ? 'strict'
      : 'lan';

  return (
    <header className="h-14 shrink-0 bg-[var(--surface)] border-b border-[var(--border)] px-6 flex items-center justify-between gap-4">
      <div className="flex items-center gap-2.5 min-w-0">
        <h1 className="text-[15px] font-semibold tracking-tight truncate">
          {TAB_TITLES[activeTab]}
        </h1>
        {status && (
          <span className="hidden sm:inline-flex items-center text-[11px] text-[var(--fg-muted)] px-2 py-0.5 rounded-md bg-[var(--surface-muted)] num">
            v{status.policyVersion} · {status.activeEngine}
          </span>
        )}
      </div>

      <div className="flex items-center gap-2.5">
        {/* Status & live throughput capsule */}
        <div className="hidden md:flex items-center gap-3 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] px-3 py-1.5 text-xs num">
          <span className="inline-flex items-center gap-1.5 text-[var(--fg-muted)]">
            {transitionProgress ? (
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-sky-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-sky-500" />
              </span>
            ) : (
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isFaulted ? 'bg-rose-500' : isActive ? 'bg-emerald-500' : 'bg-slate-400'
                }`}
              />
            )}
            <span className="font-medium text-[var(--fg)]">
              {transitionProgress
                ? transitionProgress.action === 'enabling'
                  ? `开启中 (${transitionProgress.step}/${transitionProgress.totalSteps})`
                  : transitionProgress.action === 'rotating'
                    ? '热切换中...'
                    : '正在恢复...'
                : isFaulted
                  ? '故障阻断'
                  : isActive
                    ? '已隔离'
                    : '未连接'}
            </span>
          </span>
          <span className="h-3 w-px bg-[var(--border-strong)]" />
          <span className="text-[var(--dl)] font-medium">↓ {formatSpeed(totalDownloadBps)}</span>
          <span className="text-[var(--ul)] font-medium">↑ {formatSpeed(totalUploadBps)}</span>
        </div>

        {/* Search shortcut */}
        <button
          type="button"
          onClick={onQuickSearch}
          aria-label="搜索连接"
          title="搜索连接（主机、进程、规则）"
          className="p-2 rounded-lg text-[var(--fg-muted)] hover:bg-[var(--surface-muted)] hover:text-[var(--fg)] cursor-pointer transition"
        >
          <Search className="w-4 h-4" />
        </button>

        {/* Alerts bell with count */}
        <button
          type="button"
          onClick={onOpenAlerts}
          aria-label="查看安全拦截事件"
          title="查看安全拦截与审计日志"
          className="relative p-2 rounded-lg text-[var(--fg-muted)] hover:bg-[var(--surface-muted)] hover:text-[var(--fg)] cursor-pointer transition"
        >
          <Bell className="w-4 h-4" />
          {blockedAlerts > 0 && (
            <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-[var(--accent)] text-[var(--accent-fg)] text-[10px] font-semibold flex items-center justify-center num">
              {blockedAlerts > 99 ? '99+' : blockedAlerts}
            </span>
          )}
        </button>

        {/* Theme toggle */}
        <button
          type="button"
          onClick={onToggleDark}
          aria-label="切换明暗主题"
          className="p-2 rounded-lg text-[var(--fg-muted)] hover:bg-[var(--surface-muted)] hover:text-[var(--fg)] cursor-pointer transition"
        >
          {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>

        {/* 3-way segmented isolation mode pill */}
        <div
          className="inline-flex items-center rounded-lg bg-[var(--surface-muted)] p-0.5 border border-[var(--border)] text-xs"
          role="group"
          aria-label="隔离模式切换"
        >
          {(
            [
              ['strict', '严格隔离'],
              ['lan', '含局域网'],
              ['normal', '正常网络'],
            ] as const
          ).map(([mode, label]) => {
            const active = currentMode === mode;
            const switchingThis =
              (transitionProgress?.action === 'enabling' && mode !== 'normal' && !isActive) ||
              (transitionProgress?.action === 'disabling' && mode === 'normal');
            return (
              <button
                key={mode}
                type="button"
                disabled={busy}
                onClick={() => onSelectMode(mode)}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md cursor-pointer transition disabled:opacity-60 ${
                  active
                    ? 'bg-[var(--surface)] text-[var(--fg)] font-medium shadow-[0_1px_2px_rgba(15,23,42,0.08)]'
                    : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
                }`}
              >
                {switchingThis && <Loader2 className="w-3 h-3 animate-spin text-[var(--accent)]" />}
                {label}
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
}
