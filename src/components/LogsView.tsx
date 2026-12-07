import { useState } from 'react';
import type { AuditLogEntry } from '../lib/types';

interface LogsViewProps {
  logs: AuditLogEntry[];
}

const LEVEL_STYLES: Record<AuditLogEntry['level'], { label: string; cls: string }> = {
  info: { label: 'INFO', cls: 'bg-sky-500/15 text-sky-700 dark:text-sky-300' },
  success: { label: 'OK', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  warn: { label: 'WARN', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  error: { label: 'ERR', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
};

export function LogsView({ logs }: LogsViewProps) {
  const [filter, setFilter] = useState<'all' | AuditLogEntry['level']>('all');
  const visible = filter === 'all' ? logs : logs.filter((l) => l.level === filter);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">审计日志</h2>
          <p className="text-xs text-[var(--fg-muted)] mt-0.5">
            脱敏记录 WAL 事务提交、TUN 零泄漏交接、局域网热更新与防篡改自愈事件（永不记录节点凭据）
          </p>
        </div>

        <div className="inline-flex items-center rounded-lg bg-[var(--surface-muted)] p-0.5 border border-[var(--border)] text-xs">
          {(
            [
              ['all', '全部'],
              ['success', '成功'],
              ['warn', '警告'],
              ['error', '错误'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`px-2.5 py-1 rounded-md cursor-pointer transition ${
                filter === key
                  ? 'bg-[var(--surface)] text-[var(--fg)] font-medium shadow-xs'
                  : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] divide-y divide-[var(--border)]/70 overflow-hidden">
        {visible.length === 0 ? (
          <div className="py-10 text-center text-xs text-[var(--fg-muted)]">暂无匹配的日志条目。</div>
        ) : (
          visible.map((entry) => {
            const st = LEVEL_STYLES[entry.level];
            return (
              <div
                key={entry.id}
                className="px-4 py-2.5 flex flex-wrap items-center gap-3 text-xs hover:bg-[var(--surface-hover)]/60"
              >
                <span className="font-mono text-[11px] text-[var(--fg-muted)] num shrink-0">
                  {entry.timestamp}
                </span>
                <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold shrink-0 ${st.cls}`}>
                  {st.label}
                </span>
                <span className="font-mono text-[11px] text-[var(--accent)] shrink-0">
                  [{entry.source}]
                </span>
                <span className="text-[var(--fg)] flex-1 min-w-[200px]">{entry.message}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
