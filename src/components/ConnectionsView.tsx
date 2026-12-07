import { useMemo, useRef, useState, useEffect } from 'react';
import { Pause, Play, Search, ShieldAlert, X } from 'lucide-react';
import { SankeyFlowChart, type SankeySelection } from './SankeyFlowChart';
import { formatBytes, formatDuration, formatSpeed, outboundTagInfo } from '../lib/format';
import type { ConnectionsSnapshot, LiveConnection } from '../lib/types';

type StateFilter = 'Active' | 'Closed' | 'Blocked';
type SortKey = 'speed' | 'traffic' | 'recent';

interface ConnectionsViewProps {
  snapshot: ConnectionsSnapshot;
  paused: boolean;
  focusSearchToken: number;
  initialFilter?: StateFilter;
  onTogglePaused: (paused: boolean) => void;
  onCloseOne: (id: string) => Promise<void>;
  onCloseAll: () => Promise<void>;
}

export function ConnectionsView({
  snapshot,
  paused,
  focusSearchToken,
  initialFilter = 'Active',
  onTogglePaused,
  onCloseOne,
  onCloseAll,
}: ConnectionsViewProps) {
  const [stateFilter, setStateFilter] = useState<StateFilter>(initialFilter);
  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<SortKey>('speed');
  const [sankeySel, setSankeySel] = useState<SankeySelection | null>(null);
  const [selectedConn, setSelectedConn] = useState<LiveConnection | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (focusSearchToken > 0) {
      searchInputRef.current?.focus();
    }
  }, [focusSearchToken]);

  useEffect(() => {
    setStateFilter(initialFilter);
  }, [initialFilter]);

  // Sankey shows active + blocked flows together when viewing Active so user sees isolation in action,
  // or shows strictly the selected tab's flows when viewing Closed/Blocked.
  const sankeyConnections = useMemo(() => {
    if (stateFilter === 'Active') {
      return snapshot.connections.filter((c) => c.state === 'Active' || c.state === 'Blocked');
    }
    return snapshot.connections.filter((c) => c.state === stateFilter);
  }, [snapshot.connections, stateFilter]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = snapshot.connections.filter((c) => {
      if (c.state !== stateFilter) return false;
      if (sankeySel) {
        if (sankeySel.column === 'process' && c.process !== sankeySel.rawKey) return false;
        if (sankeySel.column === 'rule' && c.rule !== sankeySel.rawKey) return false;
        if (sankeySel.column === 'outbound' && c.outbound !== sankeySel.rawKey) return false;
      }
      if (!q) return true;
      return (
        c.host.toLowerCase().includes(q) ||
        c.process.toLowerCase().includes(q) ||
        c.rule.toLowerCase().includes(q) ||
        c.outbound.toLowerCase().includes(q)
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'speed') {
        return b.downloadBps + b.uploadBps - (a.downloadBps + a.uploadBps);
      }
      if (sortBy === 'traffic') {
        return b.downloadBytes + b.uploadBytes - (a.downloadBytes + a.uploadBytes);
      }
      return b.startedAtUnix - a.startedAtUnix;
    });
  }, [snapshot.connections, stateFilter, sankeySel, query, sortBy]);

  return (
    <div className="space-y-4">
      {/* Page header row matching AuraClash screenshot */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">连接</h2>
          <p className="text-xs text-[var(--fg-muted)] mt-0.5">
            点击任意连接查看其进程、隔离策略路径与内核动作，并可一键断开异常会话
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onTogglePaused(!paused)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--surface)] border border-[var(--border)] px-3 py-1.5 text-xs font-medium text-[var(--fg)] hover:bg-[var(--surface-muted)] cursor-pointer transition"
          >
            {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            {paused ? '继续刷新' : '暂停'}
          </button>
          <button
            type="button"
            disabled={snapshot.activeCount === 0}
            onClick={() => void onCloseAll()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 px-3 py-1.5 text-xs font-medium text-rose-600 dark:text-rose-300 hover:bg-rose-100 dark:hover:bg-rose-500/25 disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed transition"
          >
            <X className="w-3.5 h-3.5" />
            全部断开
          </button>
        </div>
      </div>

      {/* 3-Column Interactive Sankey Flow Diagram */}
      <SankeyFlowChart
        connections={sankeyConnections}
        selection={sankeySel}
        onSelect={setSankeySel}
      />

      {/* Connections Table Card */}
      <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] shadow-[0_1px_2px_rgba(15,23,42,0.03)] overflow-hidden">
        {/* Toolbar row */}
        <div className="px-4 py-3 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            {/* State filter pills: 活动 / 已关闭 / 已拦截 */}
            <div className="inline-flex items-center rounded-lg bg-[var(--surface-muted)] p-0.5 border border-[var(--border)] text-xs">
              {(
                [
                  ['Active', '活动', snapshot.activeCount],
                  ['Closed', '已关闭', snapshot.closedCount],
                  ['Blocked', '已拦截', snapshot.blockedCount],
                ] as const
              ).map(([key, label, count]) => {
                const active = stateFilter === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setStateFilter(key)}
                    className={`px-2.5 py-1 rounded-md cursor-pointer transition num ${
                      active
                        ? 'bg-[var(--surface)] text-[var(--fg)] font-medium shadow-xs'
                        : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
                    }`}
                  >
                    {label} <span className="ml-0.5 text-[11px] opacity-80">{count}</span>
                  </button>
                );
              })}
            </div>

            {/* Search input */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--fg-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                ref={searchInputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="主机、进程、规则或出口通道"
                className="w-56 sm:w-64 rounded-lg border border-[var(--border)] bg-[var(--bg)]/60 pl-8 pr-3 py-1.5 text-xs placeholder:text-[var(--fg-muted)] focus:outline-none focus:border-[var(--accent)]"
              />
            </div>

            {/* Active Sankey filter pill */}
            {sankeySel && (
              <button
                type="button"
                onClick={() => setSankeySel(null)}
                className="inline-flex items-center gap-1 rounded-full bg-[var(--accent-soft)] text-[var(--accent)] px-2.5 py-1 text-[11px] font-medium cursor-pointer"
              >
                <span>筛选：{sankeySel.label}</span>
                <X className="w-3 h-3" />
              </button>
            )}
          </div>

          {/* Sort pills: 速率 / 流量 / 最新 */}
          <div className="inline-flex items-center rounded-lg bg-[var(--surface-muted)] p-0.5 border border-[var(--border)] text-xs">
            {(
              [
                ['speed', '速率'],
                ['traffic', '流量'],
                ['recent', '最新'],
              ] as const
            ).map(([key, label]) => {
              const active = sortBy === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSortBy(key)}
                  className={`px-2.5 py-1 rounded-md cursor-pointer transition ${
                    active
                      ? 'bg-[var(--surface)] text-[var(--fg)] font-medium shadow-xs'
                      : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
        </div>

        {/* High-density connection table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[var(--border)] text-[11px] text-[var(--fg-muted)] font-normal">
                <th className="py-2.5 pl-4 pr-3 font-medium">主机</th>
                <th className="py-2.5 px-3 font-medium">进程</th>
                <th className="py-2.5 px-3 font-medium">命中规则</th>
                <th className="py-2.5 px-3 font-medium">链路 / 出口</th>
                <th className="py-2.5 px-3 font-medium text-right">下载速率</th>
                <th className="py-2.5 px-3 font-medium text-right">上传速率</th>
                <th className="py-2.5 px-3 font-medium text-right">流量</th>
                <th className="py-2.5 px-3 font-medium text-right">时长</th>
                <th className="py-2.5 pl-2 pr-4 w-8" aria-label="操作" />
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]/70">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-10 text-center text-[var(--fg-muted)]">
                    没有匹配的连接记录。
                  </td>
                </tr>
              ) : (
                filtered.map((conn) => {
                  const tag = outboundTagInfo(conn.outbound, conn.outboundKind);
                  const isPicked = selectedConn?.id === conn.id;
                  return (
                    <tr
                      key={conn.id}
                      onClick={() => setSelectedConn(isPicked ? null : conn)}
                      className={`cursor-pointer transition ${
                        isPicked
                          ? 'bg-[var(--accent-soft)]/50'
                          : 'hover:bg-[var(--surface-hover)]/70'
                      }`}
                    >
                      <td className="py-3 pl-4 pr-3 font-mono text-[12px] max-w-[260px] truncate">
                        {conn.host}
                      </td>
                      <td className="py-3 px-3 text-[var(--fg)] whitespace-nowrap">
                        {conn.process}
                      </td>
                      <td className="py-3 px-3 text-[var(--fg-muted)] whitespace-nowrap">
                        {conn.rule}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className={`inline-flex items-center justify-center w-4 h-4 rounded-full text-[9px] font-bold shrink-0 ${tag.dotClass}`}
                          >
                            {tag.badge}
                          </span>
                          <span className={`truncate max-w-[200px] ${tag.textClass}`}>
                            {conn.outbound}
                          </span>
                        </span>
                      </td>
                      <td className="py-3 px-3 text-right num font-medium text-[var(--dl)] whitespace-nowrap">
                        {conn.state === 'Active' ? formatSpeed(conn.downloadBps) : '—'}
                      </td>
                      <td className="py-3 px-3 text-right num font-medium text-[var(--ul)] whitespace-nowrap">
                        {conn.state === 'Active' ? formatSpeed(conn.uploadBps) : '—'}
                      </td>
                      <td className="py-3 px-3 text-right num text-[var(--fg)] whitespace-nowrap">
                        {formatBytes(conn.downloadBytes + conn.uploadBytes)}
                      </td>
                      <td className="py-3 px-3 text-right num text-[var(--fg-muted)] whitespace-nowrap">
                        {formatDuration(conn.durationSecs)}
                      </td>
                      <td className="py-3 pl-2 pr-4 text-right">
                        {conn.state === 'Active' && (
                          <button
                            type="button"
                            aria-label={`断开 ${conn.host}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              void onCloseOne(conn.id);
                            }}
                            className="p-1 rounded text-[var(--fg-muted)] hover:text-rose-600 hover:bg-rose-500/10 cursor-pointer transition"
                          >
                            <X className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Inline slide-open detail inspector when user clicks any row */}
        {selectedConn && (
          <div className="border-t border-[var(--border)] bg-[var(--surface-muted)]/60 px-4 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2">
                {selectedConn.outboundKind === 'Blocked' && (
                  <ShieldAlert className="w-4 h-4 text-rose-500 shrink-0" />
                )}
                <span className="font-mono font-semibold text-[var(--fg)] truncate">
                  {selectedConn.host}
                </span>
                <span className="px-1.5 py-0.5 rounded bg-[var(--surface)] border border-[var(--border)] text-[10px]">
                  {selectedConn.protocol}
                </span>
                {selectedConn.pid && (
                  <span className="text-[var(--fg-muted)] num">PID {selectedConn.pid}</span>
                )}
              </div>
              <div className="text-[var(--fg-muted)] flex flex-wrap items-center gap-x-4 gap-y-1 num">
                <span>进程：{selectedConn.process}</span>
                <span>命中策略：{selectedConn.rule}</span>
                <span>出口：{selectedConn.outbound}</span>
                <span>
                  下载 {formatBytes(selectedConn.downloadBytes)} / 上传{' '}
                  {formatBytes(selectedConn.uploadBytes)}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {selectedConn.state === 'Active' && (
                <button
                  type="button"
                  onClick={() => {
                    void onCloseOne(selectedConn.id);
                    setSelectedConn(null);
                  }}
                  className="rounded-lg bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-500/30 px-3 py-1.5 font-medium cursor-pointer"
                >
                  断开该连接
                </button>
              )}
              <button
                type="button"
                onClick={() => setSelectedConn(null)}
                className="rounded-lg bg-[var(--surface)] border border-[var(--border)] px-3 py-1.5 cursor-pointer"
              >
                收起
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
