import { useState } from 'react';
import {
  ArrowRightLeft,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import type { DiscoveredClient } from '../lib/types';

interface Props {
  clients: DiscoveredClient[];
  isActive: boolean;
  busy: boolean;
  restoreExternalTun: boolean;
  onToggleRestoreExternalTun: (val: boolean) => void;
  onRefresh: () => Promise<void>;
  onImport: (clientId: string, nodeNames: string[]) => Promise<boolean>;
}

export function ClientDiscoveryBar({
  clients,
  isActive,
  busy,
  restoreExternalTun,
  onToggleRestoreExternalTun,
  onRefresh,
  onImport,
}: Props) {
  const [expandedClientId, setExpandedClientId] = useState<string | null>(null);
  const [pickedByClient, setPickedByClient] = useState<Record<string, string[]>>({});
  const [scanning, setScanning] = useState(false);
  const [scanFeedback, setScanFeedback] = useState<string | null>(null);
  const [hideOfflineResidual, setHideOfflineResidual] = useState(true);

  const handleRefreshClick = async () => {
    if (scanning || busy) return;
    setScanning(true);
    setScanFeedback(null);
    const minSpin =
      typeof window !== 'undefined'
        ? new Promise((resolve) => window.setTimeout(resolve, 380))
        : Promise.resolve();
    try {
      await Promise.all([onRefresh(), minSpin]);
      const d = new Date();
      const t = [d.getHours(), d.getMinutes(), d.getSeconds()]
        .map((v) => String(v).padStart(2, '0'))
        .join(':');
      setScanFeedback(`已刷新 ${t}`);
    } finally {
      setScanning(false);
    }
  };

  const isClientRunning = (c: DiscoveredClient) =>
    c.displayName.includes('运行中') || c.tunCurrentlyEnabled || c.canAutoHandover;

  const hasOfflineResidual = clients.some((c) => !isClientRunning(c));
  const visibleClients = hideOfflineResidual ? clients.filter(isClientRunning) : clients;

  const togglePick = (clientId: string, nodeName: string) => {
    setPickedByClient((prev) => {
      const current = prev[clientId] ?? [];
      const exists = current.includes(nodeName);
      const next = exists
        ? current.filter((n) => n !== nodeName)
        : [...current, nodeName].slice(0, 8);
      return { ...prev, [clientId]: next };
    });
  };

  return (
    <section className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-xs space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ArrowRightLeft className="w-4 h-4 text-[var(--accent)]" />
          <h2 className="text-sm font-semibold">
            多代理软件无缝兼容 &amp; 一键零泄漏接管
          </h2>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-medium">
            免关原软件 · 独立网段 /2 优先路由 · 零直连空窗
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          {scanFeedback && !scanning && (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300 num">
              <CheckCircle2 className="w-3 h-3" />
              {scanFeedback}（共 {visibleClients.length} 项）
            </span>
          )}
          {hasOfflineResidual && (
            <label className="inline-flex items-center gap-1.5 cursor-pointer text-[var(--fg-muted)]">
              <input
                type="checkbox"
                checked={hideOfflineResidual}
                onChange={(e) => setHideOfflineResidual(e.target.checked)}
                className="accent-[var(--accent)]"
              />
              <span>隐藏未运行残留配置</span>
            </label>
          )}
          <label className="inline-flex items-center gap-1.5 cursor-pointer text-[var(--fg-muted)]">
            <input
              type="checkbox"
              checked={restoreExternalTun}
              onChange={(e) => onToggleRestoreExternalTun(e.target.checked)}
              className="accent-[var(--accent)]"
            />
            <span>关闭隔离时自动恢复原软件虚拟网卡</span>
          </label>
          <button
            type="button"
            disabled={busy || scanning}
            onClick={() => void handleRefreshClick()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 hover:bg-[var(--surface-muted)] disabled:opacity-65 cursor-pointer transition"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${scanning ? 'animate-spin text-[var(--accent)]' : ''}`}
            />
            {scanning ? '正在扫描...' : '重新扫描'}
          </button>
        </div>
      </div>

      {visibleClients.length === 0 ? (
        <div className="rounded-lg border border-dashed border-[var(--border)] px-3 py-3 text-xs text-[var(--fg-muted)]">
          未自动扫描到运行中的 Clash Verge / FlClash / Mihomo Party / ClashX Meta / v2rayN / Nekoray 配置，可使用上方「从剪贴板导入」或「手动导入链接 / 配置」。
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {visibleClients.map((client) => {
            const expanded = expandedClientId === client.clientId;
            const activeNode = client.nodes.find((n) => n.isActive) ?? client.nodes[0];
            const selectedNames = pickedByClient[client.clientId] ?? [];
            const running = isClientRunning(client);

            return (
              <div
                key={client.clientId}
                className="rounded-lg border border-[var(--border)] bg-[var(--bg)]/60 p-3 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-sm">{client.displayName}</span>
                      {client.tunCurrentlyEnabled ? (
                        <span className="text-[11px] px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-700 dark:text-sky-300 font-medium">
                          {client.canAutoHandover ? '虚拟网卡运行中 · 可自动交接' : '虚拟网卡运行中'}
                        </span>
                      ) : !running ? (
                        <span
                          title={`本地残留文件路径：${client.configPath}`}
                          className="text-[11px] px-2 py-0.5 rounded-full bg-[var(--surface-muted)] text-[var(--fg-muted)] border border-[var(--border)]"
                        >
                          未运行 · 本地残留配置
                        </span>
                      ) : null}
                      {client.localSocksPort && (
                        <span className="text-[11px] text-[var(--fg-muted)] num">
                          SOCKS :{client.localSocksPort}
                        </span>
                      )}
                    </div>
                    {activeNode && (
                      <div className="text-xs text-[var(--fg-muted)] mt-1 flex flex-wrap items-center gap-1.5">
                        <span>当前节点：</span>
                        <span className="text-[var(--fg)] font-medium truncate max-w-[210px]">
                          {activeNode.name}
                        </span>
                        {activeNode.latencyMs && (
                          <span className="text-[11px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 num">
                            {activeNode.latencyMs} ms
                          </span>
                        )}
                        {activeNode.hopCount > 1 && (
                          <span className="text-[11px] px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-700 dark:text-violet-300">
                            {activeNode.hopCount}跳链式
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {activeNode && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        const ordered = [
                          activeNode.name,
                          ...client.nodes
                            .filter((n) => n.supported && n.name !== activeNode.name)
                            .map((n) => n.name),
                        ].slice(0, 8);
                        void onImport(client.clientId, ordered);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium bg-[var(--accent)] text-[var(--accent-fg)] hover:opacity-95 disabled:opacity-50 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      {isActive
                        ? '同步并准备热切主备节点'
                        : client.nodes.length > 1
                          ? `一键导入主备节点池（${Math.min(8, client.nodes.length)}）`
                          : '一键导入当前节点'}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedClientId(expanded ? null : client.clientId)
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs cursor-pointer"
                  >
                    多选节点（{client.nodes.length}）
                    {expanded ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>

                {expanded && (
                  <div className="pt-2 border-t border-[var(--border)] space-y-2">
                    <div className="max-h-40 overflow-y-auto space-y-1.5 pr-1">
                      {client.nodes.map((node) => {
                        const checked = selectedNames.includes(node.name);
                        return (
                          <label
                            key={`${client.clientId}-${node.index}`}
                            className="flex items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs cursor-pointer"
                          >
                            <span className="flex items-center gap-2 min-w-0">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => togglePick(client.clientId, node.name)}
                                className="accent-[var(--accent)]"
                              />
                              <span className="truncate">{node.name}</span>
                            </span>
                            <span className="flex items-center gap-1.5 shrink-0 text-[11px] text-[var(--fg-muted)] num">
                              {node.hopCount > 1 && (
                                <span className="inline-flex items-center gap-0.5 text-violet-700 dark:text-violet-300">
                                  <ShieldCheck className="w-3 h-3" />
                                  {node.hopCount}跳
                                </span>
                              )}
                              {node.latencyMs ? `${node.latencyMs}ms` : node.protocol.toUpperCase()}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={busy || selectedNames.length === 0}
                        onClick={async () => {
                          const ok = await onImport(client.clientId, selectedNames);
                          if (ok) setExpandedClientId(null);
                        }}
                        className="rounded-lg bg-[var(--accent)] text-[var(--accent-fg)] px-3 py-1 text-xs font-medium disabled:opacity-50 cursor-pointer"
                      >
                        导入所选 {selectedNames.length} 个主备节点
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
