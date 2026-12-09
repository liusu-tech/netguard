import { useRef, useState } from 'react';
import {
  CheckCircle2,
  ClipboardPaste,
  Cpu,
  Download,
  FolderOpen,
  Loader2,
  Network,
  Plus,
  RefreshCw,
} from 'lucide-react';
import { ClientDiscoveryBar } from './ClientDiscoveryBar';
import type {
  AccessTier,
  DiscoveredClient,
  EngineInfo,
  EngineKind,
  ImportRequest,
  SanitizedNodeSummary,
} from '../lib/types';

interface ProxiesViewProps {
  engines: EngineInfo[];
  enginesDir: string;
  installingEngine: EngineKind | null;
  clients: DiscoveredClient[];
  nodes: SanitizedNodeSummary[];
  selectedEngine: EngineKind;
  selectedNodeIds: string[];
  isActive: boolean;
  busy: boolean;
  restoreExternalTun: boolean;
  onToggleRestoreExternalTun: (val: boolean) => void;
  onRefreshClients: () => Promise<void>;
  onRefreshEngines: () => Promise<void>;
  onOpenEnginesDir: () => Promise<void>;
  onDownloadEngine: (engine: EngineKind) => Promise<void>;
  onImportFromClient: (clientId: string, nodeNames: string[]) => Promise<boolean>;
  onSelectEngine: (engine: EngineKind) => void;
  onToggleNode: (id: string) => void;
  onImportNodes: (req: ImportRequest) => Promise<boolean>;
  onImportFromClipboard: (sourceFormat: ImportRequest['sourceFormat']) => Promise<boolean>;
  onApplyHotSwitch: () => Promise<void>;
}

function tierBadge(tier: AccessTier): { text: string; cls: string } {
  switch (tier) {
    case 'Level1Managed':
      return {
        text: 'Level 1 · 托管编译',
        cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
      };
    case 'Level2CustomSandbox':
      return {
        text: 'Level 2 · 自定义沙箱',
        cls: 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
      };
    case 'Level3ExternalCompat':
      return {
        text: 'Level 3 · 外部兼容',
        cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
      };
  }
}

export function ProxiesView({
  engines,
  enginesDir,
  installingEngine,
  clients,
  nodes,
  selectedEngine,
  selectedNodeIds,
  isActive,
  busy,
  restoreExternalTun,
  onToggleRestoreExternalTun,
  onRefreshClients,
  onRefreshEngines,
  onOpenEnginesDir,
  onDownloadEngine,
  onImportFromClient,
  onSelectEngine,
  onToggleNode,
  onImportNodes,
  onImportFromClipboard,
  onApplyHotSwitch,
}: ProxiesViewProps) {
  const [showImport, setShowImport] = useState(false);
  const [importFormat, setImportFormat] = useState<ImportRequest['sourceFormat']>('v2ray_uri');
  // 使用非受控 DOM 引用代替 React State，读取后立即清空输入框，防止明文节点凭据驻留在 React 组件状态树。
  const importTextareaRef = useRef<HTMLTextAreaElement>(null);

  const handleImportSubmit = async () => {
    const raw = importTextareaRef.current?.value ?? '';
    if (importTextareaRef.current) {
      importTextareaRef.current.value = '';
    }
    const ok = await onImportNodes({
      sourceFormat: importFormat,
      payload: raw,
      targetEngine: selectedEngine,
    });
    if (ok) {
      setShowImport(false);
    }
  };

  const handleClipboardImport = async () => {
    const ok = await onImportFromClipboard(importFormat);
    if (ok) {
      if (importTextareaRef.current) {
        importTextareaRef.current.value = '';
      }
      setShowImport(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">代理与节点</h2>
          <p className="text-xs text-[var(--fg-muted)] mt-0.5">
            支持零特权多引擎沙箱切换与 2–3 跳住宅链式节点（防火墙仅放行最外层物理首跳）
          </p>
        </div>
        <div className="flex items-center gap-2">
          {isActive && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void onApplyHotSwitch()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--accent)] text-[var(--accent-fg)] px-3 py-1.5 text-xs font-medium cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              热切生效（不断流）
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleClipboardImport()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--surface)] border border-[var(--border)] px-3 py-1.5 text-xs font-medium hover:bg-[var(--surface-muted)] cursor-pointer disabled:opacity-50"
          >
            <ClipboardPaste className="w-3.5 h-3.5" />
            从剪贴板导入
          </button>
          <button
            type="button"
            onClick={() => setShowImport((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--surface)] border border-[var(--border)] px-3 py-1.5 text-xs font-medium hover:bg-[var(--surface-muted)] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            手动导入链接 / 配置
          </button>
        </div>
      </div>

      <ClientDiscoveryBar
        clients={clients}
        isActive={isActive}
        busy={busy}
        restoreExternalTun={restoreExternalTun}
        onToggleRestoreExternalTun={onToggleRestoreExternalTun}
        onRefresh={onRefreshClients}
        onImport={onImportFromClient}
      />

      {showImport && (
        <section className="rounded-xl bg-[var(--surface)] border border-[var(--accent)]/50 p-4 shadow-xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold">
              导入订阅链接、分享链接或配置文件（自动识别格式，仅回传脱敏摘要）
            </div>
            <select
              value={importFormat}
              onChange={(e) => setImportFormat(e.target.value as ImportRequest['sourceFormat'])}
              className="text-xs rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1.5"
            >
              <option value="v2ray_uri">订阅链接 (https://) / 分享链接 / Base64</option>
              <option value="clash_yaml">Clash / Mihomo YAML（完整配置或节点片段）</option>
              <option value="xray_json">Xray / V2Ray JSON</option>
              <option value="singbox_json">sing-box JSON</option>
              <option value="custom_raw">Level 2 自定义原生配置</option>
            </select>
          </div>
          <textarea
            ref={importTextareaRef}
            rows={4}
            defaultValue=""
            placeholder="可直接粘贴 https://... 订阅链接、vless:// / trojan:// / hy2:// 分享链接、Clash YAML（proxies 列表或单节点片段）或 Xray / sing-box JSON（提交后自动擦除明文缓冲）..."
            className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 text-xs font-mono focus:outline-none focus:border-[var(--accent)]"
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowImport(false)}
              className="rounded-lg px-3 py-1.5 text-xs border border-[var(--border)] cursor-pointer"
            >
              取消
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleImportSubmit()}
              className="rounded-lg px-3.5 py-1.5 text-xs font-medium bg-[var(--accent)] text-[var(--accent-fg)] cursor-pointer disabled:opacity-50"
            >
              解析并加入节点池
            </button>
          </div>
        </section>
      )}

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Engine Selector */}
        <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <Cpu className="w-4 h-4 text-[var(--accent)]" />
              <span>代理引擎选择（零特权沙箱）</span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void onOpenEnginesDir()}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] px-2 py-1 text-[11px] text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] cursor-pointer"
              >
                <FolderOpen className="w-3 h-3" />
                打开目录
              </button>
              <button
                type="button"
                onClick={() => void onRefreshEngines()}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] px-2 py-1 text-[11px] text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] cursor-pointer"
              >
                <RefreshCw className="w-3 h-3" />
                刷新
              </button>
              <span className="text-xs text-[var(--fg-muted)] ml-1">当前：{selectedEngine}</span>
            </div>
          </div>

          {!engines.some((e) => e.available && e.kind !== 'CustomBinary') && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300 leading-relaxed">
              代理核心按开源协议作为外部独立子进程运行（至少安装 1 个即可启用隔离，推荐 Xray 或
              Mihomo）。点击下方「一键下载」自动获取官方核心，或手动将{' '}
              <code className="font-mono">
                {enginesDir.startsWith('/') ? 'xray' : 'xray.exe'}
              </code>{' '}
              /{' '}
              <code className="font-mono">
                {enginesDir.startsWith('/') ? 'mihomo' : 'mihomo.exe'}
              </code>{' '}
              放入{' '}
              <code className="font-mono break-all">
                {enginesDir || 'engines/'}
              </code>{' '}
              后点刷新。
            </div>
          )}

          <div className="space-y-2">
            {engines.map((engine) => {
              const badge = tierBadge(engine.tier);
              const selected = selectedEngine === engine.kind;
              const isDownloading = installingEngine === engine.kind;
              const canDownload = !engine.available && engine.kind !== 'CustomBinary';
              return (
                <div
                  key={engine.kind}
                  role="button"
                  tabIndex={0}
                  onClick={() => onSelectEngine(engine.kind)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelectEngine(engine.kind);
                    }
                  }}
                  className={`w-full text-left rounded-lg border p-3 cursor-pointer transition ${
                    selected
                      ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50 ring-1 ring-[var(--accent)]/25'
                      : 'border-[var(--border)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-semibold text-sm">{engine.kind}</span>
                      {engine.available && engine.kind !== 'CustomBinary' && (
                        <span className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-medium">
                          <CheckCircle2 className="w-3 h-3" />
                          已就绪
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {canDownload && (
                        <button
                          type="button"
                          disabled={installingEngine !== null}
                          onClick={(e) => {
                            e.stopPropagation();
                            void onDownloadEngine(engine.kind);
                          }}
                          className="inline-flex items-center gap-1 rounded-md bg-[var(--accent)] px-2.5 py-1 text-[11px] font-medium text-[var(--accent-fg)] cursor-pointer hover:opacity-90 disabled:opacity-50"
                        >
                          {isDownloading ? (
                            <>
                              <Loader2 className="w-3 h-3 animate-spin" />
                              下载中...
                            </>
                          ) : (
                            <>
                              <Download className="w-3 h-3" />
                              一键下载
                            </>
                          )}
                        </button>
                      )}
                      <span
                        className={`text-[11px] px-2 py-0.5 rounded-full font-medium ${badge.cls}`}
                      >
                        {badge.text}
                      </span>
                    </div>
                  </div>
                  <div className="text-xs text-[var(--fg-muted)] mt-1 truncate">
                    {engine.version}
                    {engine.sha256Prefix ? ` · SHA256 ${engine.sha256Prefix}` : ''}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Node Pool */}
        <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <Network className="w-4 h-4 text-[var(--accent)]" />
              <span>已核验主备节点池（1–8 个）</span>
            </div>
            <span className="text-xs text-[var(--fg-muted)] num">
              已选 {selectedNodeIds.length} / {nodes.length}
            </span>
          </div>
          <div className="space-y-2">
            {nodes.map((node) => {
              const checked = selectedNodeIds.includes(node.id);
              return (
                <label
                  key={node.id}
                  className={`flex items-start gap-3 rounded-lg border p-3 cursor-pointer transition ${
                    checked
                      ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                      : 'border-[var(--border)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onToggleNode(node.id)}
                    className="mt-1 accent-[var(--accent)]"
                  />
                  <div className="text-sm min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium truncate">{node.name}</span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {node.hopCount && node.hopCount > 1 && (
                          <span className="text-[11px] px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-700 dark:text-violet-300 font-medium">
                            {node.hopCount}跳链式 · 首跳 {node.chainEntryIp}
                          </span>
                        )}
                        {node.tlsVerified && (
                          <span className="inline-flex items-center gap-1 text-[11px] text-emerald-700 dark:text-emerald-300">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            TLS
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="text-xs text-[var(--fg-muted)] num mt-0.5 truncate">
                      {node.protocol.toUpperCase()} · {node.pinnedIp}:{node.port} · SNI: {node.sni}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
