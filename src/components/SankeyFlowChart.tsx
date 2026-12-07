import { useMemo, useState } from 'react';
import { computeSankeyLayout, type SankeyColumn, type SankeyLink, type SankeyNode } from '../lib/sankey';
import { formatBytes, formatSpeed } from '../lib/format';
import type { ConnectionAction, LiveConnection } from '../lib/types';

export interface SankeySelection {
  column: SankeyColumn;
  rawKey: string;
  label: string;
}

interface SankeyFlowChartProps {
  connections: LiveConnection[];
  selection: SankeySelection | null;
  onSelect: (sel: SankeySelection | null) => void;
}

function ribbonFill(action: ConnectionAction): string {
  switch (action) {
    case 'Blocked':
      return 'var(--sankey-ribbon-block)';
    case 'LanDirect':
      return 'var(--sankey-ribbon-lan)';
    case 'DnsTunnel':
      return 'var(--sankey-ribbon-chain)';
    default:
      return 'var(--sankey-ribbon-proxy)';
  }
}

function outboundDotColor(label: string, action: ConnectionAction): string {
  if (action === 'Blocked') return '#e11d48';
  if (action === 'LanDirect') return '#10b981';
  if (action === 'DnsTunnel') return '#6366f1';
  const lower = label.toLowerCase();
  if (lower.includes('美国') || lower.includes('洛杉矶') || lower.includes('us')) return '#0284c7';
  if (lower.includes('香港') || lower.includes('hk')) return '#e11d48';
  if (lower.includes('日本') || lower.includes('tokyo') || lower.includes('jp')) return '#ef4444';
  if (lower.includes('新加坡') || lower.includes('sg')) return '#d97706';
  return '#0d9488';
}

function truncateVisual(text: string, maxUnits: number): string {
  let units = 0;
  let out = '';
  for (const ch of text) {
    const w = ch.charCodeAt(0) > 0xff ? 1.75 : 1;
    if (units + w > maxUnits) {
      return `${out.trimEnd()}…`;
    }
    units += w;
    out += ch;
  }
  return text;
}

export function SankeyFlowChart({ connections, selection, onSelect }: SankeyFlowChartProps) {
  const layout = useMemo(() => computeSankeyLayout(connections), [connections]);
  const [hoverNodeId, setHoverNodeId] = useState<string | null>(null);
  const [hoverLink, setHoverLink] = useState<SankeyLink | null>(null);

  const selectedNodeId = selection ? `${selection.column}:${selection.rawKey}` : null;
  const focusNodeId = hoverNodeId ?? selectedNodeId;

  const connectedNodeIds = useMemo(() => {
    if (!focusNodeId && !hoverLink) return null;
    const set = new Set<string>();
    if (hoverLink) {
      set.add(hoverLink.sourceId);
      set.add(hoverLink.targetId);
      return set;
    }
    if (!focusNodeId) return null;
    set.add(focusNodeId);
    // Propagate 1 step upstream & downstream along the 3-column flow.
    for (const l of layout.links) {
      if (l.sourceId === focusNodeId) set.add(l.targetId);
      if (l.targetId === focusNodeId) set.add(l.sourceId);
    }
    for (const l of layout.links) {
      if (set.has(l.sourceId) && focusNodeId.startsWith('process:')) set.add(l.targetId);
      if (set.has(l.targetId) && focusNodeId.startsWith('outbound:')) set.add(l.sourceId);
    }
    return set;
  }, [focusNodeId, hoverLink, layout.links]);

  const hoveredNodeObj: SankeyNode | null = useMemo(
    () => (hoverNodeId ? layout.nodes.find((n) => n.id === hoverNodeId) ?? null : null),
    [hoverNodeId, layout.nodes],
  );

  const handleNodeClick = (node: SankeyNode) => {
    if (node.isOther) {
      onSelect(null);
      return;
    }
    if (selection && selection.column === node.column && selection.rawKey === node.rawKey) {
      onSelect(null);
    } else {
      onSelect({ column: node.column, rawKey: node.rawKey, label: node.label });
    }
  };

  if (layout.nodes.length === 0) {
    return (
      <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] p-8 text-center text-xs text-[var(--fg-muted)]">
        当前筛选视图暂无活跃流向数据，启动隔离或切换连接状态标签即可实时观测。
      </div>
    );
  }

  return (
    <div className="rounded-xl bg-[var(--surface)] border border-[var(--border)] px-4 pt-3 pb-3.5 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
      {/* Column headings matching AuraClash's 3-column Sankey layout */}
      <div className="grid grid-cols-3 items-center text-[11px] text-[var(--fg-muted)] mb-2 px-0.5">
        <div className="text-left">发起进程</div>
        <div className="text-center">命中隔离策略</div>
        <div className="text-right">出口通道</div>
      </div>

      {/* Pure-SVG 3-column Sankey flow (zero inline style="" for strict CSP compliance) */}
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="w-full h-[216px] block select-none overflow-visible"
        role="img"
        aria-label="连接流向桑基图：发起进程到命中策略再到出口通道"
      >
        {/* Ribbons layer */}
        <g>
          {layout.links.map((link) => {
            const isHighlighted = hoverLink
              ? hoverLink.id === link.id
              : connectedNodeIds
                ? connectedNodeIds.has(link.sourceId) && connectedNodeIds.has(link.targetId)
                : false;
            const dimmed = Boolean((hoverLink || connectedNodeIds) && !isHighlighted);
            const opacity = isHighlighted ? 0.72 : dimmed ? 0.1 : 0.36;

            return (
              <path
                key={link.id}
                d={link.pathD}
                fill={ribbonFill(link.action)}
                fillOpacity={opacity}
                className="cursor-pointer transition-opacity duration-150"
                onMouseEnter={() => setHoverLink(link)}
                onMouseLeave={() => setHoverLink(null)}
                onClick={() => {
                  const targetNode = layout.nodes.find((n) => n.id === link.targetId);
                  if (targetNode) handleNodeClick(targetNode);
                }}
              />
            );
          })}
        </g>

        {/* Nodes layer */}
        <g>
          {layout.nodes.map((node) => {
            const isSelected = selectedNodeId === node.id;
            const isConnected = !connectedNodeIds || connectedNodeIds.has(node.id);
            const nodeOpacity = isConnected ? 1 : 0.42;
            const isRight = node.column === 'outbound';
            const textX = isRight ? node.x + 22 : node.x + 10;
            const maxUnits = isRight ? 20 : node.column === 'rule' ? 24 : 22;

            return (
              <g
                key={node.id}
                opacity={nodeOpacity}
                className="cursor-pointer transition-opacity duration-150"
                onMouseEnter={() => setHoverNodeId(node.id)}
                onMouseLeave={() => setHoverNodeId(null)}
                onClick={() => handleNodeClick(node)}
              >
                <rect
                  x={node.x}
                  y={node.y}
                  width={node.width}
                  height={node.height}
                  rx={3}
                  fill={isSelected ? 'var(--sankey-node-active)' : 'var(--sankey-node)'}
                  stroke={isSelected ? 'var(--accent)' : 'var(--border)'}
                  strokeWidth={isSelected ? 1.25 : 0.75}
                />
                {isRight && (
                  <circle
                    cx={node.x + 11}
                    cy={node.y + node.height / 2}
                    r={4}
                    fill={outboundDotColor(node.label, node.action)}
                  />
                )}
                <text
                  x={textX}
                  y={node.y + node.height / 2 + 4}
                  fontSize={11.5}
                  fontWeight={isSelected ? 600 : 400}
                  fill="var(--fg)"
                >
                  {truncateVisual(node.label, maxUnits)}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      {/* Subtle footer hint / live hover inspector (no floating absolute style math needed) */}
      <div className="mt-2 pt-2 border-t border-[var(--border)]/70 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--fg-muted)]">
        {hoverLink ? (
          <div className="flex flex-wrap items-center gap-2 num">
            <span className="font-medium text-[var(--fg)]">
              {hoverLink.sourceLabel} → {hoverLink.targetLabel}
            </span>
            <span>· {hoverLink.count} 条连接</span>
            <span className="text-[var(--dl)]">速率 {formatSpeed(hoverLink.speedBps)}</span>
            <span>累计 {formatBytes(hoverLink.totalBytes)}</span>
          </div>
        ) : hoveredNodeObj ? (
          <div className="flex flex-wrap items-center gap-2 num">
            <span className="font-medium text-[var(--fg)]">{hoveredNodeObj.label}</span>
            <span>· {hoveredNodeObj.count} 条连接</span>
            <span className="text-[var(--dl)]">速率 {formatSpeed(hoveredNodeObj.speedBps)}</span>
            <span>累计 {formatBytes(hoveredNodeObj.totalBytes)}</span>
          </div>
        ) : (
          <span>悬停流向带查看速率详情，点击任意进程、策略或出口节点可筛选下方连接表。</span>
        )}

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-[#7bb7cc]" />
            TUN 代理流
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            LAN 直连
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-rose-500" />
            Fail-Closed 拦截
          </span>
        </div>
      </div>
    </div>
  );
}
