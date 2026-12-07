import type { ConnectionAction, LiveConnection } from './types';

export type SankeyColumn = 'process' | 'rule' | 'outbound';

export interface SankeyNode {
  id: string;
  column: SankeyColumn;
  label: string;
  rawKey: string;
  isOther: boolean;
  x: number;
  y: number;
  width: number;
  height: number;
  weight: number;
  count: number;
  speedBps: number;
  totalBytes: number;
  action: ConnectionAction;
}

export interface SankeyLink {
  id: string;
  stage: 0 | 1; // 0 = process -> rule, 1 = rule -> outbound
  sourceId: string;
  targetId: string;
  sourceLabel: string;
  targetLabel: string;
  weight: number;
  count: number;
  speedBps: number;
  totalBytes: number;
  action: ConnectionAction;
  pathD: string;
}

export interface SankeyLayout {
  width: number;
  height: number;
  nodes: SankeyNode[];
  links: SankeyLink[];
}

const VIEW_WIDTH = 1000;
const VIEW_HEIGHT = 224;
const PAD_Y = 4;
const NODE_GAP = 4;
const MIN_NODE_H = 22;
const MAX_GROUPS = 5;

const COL_GEOM: Record<SankeyColumn, { x: number; width: number }> = {
  process: { x: 0, width: 170 },
  rule: { x: 410, width: 185 },
  outbound: { x: 820, width: 180 },
};

function connectionWeight(c: LiveConnection): number {
  const speed = c.downloadBps + c.uploadBps;
  if (speed > 0) return speed;
  const bytes = c.downloadBytes + c.uploadBytes;
  if (bytes > 0) return Math.max(10_000, Math.round(bytes / 60));
  return 25_000;
}

interface BucketAgg {
  key: string;
  label: string;
  isOther: boolean;
  weight: number;
  count: number;
  speedBps: number;
  totalBytes: number;
  action: ConnectionAction;
}

function buildTopBuckets(
  items: { key: string; weight: number; speedBps: number; totalBytes: number; action: ConnectionAction }[],
): { buckets: BucketAgg[]; remap: Map<string, string> } {
  const byKey = new Map<string, BucketAgg>();
  for (const it of items) {
    const prev = byKey.get(it.key);
    if (prev) {
      prev.weight += it.weight;
      prev.count += 1;
      prev.speedBps += it.speedBps;
      prev.totalBytes += it.totalBytes;
    } else {
      byKey.set(it.key, {
        key: it.key,
        label: it.key,
        isOther: false,
        weight: it.weight,
        count: 1,
        speedBps: it.speedBps,
        totalBytes: it.totalBytes,
        action: it.action,
      });
    }
  }

  const sorted = Array.from(byKey.values()).sort((a, b) => b.weight - a.weight);
  const remap = new Map<string, string>();

  if (sorted.length <= MAX_GROUPS + 1) {
    for (const b of sorted) remap.set(b.key, b.key);
    return { buckets: sorted, remap };
  }

  const top = sorted.slice(0, MAX_GROUPS);
  for (const b of top) remap.set(b.key, b.key);

  const rest = sorted.slice(MAX_GROUPS);
  const other: BucketAgg = {
    key: '__OTHER__',
    label: '其他',
    isOther: true,
    weight: 0,
    count: 0,
    speedBps: 0,
    totalBytes: 0,
    action: rest[0]?.action ?? 'Proxied',
  };
  for (const r of rest) {
    other.weight += r.weight;
    other.count += r.count;
    other.speedBps += r.speedBps;
    other.totalBytes += r.totalBytes;
    remap.set(r.key, '__OTHER__');
  }

  return { buckets: [...top, other], remap };
}

function layoutColumn(column: SankeyColumn, buckets: BucketAgg[]): SankeyNode[] {
  if (buckets.length === 0) return [];
  const { x, width } = COL_GEOM[column];
  const totalGap = NODE_GAP * Math.max(0, buckets.length - 1);
  const usable = Math.max(60, VIEW_HEIGHT - PAD_Y * 2 - totalGap);
  const sumWeight = buckets.reduce((acc, b) => acc + Math.max(1, b.weight), 0);

  // Assign minimum floor then distribute remaining space proportionally.
  const floorTotal = MIN_NODE_H * buckets.length;
  const effectiveMin = floorTotal <= usable ? MIN_NODE_H : usable / buckets.length;
  const extraPool = Math.max(0, usable - effectiveMin * buckets.length);

  let cursorY = PAD_Y;
  return buckets.map((b) => {
    const ratio = Math.max(1, b.weight) / sumWeight;
    const h = effectiveMin + extraPool * ratio;
    const node: SankeyNode = {
      id: `${column}:${b.key}`,
      column,
      label: b.label,
      rawKey: b.key,
      isOther: b.isOther,
      x,
      y: cursorY,
      width,
      height: h,
      weight: b.weight,
      count: b.count,
      speedBps: b.speedBps,
      totalBytes: b.totalBytes,
      action: b.action,
    };
    cursorY += h + NODE_GAP;
    return node;
  });
}

function buildRibbonPath(
  x1: number,
  y1Top: number,
  h1: number,
  x2: number,
  y2Top: number,
  h2: number,
): string {
  const cx = (x1 + x2) / 2;
  const y1Bot = y1Top + h1;
  const y2Bot = y2Top + h2;
  return [
    `M ${x1.toFixed(1)} ${y1Top.toFixed(1)}`,
    `C ${cx.toFixed(1)} ${y1Top.toFixed(1)}, ${cx.toFixed(1)} ${y2Top.toFixed(1)}, ${x2.toFixed(1)} ${y2Top.toFixed(1)}`,
    `L ${x2.toFixed(1)} ${y2Bot.toFixed(1)}`,
    `C ${cx.toFixed(1)} ${y2Bot.toFixed(1)}, ${cx.toFixed(1)} ${y1Bot.toFixed(1)}, ${x1.toFixed(1)} ${y1Bot.toFixed(1)}`,
    'Z',
  ].join(' ');
}

export function computeSankeyLayout(connections: LiveConnection[]): SankeyLayout {
  if (connections.length === 0) {
    return { width: VIEW_WIDTH, height: VIEW_HEIGHT, nodes: [], links: [] };
  }

  const enriched = connections.map((c) => ({
    conn: c,
    weight: connectionWeight(c),
    speedBps: c.downloadBps + c.uploadBps,
    totalBytes: c.downloadBytes + c.uploadBytes,
  }));

  const procGroup = buildTopBuckets(
    enriched.map((e) => ({
      key: e.conn.process || '未知进程',
      weight: e.weight,
      speedBps: e.speedBps,
      totalBytes: e.totalBytes,
      action: e.conn.outboundKind,
    })),
  );
  const ruleGroup = buildTopBuckets(
    enriched.map((e) => ({
      key: e.conn.rule || '默认策略',
      weight: e.weight,
      speedBps: e.speedBps,
      totalBytes: e.totalBytes,
      action: e.conn.outboundKind,
    })),
  );
  const outGroup = buildTopBuckets(
    enriched.map((e) => ({
      key: e.conn.outbound || '代理出口',
      weight: e.weight,
      speedBps: e.speedBps,
      totalBytes: e.totalBytes,
      action: e.conn.outboundKind,
    })),
  );

  const procNodes = layoutColumn('process', procGroup.buckets);
  const ruleNodes = layoutColumn('rule', ruleGroup.buckets);
  const outNodes = layoutColumn('outbound', outGroup.buckets);

  const nodeMap = new Map<string, SankeyNode>();
  for (const n of [...procNodes, ...ruleNodes, ...outNodes]) {
    nodeMap.set(n.id, n);
  }

  interface EdgeAgg {
    stage: 0 | 1;
    sourceId: string;
    targetId: string;
    weight: number;
    count: number;
    speedBps: number;
    totalBytes: number;
    action: ConnectionAction;
  }

  const aggregateStage = (stage: 0 | 1): EdgeAgg[] => {
    const map = new Map<string, EdgeAgg>();
    for (const e of enriched) {
      const srcKey =
        stage === 0
          ? procGroup.remap.get(e.conn.process || '未知进程') ?? '__OTHER__'
          : ruleGroup.remap.get(e.conn.rule || '默认策略') ?? '__OTHER__';
      const dstKey =
        stage === 0
          ? ruleGroup.remap.get(e.conn.rule || '默认策略') ?? '__OTHER__'
          : outGroup.remap.get(e.conn.outbound || '代理出口') ?? '__OTHER__';
      const sourceId = `${stage === 0 ? 'process' : 'rule'}:${srcKey}`;
      const targetId = `${stage === 0 ? 'rule' : 'outbound'}:${dstKey}`;
      const k = `${sourceId}->${targetId}`;
      const prev = map.get(k);
      if (prev) {
        prev.weight += e.weight;
        prev.count += 1;
        prev.speedBps += e.speedBps;
        prev.totalBytes += e.totalBytes;
      } else {
        map.set(k, {
          stage,
          sourceId,
          targetId,
          weight: e.weight,
          count: 1,
          speedBps: e.speedBps,
          totalBytes: e.totalBytes,
          action: e.conn.outboundKind,
        });
      }
    }
    // Sort by target Y then source Y to minimize ribbon crossings!
    return Array.from(map.values()).sort((a, b) => {
      const sa = nodeMap.get(a.sourceId)?.y ?? 0;
      const sb = nodeMap.get(b.sourceId)?.y ?? 0;
      if (sa !== sb) return sa - sb;
      const ta = nodeMap.get(a.targetId)?.y ?? 0;
      const tb = nodeMap.get(b.targetId)?.y ?? 0;
      return ta - tb;
    });
  };

  const buildStageLinks = (edges: EdgeAgg[]): SankeyLink[] => {
    const srcTotals = new Map<string, number>();
    const dstTotals = new Map<string, number>();
    for (const e of edges) {
      srcTotals.set(e.sourceId, (srcTotals.get(e.sourceId) ?? 0) + e.weight);
      dstTotals.set(e.targetId, (dstTotals.get(e.targetId) ?? 0) + e.weight);
    }

    const srcCursor = new Map<string, number>();
    const dstCursor = new Map<string, number>();
    const links: SankeyLink[] = [];

    for (const e of edges) {
      const src = nodeMap.get(e.sourceId);
      const dst = nodeMap.get(e.targetId);
      if (!src || !dst) continue;

      const sTotal = Math.max(1, srcTotals.get(e.sourceId) ?? 1);
      const dTotal = Math.max(1, dstTotals.get(e.targetId) ?? 1);
      const h1 = (e.weight / sTotal) * src.height;
      const h2 = (e.weight / dTotal) * dst.height;

      const y1 = src.y + (srcCursor.get(e.sourceId) ?? 0);
      const y2 = dst.y + (dstCursor.get(e.targetId) ?? 0);
      srcCursor.set(e.sourceId, (srcCursor.get(e.sourceId) ?? 0) + h1);
      dstCursor.set(e.targetId, (dstCursor.get(e.targetId) ?? 0) + h2);

      links.push({
        id: `${e.sourceId}->${e.targetId}`,
        stage: e.stage,
        sourceId: e.sourceId,
        targetId: e.targetId,
        sourceLabel: src.label,
        targetLabel: dst.label,
        weight: e.weight,
        count: e.count,
        speedBps: e.speedBps,
        totalBytes: e.totalBytes,
        action: e.action,
        pathD: buildRibbonPath(src.x + src.width, y1, h1, dst.x, y2, h2),
      });
    }
    return links;
  };

  const links = [...buildStageLinks(aggregateStage(0)), ...buildStageLinks(aggregateStage(1))];
  return {
    width: VIEW_WIDTH,
    height: VIEW_HEIGHT,
    nodes: [...procNodes, ...ruleNodes, ...outNodes],
    links,
  };
}
