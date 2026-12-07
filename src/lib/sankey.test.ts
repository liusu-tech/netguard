import { describe, expect, it } from 'vitest';
import { computeSankeyLayout } from './sankey';
import { createMockBackend } from './mock';

describe('computeSankeyLayout', () => {
  it('computes non-overlapping 3-column nodes and valid Bezier ribbon paths', async () => {
    const backend = createMockBackend();
    const snap = await backend.getConnections();
    const layout = computeSankeyLayout(snap.connections);

    expect(layout.nodes.length).toBeGreaterThan(3);
    expect(layout.links.length).toBeGreaterThan(2);

    const cols = new Set(layout.nodes.map((n) => n.column));
    expect(cols).toEqual(new Set(['process', 'rule', 'outbound']));

    // Verify every column stacks monotonically without overlap and stays inside viewBox.
    for (const col of ['process', 'rule', 'outbound'] as const) {
      const colNodes = layout.nodes.filter((n) => n.column === col);
      for (let i = 0; i < colNodes.length; i++) {
        expect(colNodes[i].height).toBeGreaterThan(0);
        if (i > 0) {
          expect(colNodes[i].y).toBeGreaterThanOrEqual(colNodes[i - 1].y + colNodes[i - 1].height);
        }
      }
      const last = colNodes[colNodes.length - 1];
      expect(last.y + last.height).toBeLessThanOrEqual(layout.height + 1);
    }

    // Verify all links contain valid closed cubic Bezier paths with no NaN.
    for (const link of layout.links) {
      expect(link.pathD).toMatch(/^M .+ C .+ L .+ C .+ Z$/);
      expect(link.pathD).not.toContain('NaN');
    }
  });

  it('handles empty connections cleanly', () => {
    const layout = computeSankeyLayout([]);
    expect(layout.nodes).toEqual([]);
    expect(layout.links).toEqual([]);
  });
});
