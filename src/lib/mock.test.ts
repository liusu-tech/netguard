import { describe, expect, it } from 'vitest';
import { createMockBackend } from './mock';

describe('createMockBackend', () => {
  it('supports full enable -> hot-switch engine -> disable lifecycle', async () => {
    const backend = createMockBackend();
    const initial = await backend.getStatus();
    expect(initial.phase).toBe('Normal');

    const nodes = await backend.listNodes();
    expect(nodes.length).toBeGreaterThan(0);

    const enabled = await backend.enableIsolation('Xray', [nodes[0].id]);
    expect(enabled.phase).toBe('Active');
    expect(enabled.activeEngine).toBe('Xray');
    expect(enabled.guardState).toBe('Confirmed');

    const switched = await backend.rotateOrSwitch('Mihomo', [nodes[0].id]);
    expect(switched.activeEngine).toBe('Mihomo');
    expect(switched.policyVersion).toBe(enabled.policyVersion + 1);

    const restored = await backend.disableIsolation();
    expect(restored.phase).toBe('Normal');
    expect(restored.guardState).toBe('Inactive');
  });

  it('rejects enabling isolation with empty node selection', async () => {
    const backend = createMockBackend();
    await expect(backend.enableIsolation('V2Ray', [])).rejects.toThrow('请至少选择一个节点');
  });

  it('updates LAN exclusions for other PCs and rejects public CIDRs', async () => {
    const backend = createMockBackend();
    const initial = await backend.getStatus();

    const updated = await backend.updateLanPolicy(initial.policyVersion, {
      ...initial.lanPolicy,
      inboundRemotePorts: [22, 3389, 445, 8080],
      customRules: [
        ...initial.lanPolicy.customRules,
        {
          id: 'mac-mini',
          label: 'Mac Mini',
          targetCidr: '192.168.1.99',
          direction: 'Bidirectional',
          proto: 'Tcp',
          ports: { kind: 'ports', ports: [22, 5900] },
          enabled: true,
        },
      ],
    });
    expect(updated.lanPolicy.inboundRemotePorts).toContain(445);
    expect(updated.lanPolicy.customRules.some((r) => r.targetCidr === '192.168.1.99/32')).toBe(true);

    await expect(
      backend.updateLanPolicy(updated.policyVersion, {
        ...updated.lanPolicy,
        customRules: [
          {
            id: 'bad',
            label: 'Public',
            targetCidr: '8.8.8.8/32',
            direction: 'Outbound',
            proto: 'Tcp',
            ports: { kind: 'any' },
            enabled: true,
          },
        ],
      }),
    ).rejects.toThrow('安全拒绝');
  });

  it('discovers installed proxy clients and imports 2-hop active residential node', async () => {
    const backend = createMockBackend();
    const clients = await backend.discoverClients();
    expect(clients.length).toBeGreaterThanOrEqual(2);
    const clash = clients.find((c) => c.clientKind === 'ClashVergeRev');
    expect(clash?.tunCurrentlyEnabled).toBe(true);
    expect(clash?.activeNodeName).toContain('US-LAX-Residential-01');

    const imported = await backend.importFromClient(
      clash!.clientId,
      [clash!.activeNodeName!],
      true,
    );
    expect(imported[0].hopCount).toBe(2);
    expect(imported[0].chainEntryIp).toBeTruthy();
  });

  it('tracks live connections and supports closing one or all active connections', async () => {
    const backend = createMockBackend();
    const initial = await backend.getConnections();
    expect(initial.activeCount).toBeGreaterThan(0);
    expect(initial.blockedCount).toBeGreaterThan(0);
    expect(initial.totalDownloadBps).toBeGreaterThan(0);

    const firstActive = initial.connections.find((c) => c.state === 'Active')!;
    const afterOne = await backend.closeConnection(firstActive.id);
    expect(afterOne.activeCount).toBe(initial.activeCount - 1);

    const afterAll = await backend.closeAllConnections();
    expect(afterAll.activeCount).toBe(0);
    expect(afterAll.totalDownloadBps).toBe(0);
  });
});
