import type {
  ConnectionsSnapshot,
  DiscoveredClient,
  EngineInfo,
  EngineKind,
  HomeDiagnosticsReport,
  ImportRequest,
  IpHistoryEntry,
  LanPolicy,
  SanitizedNodeSummary,
  StatusSnapshot,
} from './types';

export interface Backend {
  getStatus(): Promise<StatusSnapshot>;
  ensureDaemon(): Promise<string>;
  listEngines(): Promise<EngineInfo[]>;
  getEnginesDir(): Promise<string>;
  openEnginesDir(): Promise<string>;
  downloadEngine(engine: EngineKind): Promise<EngineInfo[]>;
  discoverClients(): Promise<DiscoveredClient[]>;
  importFromClient(
    clientId: string,
    nodeNames: string[],
    restoreTunOnDisable: boolean,
  ): Promise<SanitizedNodeSummary[]>;
  listNodes(): Promise<SanitizedNodeSummary[]>;
  importNodes(request: ImportRequest): Promise<SanitizedNodeSummary[]>;
  importFromClipboard(sourceFormat: ImportRequest['sourceFormat']): Promise<SanitizedNodeSummary[]>;
  updateLanPolicy(expectedVersion: number, lanPolicy: LanPolicy): Promise<StatusSnapshot>;
  enableIsolation(engine: EngineKind, nodeIds: string[]): Promise<StatusSnapshot>;
  rotateOrSwitch(engine: EngineKind, nodeIds: string[]): Promise<StatusSnapshot>;
  disableIsolation(): Promise<StatusSnapshot>;
  emergencyRestore(): Promise<StatusSnapshot>;
  getConnections(): Promise<ConnectionsSnapshot>;
  closeConnection(id: string): Promise<ConnectionsSnapshot>;
  closeAllConnections(): Promise<ConnectionsSnapshot>;
  runDiagnostics(
    clientTimezone?: string,
    clientLanguage?: string,
  ): Promise<HomeDiagnosticsReport>;
  getIpHistory(): Promise<IpHistoryEntry[]>;
  clearIpHistory(): Promise<void>;
  launchAlignedBrowser(timezone: string, countryCode?: string): Promise<string>;
  launchAlignedTerminal(timezone: string, countryCode?: string): Promise<string>;
  subscribeStatus(listener: (snapshot: StatusSnapshot) => void): () => void;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function isMockForced(): boolean {
  if (typeof window === 'undefined') return true;
  const params = new URLSearchParams(window.location.search);
  return params.has('mock');
}

import { createMockBackend } from './mock';
import { createTauriBackend } from './tauri';

let singleton: Backend | null = null;

export function getBackend(): Backend {
  if (!singleton) {
    singleton = isTauriRuntime() && !isMockForced() ? createTauriBackend() : createMockBackend();
  }
  return singleton;
}
