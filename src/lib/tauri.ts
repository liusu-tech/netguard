import type { Backend } from './backend';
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

interface TauriCore {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
}

function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const internals = (window as unknown as { __TAURI_INTERNALS__?: TauriCore }).__TAURI_INTERNALS__;
  if (!internals) {
    return Promise.reject(new Error('Tauri runtime is unavailable'));
  }
  return internals.invoke<T>(cmd, args);
}

export function createTauriBackend(): Backend {
  return {
    getStatus: () => tauriInvoke<StatusSnapshot>('guard_status'),
    ensureDaemon: () => tauriInvoke<string>('guard_ensure_daemon'),
    listEngines: () => tauriInvoke<EngineInfo[]>('guard_list_engines'),
    getEnginesDir: () => tauriInvoke<string>('guard_engines_dir'),
    openEnginesDir: () => tauriInvoke<string>('guard_open_engines_dir'),
    downloadEngine: (engine: EngineKind) =>
      tauriInvoke<EngineInfo[]>('guard_download_engine', { engine }),
    discoverClients: () => tauriInvoke<DiscoveredClient[]>('guard_discover_clients'),
    importFromClient: (clientId: string, nodeNames: string[], restoreTunOnDisable: boolean) =>
      tauriInvoke<SanitizedNodeSummary[]>('guard_import_from_client', {
        clientId,
        nodeNames,
        restoreTunOnDisable,
      }),
    listNodes: () => tauriInvoke<SanitizedNodeSummary[]>('guard_list_nodes'),
    importNodes: (request: ImportRequest) =>
      tauriInvoke<SanitizedNodeSummary[]>('guard_import_nodes', { request }),
    importFromClipboard: (sourceFormat: ImportRequest['sourceFormat']) =>
      tauriInvoke<SanitizedNodeSummary[]>('guard_import_from_clipboard', { sourceFormat }),
    updateLanPolicy: (expectedVersion: number, lanPolicy: LanPolicy) =>
      tauriInvoke<StatusSnapshot>('guard_update_lan_policy', { expectedVersion, lanPolicy }),
    enableIsolation: (engine: EngineKind, nodeIds: string[]) =>
      tauriInvoke<StatusSnapshot>('guard_enable', { engine, nodeIds }),
    rotateOrSwitch: (engine: EngineKind, nodeIds: string[]) =>
      tauriInvoke<StatusSnapshot>('guard_rotate', { engine, nodeIds }),
    disableIsolation: () => tauriInvoke<StatusSnapshot>('guard_disable'),
    emergencyRestore: () => tauriInvoke<StatusSnapshot>('guard_emergency_restore'),
    getConnections: () => tauriInvoke<ConnectionsSnapshot>('guard_list_connections'),
    closeConnection: (id: string) => tauriInvoke<ConnectionsSnapshot>('guard_close_connection', { id }),
    closeAllConnections: () => tauriInvoke<ConnectionsSnapshot>('guard_close_all_connections'),
    runDiagnostics: (clientTimezone?: string, clientLanguage?: string) =>
      tauriInvoke<HomeDiagnosticsReport>('guard_run_diagnostics', {
        clientTimezone: clientTimezone ?? null,
        clientLanguage: clientLanguage ?? null,
      }),
    getIpHistory: () => tauriInvoke<IpHistoryEntry[]>('guard_get_ip_history'),
    clearIpHistory: () => tauriInvoke<void>('guard_clear_ip_history'),
    launchAlignedBrowser: (timezone: string, countryCode?: string) =>
      tauriInvoke<string>('guard_launch_aligned_browser', {
        timezone,
        countryCode: countryCode ?? null,
      }),
    launchAlignedTerminal: (timezone: string, countryCode?: string) =>
      tauriInvoke<string>('guard_launch_aligned_terminal', {
        timezone,
        countryCode: countryCode ?? null,
      }),
    subscribeStatus(listener) {
      let stopped = false;
      const timer = window.setInterval(async () => {
        if (stopped) return;
        try {
          listener(await tauriInvoke<StatusSnapshot>('guard_status'));
        } catch {
          // Daemon reconnect handled on next tick without exposing raw internals.
        }
      }, 2000);
      return () => {
        stopped = true;
        window.clearInterval(timer);
      };
    },
  };
}
