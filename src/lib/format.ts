import type { ConnectionAction } from './types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let value = bytes;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(value)} B`;
  return value >= 100 ? `${Math.round(value)} ${units[idx]}` : `${value.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
  return `${formatBytes(bps)}/s`;
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0秒';
  const s = Math.floor(seconds);
  if (s < 60) return `${s}秒`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}分${remS}秒`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}时${remM}分`;
}

export function formatUptime(seconds: number | null): string {
  if (seconds === null) return '--:--:--';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return [h, m, s].map((v) => String(v).padStart(2, '0')).join(':');
}

export function outboundTagInfo(
  outbound: string,
  kind: ConnectionAction,
): { badge: string; dotClass: string; textClass: string } {
  if (kind === 'Blocked') {
    return {
      badge: '阻',
      dotClass: 'bg-rose-500 text-white',
      textClass: 'text-rose-600 dark:text-rose-400',
    };
  }
  if (kind === 'LanDirect') {
    return {
      badge: '局',
      dotClass: 'bg-emerald-500 text-white',
      textClass: 'text-emerald-700 dark:text-emerald-300',
    };
  }
  if (kind === 'DnsTunnel') {
    return {
      badge: 'DNS',
      dotClass: 'bg-indigo-500 text-white',
      textClass: 'text-indigo-700 dark:text-indigo-300',
    };
  }
  const lower = outbound.toLowerCase();
  if (lower.includes('美国') || lower.includes('洛杉矶') || lower.includes('us')) {
    return {
      badge: 'US',
      dotClass: 'bg-sky-600 text-white',
      textClass: 'text-[var(--fg)]',
    };
  }
  if (lower.includes('香港') || lower.includes('hk')) {
    return {
      badge: 'HK',
      dotClass: 'bg-rose-600 text-white',
      textClass: 'text-[var(--fg)]',
    };
  }
  if (lower.includes('日本') || lower.includes('东京') || lower.includes('tokyo') || lower.includes('jp')) {
    return {
      badge: 'JP',
      dotClass: 'bg-red-500 text-white',
      textClass: 'text-[var(--fg)]',
    };
  }
  if (lower.includes('新加坡') || lower.includes('sg')) {
    return {
      badge: 'SG',
      dotClass: 'bg-amber-600 text-white',
      textClass: 'text-[var(--fg)]',
    };
  }
  return {
    badge: 'NG',
    dotClass: 'bg-teal-600 text-white',
    textClass: 'text-[var(--fg)]',
  };
}
