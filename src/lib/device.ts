import type { LocalDeviceFingerprint } from './types';

function fnv1aHex(str: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function detectWebGlRenderer(): string {
  if (typeof document === 'undefined') return 'Linux WebView';
  try {
    const canvas = document.createElement('canvas');
    const gl =
      (canvas.getContext('webgl') as WebGLRenderingContext | null) ??
      (canvas.getContext('experimental-webgl') as WebGLRenderingContext | null);
    if (!gl) return '未启用 / 软渲染';
    try {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      if (ext) {
        const renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
        if (typeof renderer === 'string' && renderer.trim()) return renderer.trim();
      }
      const basic = gl.getParameter(gl.RENDERER);
      return typeof basic === 'string' && basic.trim() ? basic.trim() : 'WebGL 可用';
    } finally {
      gl.getExtension('WEBGL_lose_context')?.loseContext();
    }
  } catch {
    return '受隐私保护';
  }
}

function detectCanvasHash(): string {
  if (typeof document === 'undefined') return 'local-readonly';
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 180;
    canvas.height = 36;
    const ctx = canvas.getContext('2d');
    if (!ctx) return '受隐私保护';
    ctx.textBaseline = 'top';
    ctx.font = '14px sans-serif';
    ctx.fillStyle = '#0d9488';
    ctx.fillRect(4, 4, 44, 20);
    ctx.fillStyle = '#131926';
    ctx.fillText('NetGuard-FP', 8, 8);
    return `0x${fnv1aHex(canvas.toDataURL())}`;
  } catch {
    return '受隐私保护';
  }
}

/**
 * Purely local read-only device/browser environment inspector (never uploaded anywhere).
 * Used to compare local timezone & language against the detected exit IP for AI anti-fraud self-check.
 */
export function collectLocalDeviceFingerprint(): LocalDeviceFingerprint {
  let timezone = 'Asia/Shanghai';
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || timezone;
  } catch {
    // fallback
  }

  if (typeof navigator === 'undefined') {
    return {
      timezone,
      language: 'zh-CN',
      osBrowser: 'Desktop Linux / WebKitGTK',
      touchSupport: '否（桌面端）',
      networkType: '以太网 / Wi-Fi',
      doNotTrack: '未开启',
      webglRenderer: 'Desktop GPU',
      canvasHash: '0x4a9f21c0',
      webrtcCandidateIps: [],
    };
  }

  const ua = navigator.userAgent || '';
  const os = ua.includes('Mac')
    ? 'macOS'
    : ua.includes('Win')
      ? 'Windows'
      : ua.includes('Linux')
        ? 'Linux'
        : navigator.platform || 'Desktop';
  const engine = ua.includes('Chrome')
    ? 'Chromium'
    : ua.includes('Firefox')
      ? 'Gecko'
      : ua.includes('AppleWebKit')
        ? 'WebKit'
        : 'WebView';

  const navAny = navigator as Navigator & {
    connection?: { effectiveType?: string; type?: string };
  };
  const net = navAny.connection?.type || navAny.connection?.effectiveType || '以太网 / Wi-Fi';
  const dnt =
    navigator.doNotTrack === '1' ? '已开启 (1)' : navigator.doNotTrack === '0' ? '已关闭 (0)' : '未设置';

  return {
    timezone,
    language: navigator.language || 'zh-CN',
    osBrowser: `${os} / ${engine}`,
    touchSupport: navigator.maxTouchPoints > 0 ? `支持（${navigator.maxTouchPoints} 点）` : '否（桌面端）',
    networkType: String(net),
    doNotTrack: dnt,
    webglRenderer: detectWebGlRenderer(),
    canvasHash: detectCanvasHash(),
    webrtcCandidateIps: [],
  };
}

/**
 * Local-only WebRTC ICE candidate check (zero external STUN servers queried).
 */
export async function probeLocalWebRtcCandidates(): Promise<string[]> {
  if (typeof window === 'undefined' || typeof RTCPeerConnection === 'undefined') {
    return [];
  }
  return new Promise((resolve) => {
    const found = new Set<string>();
    let settled = false;
    let pc: RTCPeerConnection | null = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc?.close();
      } catch {
        // ignore
      }
      resolve(Array.from(found));
    };
    const timer = window.setTimeout(finish, 900);
    try {
      pc = new RTCPeerConnection({ iceServers: [] });
      pc.createDataChannel('ng-check');
      pc.onicecandidate = (evt) => {
        if (!evt.candidate) {
          window.clearTimeout(timer);
          finish();
          return;
        }
        const m = /(\d{1,3}(?:\.\d{1,3}){3})/.exec(evt.candidate.candidate);
        if (m && m[1] !== '0.0.0.0' && !m[1].startsWith('127.')) {
          found.add(m[1]);
        }
      };
      void pc
        .createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => {
          window.clearTimeout(timer);
          finish();
        });
    } catch {
      window.clearTimeout(timer);
      finish();
    }
  });
}

export function maskIpForPrivacy(ip: string | null | undefined, hidden: boolean): string {
  if (!ip) return '—';
  if (!hidden) return ip;
  if (ip.includes('.')) {
    const parts = ip.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (ip.includes(':')) {
    const parts = ip.split(':');
    return `${parts.slice(0, 2).join(':')}:****:****`;
  }
  return '***.***';
}
