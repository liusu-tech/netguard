//! Chromium / Edge 本地回环 CDP 防关联隔离守护引擎（Windows Chrome 137+ / 158+ 原生兼容）。
//!
//! 解决痛点：
//! 1. Windows 版 Chromium 底层 ICU (`TimeZoneMonitorWin`) 直接调用 Win32 `GetDynamicTimeZoneInformation`，
//!    完全忽略 POSIX `TZ` 环境变量，导致 `Intl.DateTimeFormat().resolvedOptions().timeZone` 仍暴露 `Asia/Shanghai`，
//!    且 `new Date().getTimezoneOffset()` 仍暴露 `-480 (UTC+8)`；同时 Chrome 137+ 正式版已禁用命令行 `--load-extension`。
//! 2. 区域风控脚本通过 Canvas `measureText`、DOM `offsetWidth`、`document.fonts.check`、`queryLocalFonts`
//!    及 `speechSynthesis.getVoices` 探测宿主机安装的 `Microsoft YaHei`、`SimSun`、`PingFang SC` 等简繁中文字体与中文语音包。
//!
//! 本模块在【绝不修改宿主机真实系统时钟、时区与系统字体】的前提下，通过独立 `--user-data-dir` 下的本地 `127.0.0.1`
//! 随机端口 CDP 通道（零 `--enable-automation`、零 `Runtime.enable`，确保 `navigator.webdriver === false`）：
//! - 在 V8 / Blink C++ 原生层对所有既有及新开标签页、子 `<iframe>`、Worker 施加 `Emulation.setTimezoneOverride` 与 `Emulation.setLocaleOverride`；
//! - 通过 `Page.addScriptToEvaluateOnNewDocument` 在页面首字节脚本执行前注入 CJK 区域特征字体与中文 TTS 语音包防枚举护盾。

use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// 全局后台 CDP 守护协程取消句柄：当用户切换新节点再次启动防关联浏览器时，平滑替换旧守护任务。
static ACTIVE_CDP_GUARD: OnceLock<Mutex<Option<watch::Sender<bool>>>> = OnceLock::new();

fn guard_slot() -> &'static Mutex<Option<watch::Sender<bool>>> {
    ACTIVE_CDP_GUARD.get_or_init(|| Mutex::new(None))
}

/// 生成在文档首行 JS 执行前注入的防区域指纹脚本（当目标区域非中文区时屏蔽中文字体枚举与中文语音包暴露）。
pub fn build_anti_correlation_init_script(locale: &str) -> String {
    let trimmed_locale = locale.trim();
    let is_chinese_locale = trimmed_locale.to_ascii_lowercase().starts_with("zh");
    if is_chinese_locale {
        return String::new();
    }
    let safe_lang: String = trimmed_locale
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let effective_lang = if safe_lang.is_empty() {
        "en-US".to_string()
    } else {
        safe_lang
    };
    let primary_subtag = effective_lang.split('-').next().unwrap_or("en").to_string();

    let template = r#"(() => {
  'use strict';
  if (Object.prototype.hasOwnProperty.call(globalThis, '__ngRegionShieldInstalled')) return;
  Object.defineProperty(globalThis, '__ngRegionShieldInstalled', {
    value: true,
    enumerable: false,
    configurable: false,
    writable: false
  });

  const nativeToString = Function.prototype.toString;
  const spoofedFns = new WeakMap();
  const markNative = (fn, orig) => {
    try {
      spoofedFns.set(fn, orig ? nativeToString.call(orig) : 'function () { [native code] }');
    } catch (_) {}
    return fn;
  };
  const wrappedToString = function toString() {
    if (typeof this === 'function' && spoofedFns.has(this)) {
      return spoofedFns.get(this);
    }
    return nativeToString.call(this);
  };
  markNative(wrappedToString, nativeToString);
  try {
    Object.defineProperty(Function.prototype, 'toString', {
      value: wrappedToString,
      writable: true,
      configurable: true,
      enumerable: false
    });
  } catch (_) {}

  // 0. Align Navigator / WorkerNavigator language & languages across macOS Cocoa & hot-switched tabs
  const TARGET_LANG = '__NG_TARGET_LANG__';
  const TARGET_LANGS = Object.freeze(
    TARGET_LANG.indexOf('-') !== -1 ? [TARGET_LANG, '__NG_PRIMARY_SUBTAG__'] : [TARGET_LANG]
  );
  for (const Nav of [globalThis.Navigator, globalThis.WorkerNavigator]) {
    if (!Nav || !Nav.prototype) continue;
    const langDesc = Object.getOwnPropertyDescriptor(Nav.prototype, 'language');
    if (langDesc && typeof langDesc.get === 'function') {
      const getLang = markNative(function get() { return TARGET_LANG; }, langDesc.get);
      Object.defineProperty(Nav.prototype, 'language', { ...langDesc, get: getLang });
    }
    const langsDesc = Object.getOwnPropertyDescriptor(Nav.prototype, 'languages');
    if (langsDesc && typeof langsDesc.get === 'function') {
      const getLangs = markNative(function get() { return TARGET_LANGS; }, langsDesc.get);
      Object.defineProperty(Nav.prototype, 'languages', { ...langsDesc, get: getLangs });
    }
  }

  const BLOCKED_CJK_FONTS = new Set([
    'microsoft yahei', 'microsoft yahei ui', 'microsoft yahei light',
    'simsun', 'nsimsun', 'simsun-extb', 'simsun-extg', 'simhei',
    'kaiti', 'kaiti_gb2312', 'fangsong', 'fangsong_gb2312',
    'dengxian', 'dengxian light', 'youyuan', 'lisu',
    'stxihei', 'stkaiti', 'stsong', 'stfangsong', 'stzhongsong',
    'stcaiyun', 'sthupo', 'stliti', 'stxingkai', 'stxinwei',
    'fzshuti', 'fzyaoti', 'fzltkh', 'fzltxh',
    'microsoft jhenghei', 'microsoft jhenghei ui', 'microsoft jhenghei light',
    'pmingliu', 'mingliu', 'mingliu-extb', 'pmingliu-extb', 'mingliu_hkscs', 'dfkai-sb',
    'pingfang sc', 'pingfang tc', 'pingfang hk', 'pingfang mo',
    'heiti sc', 'heiti tc', 'songti sc', 'songti tc',
    'kaiti sc', 'kaiti tc', 'yuanti sc', 'yuanti tc',
    'lingwai sc', 'lingwai tc', 'libian sc', 'libian tc',
    'hiragino sans gb', 'hiragino sans cns', 'lantinghei sc', 'lantinghei tc',
    'baoli sc', 'hanzipen sc', 'hannotate sc', 'wawati sc', 'weibei sc', 'xingkai sc', 'yuppy sc',
    'source han sans sc', 'source han sans cn', 'source han sans tc', 'source han sans tw', 'source han sans hk',
    'source han serif sc', 'source han serif cn', 'source han serif tc',
    'noto sans cjk sc', 'noto sans cjk tc', 'noto sans cjk hk', 'noto sans sc', 'noto sans tc', 'noto sans hk',
    'noto serif cjk sc', 'noto serif cjk tc', 'noto serif sc', 'noto serif tc',
    'wenquanyi micro hei', 'wenquanyi zen hei', 'droid sans fallback',
    'harmonyos sans sc', 'harmonyos sans tc', 'misans', 'alibaba puhuiti', 'oppo sans', 'sarasa ui sc',
    'stheiti', 'apple ligothic', 'apple lisung', 'biaukai', 'biaukai tc'
  ]);
  const HAN_CHAR_RE = /[\u3400-\u9fff\uf900-\ufaff]/;

  const isBlockedFamily = (raw) => {
    if (typeof raw !== 'string') return false;
    const clean = raw.trim().replace(/^['"]+|['"]+$/g, '').trim().replace(/^\.+/, '').toLowerCase();
    if (!clean) return false;
    return BLOCKED_CJK_FONTS.has(clean) || HAN_CHAR_RE.test(clean);
  };

  const splitCssFamilies = (listStr) => {
    const out = [];
    let cur = '';
    let quote = '';
    for (let i = 0; i < listStr.length; i++) {
      const ch = listStr[i];
      if (quote) {
        cur += ch;
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
      } else if (ch === ',') {
        out.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) out.push(cur);
    return out;
  };

  const cleanFamilyList = (listStr, emptyFallback = 'sans-serif') => {
    if (typeof listStr !== 'string' || !listStr) return listStr;
    const parts = splitCssFamilies(listStr);
    let removed = false;
    const kept = [];
    for (let i = 0; i < parts.length; i++) {
      if (isBlockedFamily(parts[i])) {
        removed = true;
      } else {
        kept.push(parts[i].trim());
      }
    }
    if (!removed) return listStr;
    return kept.length > 0 ? kept.join(', ') : emptyFallback;
  };

  const FONT_SHORTHAND_RE = /^(.*?(?:\b\d+(?:\.\d+)?(?:px|pt|pc|em|rem|ex|ch|vw|vh|vmin|vmax|cm|mm|in|%)|\b(?:xx-small|x-small|small|medium|large|x-large|xx-large|xxx-large|smaller|larger))(?:\s*\/\s*[^\s,]+)?\s+)(.+)$/i;

  const cleanFontShorthand = (val) => {
    if (typeof val !== 'string' || !val) return val;
    const m = FONT_SHORTHAND_RE.exec(val);
    if (!m) return val;
    const cleaned = cleanFamilyList(m[2], 'sans-serif');
    return cleaned === m[2] ? val : (m[1] + cleaned);
  };

  const hasAnyBlockedInShorthand = (val) => {
    if (typeof val !== 'string' || !val) return false;
    const m = FONT_SHORTHAND_RE.exec(val);
    const famPart = m ? m[2] : val;
    return splitCssFamilies(famPart).some(isBlockedFamily);
  };

  // 1. Canvas 2D & OffscreenCanvas 2D measureText 字体宽度探测防护
  for (const Ctx of [globalThis.CanvasRenderingContext2D, globalThis.OffscreenCanvasRenderingContext2D]) {
    if (!Ctx || !Ctx.prototype) continue;
    const desc = Object.getOwnPropertyDescriptor(Ctx.prototype, 'font');
    if (desc && typeof desc.set === 'function') {
      const origSet = desc.set;
      const wrappedSet = markNative(function set(v) {
        return origSet.call(this, cleanFontShorthand(v));
      }, origSet);
      Object.defineProperty(Ctx.prototype, 'font', { ...desc, set: wrappedSet });
    }
  }

  // 2. DOM CSSStyleDeclaration (offsetWidth / getBoundingClientRect) 字体探测防护
  if (globalThis.CSSStyleDeclaration && CSSStyleDeclaration.prototype) {
    const proto = CSSStyleDeclaration.prototype;
    for (const [prop, cleaner] of [['fontFamily', cleanFamilyList], ['font', cleanFontShorthand]]) {
      const desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (desc && typeof desc.set === 'function') {
        const origSet = desc.set;
        const wrappedSet = markNative(function set(v) {
          return origSet.call(this, cleaner(v));
        }, origSet);
        Object.defineProperty(proto, prop, { ...desc, set: wrappedSet });
      }
    }
    if (typeof proto.setProperty === 'function') {
      const origSetProp = proto.setProperty;
      proto.setProperty = markNative(function setProperty(name, value, priority) {
        let nextVal = value;
        if (typeof name === 'string' && typeof value === 'string') {
          const lower = name.trim().toLowerCase();
          if (lower === 'font-family') nextVal = cleanFamilyList(value);
          else if (lower === 'font') nextVal = cleanFontShorthand(value);
        }
        return origSetProp.call(this, name, nextVal, priority);
      }, origSetProp);
    }
    if (typeof proto.cssText !== 'undefined') {
      const cssDesc = Object.getOwnPropertyDescriptor(proto, 'cssText');
      if (cssDesc && typeof cssDesc.set === 'function') {
        const origCssSet = cssDesc.set;
        const cleanInlineStyle = (txt) => {
          if (typeof txt !== 'string' || txt.toLowerCase().indexOf('font') === -1) return txt;
          return txt.replace(/(font-family\s*:\s*)([^;!]+)(!important)?/gi, (_, p1, p2, p3) => {
            return p1 + cleanFamilyList(p2) + (p3 ? ' ' + p3 : '');
          });
        };
        const wrappedCssSet = markNative(function set(v) {
          return origCssSet.call(this, cleanInlineStyle(v));
        }, origCssSet);
        Object.defineProperty(proto, 'cssText', { ...cssDesc, set: wrappedCssSet });
      }
    }
  }

  // 3. Element.setAttribute('style', ...) 内联字体探测防护
  if (globalThis.Element && Element.prototype && typeof Element.prototype.setAttribute === 'function') {
    const origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = markNative(function setAttribute(name, value) {
      let nextVal = value;
      if (typeof name === 'string' && name.toLowerCase() === 'style' && typeof value === 'string' && value.toLowerCase().indexOf('font') !== -1) {
        nextVal = value.replace(/(font-family\s*:\s*)([^;!]+)(!important)?/gi, (_, p1, p2, p3) => {
          return p1 + cleanFamilyList(p2) + (p3 ? ' ' + p3 : '');
        });
      }
      return origSetAttr.call(this, name, nextVal);
    }, origSetAttr);
  }

  // 4. FontFaceSet.prototype.check & window.queryLocalFonts 枚举防护
  if (globalThis.FontFaceSet && FontFaceSet.prototype && typeof FontFaceSet.prototype.check === 'function') {
    const origCheck = FontFaceSet.prototype.check;
    FontFaceSet.prototype.check = markNative(function check(font, text) {
      if (typeof font === 'string' && hasAnyBlockedInShorthand(font)) {
        const cleaned = cleanFontShorthand(font);
        const m = FONT_SHORTHAND_RE.exec(font);
        if (m && splitCssFamilies(m[2]).every(isBlockedFamily)) {
          return false;
        }
        return text === undefined ? origCheck.call(this, cleaned) : origCheck.call(this, cleaned, text);
      }
      return text === undefined ? origCheck.call(this, font) : origCheck.call(this, font, text);
    }, origCheck);
  }

  if (typeof globalThis.queryLocalFonts === 'function') {
    const origQuery = globalThis.queryLocalFonts;
    globalThis.queryLocalFonts = markNative(async function queryLocalFonts(opts) {
      const list = await origQuery.call(this, opts);
      return Array.isArray(list)
        ? list.filter((f) => !isBlockedFamily(f?.family || '') && !isBlockedFamily(f?.fullName || ''))
        : list;
    }, origQuery);
  }

  // 5. SpeechSynthesis 本地中文 TTS 语音包侧信道过滤（含 Windows Huihui/Kangkang 与 macOS Tingting/Sinji/Meijia）
  const MAC_CN_VOICE_RE = /\b(ting-?ting|sin-?ji|mei-?jia|yaoyao|huihui|kangkang|xiaoxiao|yunxi)\b/i;
  if (globalThis.SpeechSynthesis && SpeechSynthesis.prototype && typeof SpeechSynthesis.prototype.getVoices === 'function') {
    const origGetVoices = SpeechSynthesis.prototype.getVoices;
    SpeechSynthesis.prototype.getVoices = markNative(function getVoices() {
      const voices = origGetVoices.call(this);
      return Array.isArray(voices)
        ? voices.filter((v) => !String(v?.lang || '').toLowerCase().startsWith('zh') && !HAN_CHAR_RE.test(String(v?.name || '')) && !MAC_CN_VOICE_RE.test(String(v?.name || '')))
        : voices;
    }, origGetVoices);
  }
})();"#;
    template
        .replace("__NG_TARGET_LANG__", &effective_lang)
        .replace("__NG_PRIMARY_SUBTAG__", &primary_subtag)
}

/// 解析 Chromium `DevToolsActivePort` 文件内容（第 1 行为本地端口，第 2 行为 `/devtools/browser/<id>` 路径）。
pub fn parse_devtools_active_port(content: &str) -> Option<(u16, String)> {
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let port: u16 = lines.next()?.parse().ok()?;
    if port == 0 {
        return None;
    }
    let path = lines.next()?;
    if !path.starts_with("/devtools/") {
        return None;
    }
    Some((port, path.to_string()))
}

/// 极简纯 Rust 本地回环 RFC 6455 WebSocket 客户端（仅连接 `127.0.0.1` DevTools 端点，零额外依赖）。
struct LocalWsClient {
    stream: TcpStream,
    rx_buf: Vec<u8>,
    mask_seed: u32,
}

impl LocalWsClient {
    async fn connect(port: u16, path: &str) -> Result<Self, String> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr))
            .await
            .map_err(|_| "连接本地浏览器 CDP 端口超时".to_string())?
            .map_err(|e| format!("无法连接本地浏览器 CDP 端口: {e}"))?;
        let _ = stream.set_nodelay(true);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("发送 CDP WebSocket 握手失败: {e}"))?;

        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .map_err(|_| "等待 CDP WebSocket 握手响应超时".to_string())?
                .map_err(|e| format!("读取 CDP WebSocket 握手响应失败: {e}"))?;
            if n == 0 {
                return Err("浏览器关闭了 CDP 握手连接".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 16 * 1024 {
                return Err("CDP 握手响应头超出上限".to_string());
            }
        };

        let status_line = String::from_utf8_lossy(&buf[..header_end]);
        let first_line = status_line.lines().next().unwrap_or("");
        if !first_line.contains(" 101 ") {
            return Err(format!("CDP WebSocket 握手未获 101 确认: {first_line}"));
        }

        let leftover = buf[header_end + 4..].to_vec();
        Ok(Self {
            stream,
            rx_buf: leftover,
            mask_seed: 0x5A3C_9E17,
        })
    }

    async fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send_frame(0x1, text.as_bytes()).await
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        self.mask_seed = self
            .mask_seed
            .wrapping_mul(1664525)
            .wrapping_add(1013904223);
        let mask = self.mask_seed.to_le_bytes();
        let len = payload.len();
        let mut frame = Vec::with_capacity(14 + len);
        frame.push(0x80 | (opcode & 0x0F));
        if len <= 125 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("写入 CDP 帧失败: {e}"))
    }

    async fn ensure_bytes(&mut self, needed: usize) -> Result<(), String> {
        let mut tmp = [0u8; 8192];
        while self.rx_buf.len() < needed {
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取 CDP 帧失败: {e}"))?;
            if n == 0 {
                return Err("CDP 连接已关闭".to_string());
            }
            self.rx_buf.extend_from_slice(&tmp[..n]);
            if self.rx_buf.len() > 16 * 1024 * 1024 {
                return Err("CDP 接收缓冲区超过 16 MiB 安全上限".to_string());
            }
        }
        Ok(())
    }

    async fn recv_text(&mut self) -> Result<String, String> {
        let mut message_bytes = Vec::new();
        loop {
            self.ensure_bytes(2).await?;
            let b0 = self.rx_buf[0];
            let b1 = self.rx_buf[1];
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            let mut len = (b1 & 0x7F) as usize;
            let mut hdr_len = 2usize;

            if len == 126 {
                self.ensure_bytes(4).await?;
                len = u16::from_be_bytes([self.rx_buf[2], self.rx_buf[3]]) as usize;
                hdr_len = 4;
            } else if len == 127 {
                self.ensure_bytes(10).await?;
                let raw_len = u64::from_be_bytes([
                    self.rx_buf[2],
                    self.rx_buf[3],
                    self.rx_buf[4],
                    self.rx_buf[5],
                    self.rx_buf[6],
                    self.rx_buf[7],
                    self.rx_buf[8],
                    self.rx_buf[9],
                ]);
                if raw_len > 16 * 1024 * 1024 {
                    return Err("单帧 CDP 载荷超出 16 MiB 上限".to_string());
                }
                len = raw_len as usize;
                hdr_len = 10;
            }

            let mask_len = if masked { 4 } else { 0 };
            let total_frame_len = hdr_len + mask_len + len;
            self.ensure_bytes(total_frame_len).await?;

            let mut payload = self.rx_buf[hdr_len + mask_len..total_frame_len].to_vec();
            if masked {
                let mask = [
                    self.rx_buf[hdr_len],
                    self.rx_buf[hdr_len + 1],
                    self.rx_buf[hdr_len + 2],
                    self.rx_buf[hdr_len + 3],
                ];
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            self.rx_buf.drain(..total_frame_len);

            match opcode {
                0x8 => return Err("浏览器主动关闭了 CDP 会话".to_string()),
                0x9 => {
                    // Ping -> Pong
                    let _ = self.send_frame(0xA, &payload).await;
                }
                0xA => {}
                0x1 | 0x0 => {
                    message_bytes.extend_from_slice(&payload);
                    if fin {
                        return Ok(String::from_utf8_lossy(&message_bytes).into_owned());
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ShieldProfile<'a> {
    timezone: &'a str,
    locale: &'a str,
    init_script: &'a str,
}

/// 为单个已附着的 Target Session（Page / OOPIF iframe / Worker）下发原生 C++ 时区、区域与字体防探测脚本。
async fn apply_shield_to_session(
    ws: &mut LocalWsClient,
    next_id: &mut u64,
    session_id: &str,
    target_type: &str,
    waiting_for_debugger: bool,
    profile: ShieldProfile<'_>,
) -> Result<(), String> {
    let tz_cmd = json!({
        "id": *next_id,
        "sessionId": session_id,
        "method": "Emulation.setTimezoneOverride",
        "params": { "timezoneId": profile.timezone }
    });
    *next_id += 1;
    ws.send_text(&tz_cmd.to_string()).await?;

    let loc_cmd = json!({
        "id": *next_id,
        "sessionId": session_id,
        "method": "Emulation.setLocaleOverride",
        "params": { "locale": profile.locale }
    });
    *next_id += 1;
    ws.send_text(&loc_cmd.to_string()).await?;

    if matches!(target_type, "page" | "iframe" | "webview") && !profile.init_script.is_empty() {
        let page_en = json!({
            "id": *next_id,
            "sessionId": session_id,
            "method": "Page.enable",
            "params": {}
        });
        *next_id += 1;
        ws.send_text(&page_en.to_string()).await?;

        let add_script = json!({
            "id": *next_id,
            "sessionId": session_id,
            "method": "Page.addScriptToEvaluateOnNewDocument",
            "params": { "source": profile.init_script }
        });
        *next_id += 1;
        ws.send_text(&add_script.to_string()).await?;
    }

    if waiting_for_debugger {
        let resume = json!({
            "id": *next_id,
            "sessionId": session_id,
            "method": "Runtime.runIfWaitingForDebugger",
            "params": {}
        });
        *next_id += 1;
        ws.send_text(&resume.to_string()).await?;
    }
    Ok(())
}

async fn send_and_wait_response(
    ws: &mut LocalWsClient,
    next_id: &mut u64,
    method: &str,
    params: Value,
    session_id: Option<&str>,
    profile: ShieldProfile<'_>,
) -> Result<Value, String> {
    let target_id = *next_id;
    *next_id += 1;
    let payload = match session_id {
        Some(sid) => {
            json!({ "id": target_id, "sessionId": sid, "method": method, "params": params })
        }
        None => json!({ "id": target_id, "method": method, "params": params }),
    };
    ws.send_text(&payload.to_string()).await?;

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let raw = tokio::time::timeout(Duration::from_secs(4), ws.recv_text())
            .await
            .map_err(|_| format!("等待 CDP {method} 响应超时"))??;
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if doc.get("id").and_then(Value::as_u64) == Some(target_id) {
            return Ok(doc);
        }
        // 在等待响应期间同步处理新附着的 Target 事件，确保不阻塞任何并发子窗口
        handle_cdp_event(&doc, ws, next_id, profile).await?;
    }
    Err(format!("等待 CDP {method} 响应超时"))
}

async fn handle_cdp_event(
    doc: &Value,
    ws: &mut LocalWsClient,
    next_id: &mut u64,
    profile: ShieldProfile<'_>,
) -> Result<(), String> {
    if doc.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
        let sid = doc
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let ttype = doc
            .pointer("/params/targetInfo/type")
            .and_then(Value::as_str)
            .unwrap_or("page");
        let waiting = doc
            .pointer("/params/waitingForDebugger")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !sid.is_empty() {
            apply_shield_to_session(ws, next_id, sid, ttype, waiting, profile).await?;
        }
    }
    Ok(())
}

/// 尝试读取 `profile_dir/DevToolsActivePort` 并检测是否已有存活的受保护防关联浏览器实例。
pub async fn try_connect_existing_devtools(profile_dir: &Path) -> Option<(u16, String)> {
    let port_file = profile_dir.join("DevToolsActivePort");
    let raw = std::fs::read_to_string(&port_file).ok()?;
    let (port, ws_path) = parse_devtools_active_port(&raw)?;
    let _ = LocalWsClient::connect(port, &ws_path).await.ok()?;
    Some((port, ws_path))
}

/// 连接防关联浏览器的本地 CDP 端点，完成所有既有标签页的原生 C++ 时区/区域/字体护盾挂载，
/// 打开或导航至 `target_url`，并在后台持续驻留自动保护后续新开的所有标签页、`<iframe>` 与 Worker。
pub async fn attach_and_spawn_cdp_shield(
    port: u16,
    ws_path: String,
    timezone: String,
    locale: String,
    target_url: String,
    open_new_tab: bool,
) -> Result<(), String> {
    let mut ws = LocalWsClient::connect(port, &ws_path).await?;
    let init_script = build_anti_correlation_init_script(&locale);
    let mut next_id: u64 = 1;

    // 取消上一轮残留的 CDP 守护任务（若有）
    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Ok(mut slot) = guard_slot().lock() {
        if let Some(prev_tx) = slot.replace(stop_tx) {
            let _ = prev_tx.send(true);
        }
    }

    let prof = ShieldProfile {
        timezone: &timezone,
        locale: &locale,
        init_script: &init_script,
    };

    // 1. 开启全局自动附着（waitForDebuggerOnStart=true 确保任何新开标签页在第 0 微秒先挂好时区与字体护盾再执行网页 JS！）
    let _ = send_and_wait_response(
        &mut ws,
        &mut next_id,
        "Target.setAutoAttach",
        json!({
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true
        }),
        None,
        prof,
    )
    .await?;

    // 2. 枚举当前所有已打开的页面，逐一附着并应用最新时区、区域与字体护盾
    let targets_doc = send_and_wait_response(
        &mut ws,
        &mut next_id,
        "Target.getTargets",
        json!({}),
        None,
        prof,
    )
    .await?;

    let mut initial_blank_session: Option<String> = None;
    if let Some(arr) = targets_doc
        .pointer("/result/targetInfos")
        .and_then(Value::as_array)
    {
        for info in arr {
            let ttype = info.get("type").and_then(Value::as_str).unwrap_or("");
            if !matches!(
                ttype,
                "page" | "iframe" | "worker" | "service_worker" | "shared_worker"
            ) {
                continue;
            }
            let Some(tid) = info.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            let url = info.get("url").and_then(Value::as_str).unwrap_or("");
            let att = send_and_wait_response(
                &mut ws,
                &mut next_id,
                "Target.attachToTarget",
                json!({ "targetId": tid, "flatten": true }),
                None,
                prof,
            )
            .await?;
            if let Some(sid) = att.pointer("/result/sessionId").and_then(Value::as_str) {
                apply_shield_to_session(&mut ws, &mut next_id, sid, ttype, false, prof).await?;
                if ttype == "page"
                    && initial_blank_session.is_none()
                    && (url.is_empty() || url == "about:blank")
                {
                    initial_blank_session = Some(sid.to_string());
                }
            }
        }
    }

    // 3. 通过一次同步栅栏确保上述时区覆写与预注入脚本已在浏览器进程全部生效后，再导航或新建目标页面
    let _ = send_and_wait_response(
        &mut ws,
        &mut next_id,
        "Browser.getVersion",
        json!({}),
        None,
        prof,
    )
    .await?;

    if open_new_tab {
        let created = send_and_wait_response(
            &mut ws,
            &mut next_id,
            "Target.createTarget",
            json!({ "url": target_url }),
            None,
            prof,
        )
        .await?;
        if let Some(tid) = created.pointer("/result/targetId").and_then(Value::as_str) {
            let _ = send_and_wait_response(
                &mut ws,
                &mut next_id,
                "Target.activateTarget",
                json!({ "targetId": tid }),
                None,
                prof,
            )
            .await;
        }
    } else if let Some(ref blank_sid) = initial_blank_session {
        let _ = send_and_wait_response(
            &mut ws,
            &mut next_id,
            "Page.navigate",
            json!({ "url": target_url }),
            Some(blank_sid),
            prof,
        )
        .await?;
    } else {
        let created = send_and_wait_response(
            &mut ws,
            &mut next_id,
            "Target.createTarget",
            json!({ "url": target_url }),
            None,
            prof,
        )
        .await?;
        if let Some(tid) = created.pointer("/result/targetId").and_then(Value::as_str) {
            let _ = send_and_wait_response(
                &mut ws,
                &mut next_id,
                "Target.activateTarget",
                json!({ "targetId": tid }),
                None,
                prof,
            )
            .await;
        }
    }

    // 4. 在后台轻量驻留：每当用户新开标签页、弹窗、嵌套 iframe 或 Worker 时自动在首微秒注入时区与字体护盾，浏览器关闭时自动退出
    tokio::spawn(async move {
        let bg_prof = ShieldProfile {
            timezone: &timezone,
            locale: &locale,
            init_script: &init_script,
        };
        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                msg = ws.recv_text() => {
                    match msg {
                        Ok(raw) => {
                            if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
                                if handle_cdp_event(&doc, &mut ws, &mut next_id, bg_prof).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_devtools_active_port_file_accurately() {
        let sample = "55108\n/devtools/browser/20bdf293-96cb-4753-90d6-1cc3b84fdc94\n";
        let (port, path) = parse_devtools_active_port(sample).expect("valid port file");
        assert_eq!(port, 55108);
        assert_eq!(
            path,
            "/devtools/browser/20bdf293-96cb-4753-90d6-1cc3b84fdc94"
        );

        assert!(parse_devtools_active_port("0\n/devtools/browser/abc").is_none());
        assert!(parse_devtools_active_port("9222\n/evil/path").is_none());
    }

    #[test]
    fn builds_cjk_shield_for_non_chinese_locales_only() {
        let us_script = build_anti_correlation_init_script("en-US");
        assert!(us_script.contains("microsoft yahei"));
        assert!(us_script.contains("lingwai sc"));
        assert!(us_script.contains("TARGET_LANG = 'en-US'"));
        assert!(us_script.contains("CanvasRenderingContext2D"));
        assert!(us_script.contains("CSSStyleDeclaration"));

        let tw_script = build_anti_correlation_init_script("zh-TW");
        assert!(tw_script.is_empty());
    }
}
