use crate::{resolve_engine_binary, CoreDriver, CoreLaunchSpec, DriverError, RenderContext};
use guard_policy::{IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol};
use guard_protocol::{CaptureMode, EngineKind};
use serde_json::{json, Map, Value};
use std::path::Path;

pub struct MihomoDriver;

const GROUP: &str = "GUARD-PROXY";

fn compile_mihomo_proxy(
    node: &NodeSpec,
    name: &str,
    dialer_proxy: Option<&str>,
) -> Result<Value, DriverError> {
    let mut m = Map::new();
    m.insert("name".into(), json!(name));
    m.insert("server".into(), json!(node.pinned_ip.to_string()));
    m.insert("port".into(), json!(node.port));
    m.insert("udp".into(), json!(node.udp));
    m.insert("skip-cert-verify".into(), json!(false));

    let mihomo_net = match node.transport {
        NodeTransport::HttpUpgrade => "ws",
        other => other.as_str(),
    };

    match (&node.protocol, &node.auth) {
        (
            ProxyProtocol::Vless,
            NodeAuth::Vless {
                uuid,
                flow,
                encryption,
            },
        ) => {
            m.insert("type".into(), json!("vless"));
            m.insert("uuid".into(), json!(uuid));
            m.insert("tls".into(), json!(true));
            m.insert("network".into(), json!(mihomo_net));
            if let Some(f) = flow {
                m.insert("flow".into(), json!(f));
            }
            if let Some(enc) = encryption {
                m.insert("encryption".into(), json!(enc));
            }
        }
        (ProxyProtocol::Trojan, NodeAuth::Trojan { password }) => {
            m.insert("type".into(), json!("trojan"));
            m.insert("password".into(), json!(password));
            m.insert("network".into(), json!(mihomo_net));
        }
        (
            ProxyProtocol::Vmess,
            NodeAuth::Vmess {
                uuid,
                alter_id,
                security,
            },
        ) => {
            m.insert("type".into(), json!("vmess"));
            m.insert("uuid".into(), json!(uuid));
            m.insert("alterId".into(), json!(alter_id));
            m.insert(
                "cipher".into(),
                json!(security.as_deref().unwrap_or("auto")),
            );
            m.insert("tls".into(), json!(node.tls.is_some()));
            m.insert("network".into(), json!(mihomo_net));
        }
        (ProxyProtocol::Shadowsocks, NodeAuth::Shadowsocks { cipher, password }) => {
            m.insert("type".into(), json!("ss"));
            m.insert("cipher".into(), json!(cipher));
            m.insert("password".into(), json!(password));
        }
        (ProxyProtocol::Hysteria2, NodeAuth::Hysteria2 { password }) => {
            m.insert("type".into(), json!("hysteria2"));
            m.insert("password".into(), json!(password));
        }
        _ => return Err(DriverError::CompileError("节点协议与凭证不匹配".into())),
    }

    if let Some(tls) = &node.tls {
        let sni_key = match node.protocol {
            ProxyProtocol::Vless | ProxyProtocol::Vmess => "servername",
            ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 => "sni",
            ProxyProtocol::Shadowsocks => "servername",
        };
        m.insert(sni_key.into(), json!(tls.server_name));
        if !tls.alpn.is_empty() {
            m.insert("alpn".into(), json!(tls.alpn));
        }
        if let Some(fp) = &tls.fingerprint {
            m.insert("client-fingerprint".into(), json!(fp));
        }
        if let Some(reality) = &tls.reality {
            m.insert(
                "reality-opts".into(),
                json!({
                    "public-key": reality.public_key,
                    "short-id": reality.short_id,
                }),
            );
        }
    }

    if matches!(
        node.transport,
        NodeTransport::Ws | NodeTransport::HttpUpgrade
    ) {
        let mut ws_obj = json!({
            "path": node.ws_opts.as_ref().map(|w| w.path.as_str()).unwrap_or("/"),
        });
        if let Some(host) = node.ws_opts.as_ref().and_then(|w| w.host.as_ref()) {
            ws_obj["headers"] = json!({ "Host": host });
        }
        if node.transport == NodeTransport::HttpUpgrade {
            ws_obj["v2ray-http-upgrade"] = json!(true);
        }
        m.insert("ws-opts".into(), ws_obj);
    } else if node.transport == NodeTransport::Grpc {
        if let Some(grpc) = &node.grpc_opts {
            m.insert(
                "grpc-opts".into(),
                json!({ "grpc-service-name": grpc.service_name }),
            );
        }
    }

    if let Some(up_name) = dialer_proxy {
        m.insert("dialer-proxy".into(), json!(up_name));
    }

    Ok(Value::Object(m))
}

fn push_mihomo_chain(
    node: &NodeSpec,
    name: &str,
    proxies: &mut Vec<Value>,
) -> Result<(), DriverError> {
    let dialer = if let Some(upstream) = node.dialer_proxy.as_deref() {
        let up_name = format!("{name}-via");
        push_mihomo_chain(upstream, &up_name, proxies)?;
        Some(up_name)
    } else {
        None
    };
    proxies.push(compile_mihomo_proxy(node, name, dialer.as_deref())?);
    Ok(())
}

pub fn compile_mihomo_config(
    profile: &IsolationProfile,
    ctx: &RenderContext,
) -> Result<Value, DriverError> {
    if profile.nodes.is_empty() {
        return Err(DriverError::CompileError("至少需要一个代理节点".into()));
    }
    let mut proxies = Vec::new();
    let mut names = Vec::new();
    for (idx, node) in profile.nodes.iter().enumerate() {
        let name = format!("guard-{}", idx + 1);
        push_mihomo_chain(node, &name, &mut proxies)?;
        names.push(name);
    }

    let doh = vec![
        format!("https://1.1.1.1/dns-query#{GROUP}"),
        format!("https://8.8.8.8/dns-query#{GROUP}"),
    ];

    // 使用纯 IPv4 探活地址 (http://1.1.1.1/cdn-cgi/trace)，彻底斩断代理引擎测活依赖系统 DNS 引发的回环死锁；
    // 单节点直接使用静态 select 组，杜绝瞬时抖动将唯一节点标死；多节点移除 empty-fallback REJECT，防止冷启动健康检查完成前误拒早期请求（WFP 内核层已强制保证物理口 Fail-Closed）。
    let group_obj = if names.len() == 1 {
        json!({
            "name": GROUP,
            "type": "select",
            "proxies": names
        })
    } else {
        json!({
            "name": GROUP,
            "type": "fallback",
            "proxies": names,
            "url": "http://1.1.1.1/cdn-cgi/trace",
            "interval": 25,
            "timeout": 5000,
            "lazy": false
        })
    };

    let find_proc = if ctx.capture_mode == CaptureMode::NativeTun {
        "strict"
    } else {
        "off"
    };

    let mut cfg = json!({
        "mode": "rule",
        "ipv6": !profile.block_ipv6,
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "socks-port": ctx.local_socks_port,
        "authentication": [format!("{}:{}", ctx.socks_username, ctx.socks_password)],
        "log-level": "error",
        "unified-delay": true,
        "tcp-concurrent": true,
        "keep-alive-idle": 60,
        "keep-alive-interval": 15,
        "find-process-mode": find_proc,
        "geo-auto-update": false,
        "profile": { "store-selected": false, "store-fake-ip": false },
        "sniffer": {
            "enable": true,
            "override-destination": true,
            "force-dns-mapping": true,
            "parse-pure-ip": true,
            "sniff": {
                "HTTP": { "ports": [80, "8080-8880"], "override-destination": true },
                "TLS": { "ports": [443, 8443] },
                "QUIC": { "ports": [443, 8443] }
            }
        },
        "proxies": proxies,
        "proxy-groups": [group_obj],
        "rules": [format!("MATCH,{GROUP}")]
    });

    if let Some(ctrl_port) = ctx.controller_port {
        cfg["external-controller"] = json!(format!("127.0.0.1:{ctrl_port}"));
        if let Some(ref secret) = ctx.controller_secret {
            cfg["secret"] = json!(secret);
        }
    }

    match ctx.capture_mode {
        CaptureMode::UnifiedTunSocks5 => {
            cfg["tun"] = json!({ "enable": false });
            cfg["dns"] = json!({ "enable": false });
        }
        CaptureMode::NativeTun => {
            cfg["tun"] = json!({
                "enable": true,
                "device": ctx.tun_interface,
                "stack": "gvisor",
                "inet4-address": ["198.19.247.1/30"],
                "mtu": 1400,
                "auto-route": false,
                "auto-redirect": false,
                "auto-detect-interface": false,
                "strict-route": false,
                "gso": false,
                "dns-hijack": ["any:53", "tcp://any:53"]
            });
            cfg["dns"] = json!({
                "enable": true,
                "cache-algorithm": "arc",
                "listen": format!("{}:53", ctx.dns_listen_addr),
                "ipv6": !profile.block_ipv6,
                "use-system-hosts": false,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.0.1/17",
                "fake-ip-filter": [
                    "*.lan",
                    "*.local",
                    "localhost.ptlogin2.qq.com",
                    "+.msftconnecttest.com",
                    "+.msftncsi.com",
                    "time.*.com",
                    "ntp.*.com"
                ],
                "prefer-h3": false,
                "default-nameserver": ["1.1.1.1", "8.8.8.8"],
                "nameserver": doh,
                "proxy-server-nameserver": doh
            });
        }
    }

    Ok(cfg)
}

impl CoreDriver for MihomoDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Mihomo
    }

    fn supports_capture_mode(&self, _mode: CaptureMode) -> bool {
        true
    }

    fn render_launch_spec(
        &self,
        profile: &IsolationProfile,
        ctx: &RenderContext,
        runtime_config_path: &Path,
        runtime_home_dir: &Path,
    ) -> Result<CoreLaunchSpec, DriverError> {
        let binary_path =
            resolve_engine_binary(EngineKind::Mihomo, ctx.binary_override.as_deref())?;
        let rendered = serde_json::to_string_pretty(&compile_mihomo_config(profile, ctx)?)
            .map_err(|e| DriverError::CompileError(e.to_string()))?;
        let cfg_str = runtime_config_path.display().to_string();
        let home_str = runtime_home_dir.display().to_string();

        Ok(CoreLaunchSpec {
            engine: EngineKind::Mihomo,
            binary_path,
            expected_sha256: None,
            args: vec!["-d".into(), home_str.clone(), "-f".into(), cfg_str.clone()],
            validate_args: Some(vec![
                "-t".into(),
                "-d".into(),
                home_str,
                "-f".into(),
                cfg_str,
            ]),
            rendered_config: Some(rendered),
            config_path: Some(runtime_config_path.to_path_buf()),
            local_socks_port: ctx.local_socks_port,
            socks_auth: Some((ctx.socks_username.clone(), ctx.socks_password.clone())),
            controller_port: ctx.controller_port,
            controller_secret: ctx.controller_secret.clone(),
            capture_mode: ctx.capture_mode,
            needs_tun_privilege: ctx.capture_mode == CaptureMode::NativeTun,
        })
    }
}
