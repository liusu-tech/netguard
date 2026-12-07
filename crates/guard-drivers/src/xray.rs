use crate::{resolve_engine_binary, CoreDriver, CoreLaunchSpec, DriverError, RenderContext};
use guard_policy::{IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol};
use guard_protocol::{CaptureMode, EngineKind};
use serde_json::{json, Value};
use std::path::Path;

pub struct XrayDriver;

pub fn compile_xray_outbound(
    node: &NodeSpec,
    tag: &str,
    dialer_tag: Option<&str>,
) -> Result<Value, DriverError> {
    let (protocol, settings) = match (&node.protocol, &node.auth) {
        (
            ProxyProtocol::Vless,
            NodeAuth::Vless {
                uuid,
                flow,
                encryption,
            },
        ) => {
            let mut user = json!({
                "id": uuid,
                "encryption": encryption.as_deref().unwrap_or("none"),
            });
            if let Some(f) = flow {
                user["flow"] = json!(f);
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": node.pinned_ip.to_string(),
                        "port": node.port,
                        "users": [user]
                    }]
                }),
            )
        }
        (ProxyProtocol::Trojan, NodeAuth::Trojan { password }) => (
            "trojan",
            json!({
                "servers": [{
                    "address": node.pinned_ip.to_string(),
                    "port": node.port,
                    "password": password
                }]
            }),
        ),
        (
            ProxyProtocol::Vmess,
            NodeAuth::Vmess {
                uuid,
                alter_id,
                security,
            },
        ) => (
            "vmess",
            json!({
                "vnext": [{
                    "address": node.pinned_ip.to_string(),
                    "port": node.port,
                    "users": [{
                        "id": uuid,
                        "alterId": alter_id,
                        "security": security.as_deref().unwrap_or("auto")
                    }]
                }]
            }),
        ),
        (ProxyProtocol::Shadowsocks, NodeAuth::Shadowsocks { cipher, password }) => (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": node.pinned_ip.to_string(),
                    "port": node.port,
                    "method": cipher,
                    "password": password
                }]
            }),
        ),
        (ProxyProtocol::Hysteria2, _) => {
            return Err(DriverError::Unsupported(
                "Xray-core 不支持 Hysteria2，请切换 Mihomo、sing-box 或自定义 Hysteria2 引擎"
                    .into(),
            ));
        }
        _ => {
            return Err(DriverError::CompileError("节点协议与凭证不匹配".into()));
        }
    };

    let network = match node.transport {
        NodeTransport::Tcp => "tcp",
        NodeTransport::Ws => "ws",
        NodeTransport::Grpc => "grpc",
        NodeTransport::HttpUpgrade => "httpupgrade",
        NodeTransport::Udp => {
            return Err(DriverError::Unsupported("Xray 不支持该 UDP 传输".into()));
        }
    };

    let mut stream = json!({ "network": network });
    if let Some(ws) = &node.ws_opts {
        let mut ws_obj = json!({ "path": ws.path });
        if let Some(host) = &ws.host {
            ws_obj["host"] = json!(host);
        }
        stream["wsSettings"] = ws_obj;
    }
    if let Some(grpc) = &node.grpc_opts {
        stream["grpcSettings"] = json!({ "serviceName": grpc.service_name });
    }

    if let Some(tls) = &node.tls {
        if let Some(reality) = &tls.reality {
            stream["security"] = json!("reality");
            stream["realitySettings"] = json!({
                "serverName": tls.server_name,
                "fingerprint": tls.fingerprint.as_deref().unwrap_or("chrome"),
                "publicKey": reality.public_key,
                "shortId": reality.short_id,
            });
        } else {
            stream["security"] = json!("tls");
            let mut tls_obj = json!({
                "serverName": tls.server_name,
                "allowInsecure": false,
            });
            if let Some(fp) = &tls.fingerprint {
                tls_obj["fingerprint"] = json!(fp);
            }
            if !tls.alpn.is_empty() {
                tls_obj["alpn"] = json!(tls.alpn);
            }
            stream["tlsSettings"] = tls_obj;
        }
    } else {
        stream["security"] = json!("none");
    }

    if let Some(up_tag) = dialer_tag {
        stream["sockopt"] = json!({ "dialerProxy": up_tag });
    }

    Ok(json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream
    }))
}

fn push_xray_chain(
    node: &NodeSpec,
    tag: &str,
    outbounds: &mut Vec<Value>,
) -> Result<(), DriverError> {
    let dialer_tag = if let Some(upstream) = node.dialer_proxy.as_deref() {
        let up_tag = format!("{tag}-via");
        push_xray_chain(upstream, &up_tag, outbounds)?;
        Some(up_tag)
    } else {
        None
    };
    outbounds.push(compile_xray_outbound(node, tag, dialer_tag.as_deref())?);
    Ok(())
}

pub fn compile_xray_config(
    profile: &IsolationProfile,
    ctx: &RenderContext,
) -> Result<Value, DriverError> {
    if profile.nodes.is_empty() {
        return Err(DriverError::CompileError("至少需要一个代理节点".into()));
    }
    let mut outbounds = Vec::new();
    let mut proxy_tags = Vec::new();
    for (idx, node) in profile.nodes.iter().enumerate() {
        let tag = format!("guard-{}", idx + 1);
        push_xray_chain(node, &tag, &mut outbounds)?;
        proxy_tags.push(tag);
    }
    // Fail-Closed fallback: NEVER emit a `freedom` (DIRECT) outbound.
    outbounds.push(json!({
        "tag": "block",
        "protocol": "blackhole"
    }));

    let mut cfg = json!({
        "log": { "loglevel": "error" },
        "inbounds": [{
            "tag": "ng-socks-in",
            "listen": "127.0.0.1",
            "port": ctx.local_socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{
                    "user": ctx.socks_username,
                    "pass": ctx.socks_password
                }],
                "udp": true
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls"],
                "routeOnly": false
            }
        }],
        "outbounds": outbounds
    });

    if proxy_tags.len() > 1 {
        cfg["observatory"] = json!({
            "subjectSelector": ["guard-"],
            "probeURL": "http://1.1.1.1/cdn-cgi/trace",
            "probeInterval": "25s"
        });
        cfg["routing"] = json!({
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "guard-pool",
                "selector": ["guard-"],
                "strategy": { "type": "leastPing" },
                "fallbackTag": proxy_tags[0]
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["ng-socks-in"],
                "balancerTag": "guard-pool"
            }]
        });
    } else {
        cfg["routing"] = json!({
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "inboundTag": ["ng-socks-in"],
                "outboundTag": proxy_tags[0]
            }]
        });
    }

    Ok(cfg)
}

impl CoreDriver for XrayDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Xray
    }

    fn supports_capture_mode(&self, mode: CaptureMode) -> bool {
        matches!(mode, CaptureMode::UnifiedTunSocks5)
    }

    fn render_launch_spec(
        &self,
        profile: &IsolationProfile,
        ctx: &RenderContext,
        runtime_config_path: &Path,
        _runtime_home_dir: &Path,
    ) -> Result<CoreLaunchSpec, DriverError> {
        if !self.supports_capture_mode(ctx.capture_mode) {
            return Err(DriverError::Unsupported(
                "Xray 驱动请使用统一内建 TUN (UnifiedTunSocks5) 模式".into(),
            ));
        }
        let binary_path = resolve_engine_binary(EngineKind::Xray, ctx.binary_override.as_deref())?;
        let rendered = serde_json::to_string_pretty(&compile_xray_config(profile, ctx)?)
            .map_err(|e| DriverError::CompileError(e.to_string()))?;
        let cfg_str = runtime_config_path.display().to_string();

        Ok(CoreLaunchSpec {
            engine: EngineKind::Xray,
            binary_path,
            expected_sha256: None,
            args: vec!["run".into(), "-c".into(), cfg_str.clone()],
            validate_args: Some(vec!["run".into(), "-test".into(), "-c".into(), cfg_str]),
            rendered_config: Some(rendered),
            config_path: Some(runtime_config_path.to_path_buf()),
            local_socks_port: ctx.local_socks_port,
            socks_auth: Some((ctx.socks_username.clone(), ctx.socks_password.clone())),
            controller_port: None,
            controller_secret: None,
            capture_mode: CaptureMode::UnifiedTunSocks5,
            needs_tun_privilege: false,
        })
    }
}
