use crate::{resolve_engine_binary, CoreDriver, CoreLaunchSpec, DriverError, RenderContext};
use guard_policy::{IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol};
use guard_protocol::{CaptureMode, EngineKind};
use serde_json::{json, Value};
use std::path::Path;

pub struct V2RayDriver;

fn compile_v2ray_outbound(
    node: &NodeSpec,
    tag: &str,
    dialer_tag: Option<&str>,
) -> Result<Value, DriverError> {
    if let Some(tls) = &node.tls {
        if tls.reality.is_some() {
            return Err(DriverError::Unsupported(
                "V2Fly V2Ray v5 不支持 Reality 协议，请改选 Xray-core 或 Mihomo 引擎".into(),
            ));
        }
    }

    let (protocol, settings) = match (&node.protocol, &node.auth) {
        (
            ProxyProtocol::Vless,
            NodeAuth::Vless {
                uuid,
                flow,
                encryption,
            },
        ) => {
            if flow.as_deref().is_some_and(|f| !f.is_empty()) {
                return Err(DriverError::Unsupported(
                    "V2Fly V2Ray v5 不支持 XTLS flow，请改选 Xray-core 或 Mihomo 引擎".into(),
                ));
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": node.pinned_ip.to_string(),
                        "port": node.port,
                        "users": [{
                            "id": uuid,
                            "encryption": encryption.as_deref().unwrap_or("none")
                        }]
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
                "V2Ray 不支持 Hysteria2 协议，请切换 Mihomo 或 sing-box".into(),
            ));
        }
        _ => return Err(DriverError::CompileError("节点协议与凭证不匹配".into())),
    };

    let network = match node.transport {
        NodeTransport::Tcp => "tcp",
        NodeTransport::Ws => "ws",
        NodeTransport::Grpc => "grpc",
        NodeTransport::HttpUpgrade | NodeTransport::Udp => {
            return Err(DriverError::Unsupported("V2Ray 驱动不支持该传输层".into()));
        }
    };

    let mut stream = json!({ "network": network });
    if let Some(ws) = &node.ws_opts {
        let mut ws_obj = json!({ "path": ws.path });
        if let Some(host) = &ws.host {
            ws_obj["headers"] = json!({ "Host": host });
        }
        stream["wsSettings"] = ws_obj;
    }
    if let Some(grpc) = &node.grpc_opts {
        stream["grpcSettings"] = json!({ "serviceName": grpc.service_name });
    }
    if let Some(tls) = &node.tls {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName": tls.server_name,
            "allowInsecure": false
        });
    } else {
        stream["security"] = json!("none");
    }

    let mut ob = json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream
    });
    if let Some(up_tag) = dialer_tag {
        ob["proxySettings"] = json!({ "tag": up_tag });
    }
    Ok(ob)
}

fn push_v2ray_chain(
    node: &NodeSpec,
    tag: &str,
    outbounds: &mut Vec<Value>,
) -> Result<(), DriverError> {
    let dialer_tag = if let Some(upstream) = node.dialer_proxy.as_deref() {
        let up_tag = format!("{tag}-via");
        push_v2ray_chain(upstream, &up_tag, outbounds)?;
        Some(up_tag)
    } else {
        None
    };
    outbounds.push(compile_v2ray_outbound(node, tag, dialer_tag.as_deref())?);
    Ok(())
}

pub fn compile_v2ray_config(
    profile: &IsolationProfile,
    ctx: &RenderContext,
) -> Result<Value, DriverError> {
    if profile.nodes.is_empty() {
        return Err(DriverError::CompileError("至少需要一个代理节点".into()));
    }
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    for (idx, node) in profile.nodes.iter().enumerate() {
        let tag = format!("guard-{}", idx + 1);
        push_v2ray_chain(node, &tag, &mut outbounds)?;
        tags.push(tag);
    }
    // Fail-Closed: no `freedom` outbound.
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));

    Ok(json!({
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
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "inboundTag": ["ng-socks-in"],
                "outboundTag": tags[0]
            }]
        }
    }))
}

impl CoreDriver for V2RayDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::V2Ray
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
                "V2Ray 驱动仅支持统一内建 TUN (UnifiedTunSocks5) 模式".into(),
            ));
        }
        let binary_path = resolve_engine_binary(EngineKind::V2Ray, ctx.binary_override.as_deref())?;
        let rendered = serde_json::to_string_pretty(&compile_v2ray_config(profile, ctx)?)
            .map_err(|e| DriverError::CompileError(e.to_string()))?;
        let cfg_str = runtime_config_path.display().to_string();

        Ok(CoreLaunchSpec {
            engine: EngineKind::V2Ray,
            binary_path,
            expected_sha256: None,
            args: vec!["run".into(), "-c".into(), cfg_str.clone()],
            validate_args: Some(vec!["test".into(), "-c".into(), cfg_str]),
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
