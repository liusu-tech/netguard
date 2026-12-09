use crate::{resolve_engine_binary, CoreDriver, CoreLaunchSpec, DriverError, RenderContext};
use guard_policy::{IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol};
use guard_protocol::{CaptureMode, EngineKind};
use serde_json::{json, Value};
use std::path::Path;

pub struct SingBoxDriver;

fn compile_singbox_outbound(
    node: &NodeSpec,
    tag: &str,
    detour: Option<&str>,
) -> Result<Value, DriverError> {
    let tls = node.tls.as_ref().map(|t| {
        let mut obj = json!({
            "enabled": true,
            "server_name": t.server_name,
            "insecure": false,
        });
        if !t.alpn.is_empty() {
            obj["alpn"] = json!(t.alpn);
        }
        if let Some(fp) = &t.fingerprint {
            obj["utls"] = json!({ "enabled": true, "fingerprint": fp });
        }
        if let Some(reality) = &t.reality {
            obj["reality"] = json!({
                "enabled": true,
                "public_key": reality.public_key,
                "short_id": reality.short_id,
            });
        }
        obj
    });

    let mut ob = match (&node.protocol, &node.auth) {
        (ProxyProtocol::Vless, NodeAuth::Vless { uuid, flow, .. }) => {
            let mut ob = json!({
                "type": "vless",
                "tag": tag,
                "server": node.pinned_ip.to_string(),
                "server_port": node.port,
                "uuid": uuid,
            });
            if let Some(f) = flow {
                ob["flow"] = json!(f);
            }
            if let Some(t) = tls {
                ob["tls"] = t;
            }
            ob
        }
        (ProxyProtocol::Trojan, NodeAuth::Trojan { password }) => {
            let mut ob = json!({
                "type": "trojan",
                "tag": tag,
                "server": node.pinned_ip.to_string(),
                "server_port": node.port,
                "password": password,
            });
            if let Some(t) = tls {
                ob["tls"] = t;
            }
            ob
        }
        (ProxyProtocol::Hysteria2, NodeAuth::Hysteria2 { password }) => {
            let mut ob = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": node.pinned_ip.to_string(),
                "server_port": node.port,
                "password": password,
            });
            if let Some(t) = tls {
                ob["tls"] = t;
            }
            ob
        }
        (ProxyProtocol::Shadowsocks, NodeAuth::Shadowsocks { cipher, password }) => json!({
            "type": "shadowsocks",
            "tag": tag,
            "server": node.pinned_ip.to_string(),
            "server_port": node.port,
            "method": cipher,
            "password": password,
        }),
        (
            ProxyProtocol::Vmess,
            NodeAuth::Vmess {
                uuid,
                alter_id,
                security,
            },
        ) => {
            let mut ob = json!({
                "type": "vmess",
                "tag": tag,
                "server": node.pinned_ip.to_string(),
                "server_port": node.port,
                "uuid": uuid,
                "alter_id": alter_id,
                "security": security.as_deref().unwrap_or("auto"),
            });
            if let Some(t) = tls {
                ob["tls"] = t;
            }
            ob
        }
        _ => return Err(DriverError::CompileError("节点协议与凭证不匹配".into())),
    };
    match node.transport {
        NodeTransport::Tcp => {}
        NodeTransport::Udp => {
            if node.protocol != ProxyProtocol::Hysteria2 {
                return Err(DriverError::Unsupported(
                    "sing-box 仅对 Hysteria2 支持原生 UDP 传输层".into(),
                ));
            }
        }
        NodeTransport::Ws => {
            let mut tr = json!({ "type": "ws" });
            if let Some(ws) = &node.ws_opts {
                tr["path"] = json!(ws.path);
                if let Some(host) = &ws.host {
                    tr["headers"] = json!({ "Host": host });
                }
            }
            ob["transport"] = tr;
        }
        NodeTransport::Grpc => {
            let mut tr = json!({ "type": "grpc" });
            if let Some(grpc) = &node.grpc_opts {
                tr["service_name"] = json!(grpc.service_name);
            }
            ob["transport"] = tr;
        }
        NodeTransport::HttpUpgrade => {
            let mut tr = json!({ "type": "httpupgrade" });
            if let Some(ws) = &node.ws_opts {
                tr["path"] = json!(ws.path);
                if let Some(host) = &ws.host {
                    tr["host"] = json!(host);
                }
            }
            ob["transport"] = tr;
        }
    }
    if let Some(up_tag) = detour {
        ob["detour"] = json!(up_tag);
    }
    Ok(ob)
}

fn push_singbox_chain(
    node: &NodeSpec,
    tag: &str,
    outbounds: &mut Vec<Value>,
) -> Result<(), DriverError> {
    let detour = if let Some(upstream) = node.dialer_proxy.as_deref() {
        let up_tag = format!("{tag}-via");
        push_singbox_chain(upstream, &up_tag, outbounds)?;
        Some(up_tag)
    } else {
        None
    };
    outbounds.push(compile_singbox_outbound(node, tag, detour.as_deref())?);
    Ok(())
}

pub fn compile_singbox_config(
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
        push_singbox_chain(node, &tag, &mut outbounds)?;
        tags.push(tag);
    }
    let final_tag = if tags.len() > 1 {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "guard-pool",
            "outbounds": tags,
            "url": "http://1.1.1.1/cdn-cgi/trace",
            "interval": "25s"
        }));
        "guard-pool".to_string()
    } else {
        tags[0].clone()
    };
    outbounds.push(json!({ "type": "block", "tag": "block" }));

    Ok(json!({
        "log": { "level": "error" },
        "inbounds": [{
            "type": "socks",
            "tag": "ng-socks-in",
            "listen": "127.0.0.1",
            "listen_port": ctx.local_socks_port,
            "sniff": true,
            "sniff_override_destination": true,
            "users": [{
                "username": ctx.socks_username,
                "password": ctx.socks_password
            }]
        }],
        "outbounds": outbounds,
        "route": {
            "final": final_tag
        }
    }))
}

impl CoreDriver for SingBoxDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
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
                "sing-box 驱动首版仅支持统一内建 TUN 模式".into(),
            ));
        }
        let binary_path =
            resolve_engine_binary(EngineKind::SingBox, ctx.binary_override.as_deref())?;
        let rendered = serde_json::to_string_pretty(&compile_singbox_config(profile, ctx)?)
            .map_err(|e| DriverError::CompileError(e.to_string()))?;
        let cfg_str = runtime_config_path.display().to_string();

        Ok(CoreLaunchSpec {
            engine: EngineKind::SingBox,
            binary_path,
            expected_sha256: None,
            args: vec!["run".into(), "-c".into(), cfg_str.clone()],
            validate_args: Some(vec!["check".into(), "-c".into(), cfg_str]),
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
