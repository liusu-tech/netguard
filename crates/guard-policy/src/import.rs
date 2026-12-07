use crate::node::{
    validate_hostname, validate_public_ip, GrpcOpts, NodeAuth, NodeSpec, NodeTransport,
    ProxyProtocol, RealityConfig, TlsConfig, WsOpts, MAX_CHAIN_HOPS,
};
use crate::PolicyError;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use guard_protocol::{ApprovedEndpoint, TransportProto};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use url::Url;

const MAX_IMPORT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawConfigAudit {
    pub entry_hosts: Vec<(String, u16, TransportProto)>,
    pub has_direct_freedom_outbound: bool,
    pub warnings: Vec<String>,
}

fn check_size(raw: &str) -> Result<(), PolicyError> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(PolicyError::ImportFailed("配置文件超过 8 MiB 上限".into()));
    }
    Ok(())
}

fn sanitize_name(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn is_forbidden_chain_target(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "FREEDOM" | "BLOCK"
    )
}

/// Resolve chain references (`key -> (node, optional_upstream_key)`) with cycle and max-hop checks.
fn attach_chains(
    ordered_keys: Vec<String>,
    raw_map: HashMap<String, (NodeSpec, Option<String>)>,
) -> Vec<NodeSpec> {
    fn build_chain(
        key: &str,
        raw_map: &HashMap<String, (NodeSpec, Option<String>)>,
        visiting: &mut HashSet<String>,
        depth: u8,
    ) -> Option<NodeSpec> {
        if depth > MAX_CHAIN_HOPS || !visiting.insert(key.to_string()) {
            return None;
        }
        let (base, dialer_ref) = raw_map.get(key)?;
        let mut node = base.clone();
        if let Some(up_key) = dialer_ref {
            if is_forbidden_chain_target(up_key) {
                visiting.remove(key);
                return None;
            }
            let upstream = build_chain(up_key, raw_map, visiting, depth + 1)?;
            node.dialer_proxy = Some(Box::new(upstream));
        }
        visiting.remove(key);
        Some(node)
    }

    let mut out = Vec::new();
    for key in ordered_keys {
        let mut visiting = HashSet::new();
        if let Some(resolved) = build_chain(&key, &raw_map, &mut visiting, 1) {
            out.push(resolved);
        }
    }
    out
}

/// 从 Clash / Mihomo YAML 导入规范节点（支持标准 `proxies:`、`Proxy:`、顶层节点列表、单节点片段与 2–3 跳 `dialer-proxy` 链），
/// 同时拒绝证书绕过与路由劫持指令，并在批量导入时自动跳过无法解析的假域名提示节点。
pub fn import_clash_yaml<F>(raw: &str, mut resolve_host: F) -> Result<Vec<NodeSpec>, PolicyError>
where
    F: FnMut(&str) -> Result<IpAddr, PolicyError>,
{
    check_size(raw)?;
    let doc: YamlValue =
        serde_yaml::from_str(raw).map_err(|e| PolicyError::ImportFailed(e.to_string()))?;

    let single_node_vec: Vec<YamlValue>;
    let proxies: &[YamlValue] = if let Some(seq) = doc
        .get("proxies")
        .or_else(|| doc.get("Proxy"))
        .and_then(YamlValue::as_sequence)
    {
        seq.as_slice()
    } else if let Some(seq) = doc.as_sequence() {
        // 兼容直接粘贴 `- name: ...` 顶层节点数组片段。
        seq.as_slice()
    } else if doc.is_mapping() && doc.get("type").is_some() && doc.get("server").is_some() {
        // 兼容直接粘贴单个 Clash 节点 YAML 对象。
        single_node_vec = vec![doc.clone()];
        single_node_vec.as_slice()
    } else if doc.get("proxy-providers").is_some() {
        return Err(PolicyError::ImportFailed(
            "该 Clash YAML 仅包含外部 proxy-providers 引用，无内联 proxies 节点；请直接粘贴对应订阅链接或展开后的配置文件".into(),
        ));
    } else {
        return Err(PolicyError::ImportFailed(
            "Clash YAML 缺少 proxies 列表（若你粘贴的是订阅链接或 vless/trojan/vmess/ss 分享链接，请直接提交或切换格式）".into(),
        ));
    };

    let mut ordered_keys = Vec::new();
    let mut raw_map: HashMap<String, (NodeSpec, Option<String>)> = HashMap::new();
    let mut last_resolve_err: Option<PolicyError> = None;

    for (idx, item) in proxies.iter().enumerate() {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let get_str = |k: &str| {
            map.get(YamlValue::String(k.to_string()))
                .and_then(YamlValue::as_str)
        };
        let get_bool = |k: &str| {
            map.get(YamlValue::String(k.to_string()))
                .and_then(YamlValue::as_bool)
        };

        // 严格拒绝证书校验绕过与危险内核/路由指令。
        if get_bool("skip-cert-verify") == Some(true)
            || map.contains_key(YamlValue::String("interface-name".into()))
            || map.contains_key(YamlValue::String("routing-mark".into()))
            || map.contains_key(YamlValue::String("ech-opts".into()))
        {
            continue;
        }

        let Some(kind_raw) = get_str("type") else {
            continue;
        };
        let kind = kind_raw.trim().to_ascii_lowercase();
        let Some(server) = get_str("server").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let port_u64 = map.get(YamlValue::String("port".into())).and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        });
        let Some(port_u64) = port_u64 else {
            continue;
        };
        let Ok(port) = u16::try_from(port_u64) else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let name = sanitize_name(get_str("name").unwrap_or(""), &format!("clash-{}", idx + 1));
        let pinned_ip = match server.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => match resolve_host(server) {
                Ok(ip) => ip,
                Err(e) => {
                    // 跳过无法解析的占位/到期提示节点，避免单条假域名拖垮整份订阅导入。
                    last_resolve_err = Some(e);
                    continue;
                }
            },
        };

        let network = get_str("network").unwrap_or("tcp");
        let transport = match network {
            "tcp" => NodeTransport::Tcp,
            "ws" => NodeTransport::Ws,
            "grpc" => NodeTransport::Grpc,
            "httpupgrade" => NodeTransport::HttpUpgrade,
            _ => continue,
        };

        let ws_opts = if transport == NodeTransport::Ws {
            map.get(YamlValue::String("ws-opts".into()))
                .and_then(YamlValue::as_mapping)
                .map(|m| WsOpts {
                    path: m
                        .get(YamlValue::String("path".into()))
                        .and_then(YamlValue::as_str)
                        .unwrap_or("/")
                        .to_string(),
                    host: m
                        .get(YamlValue::String("headers".into()))
                        .and_then(YamlValue::as_mapping)
                        .and_then(|h| h.get(YamlValue::String("Host".into())))
                        .and_then(YamlValue::as_str)
                        .map(ToString::to_string),
                })
        } else {
            None
        };

        let grpc_opts = if transport == NodeTransport::Grpc {
            map.get(YamlValue::String("grpc-opts".into()))
                .and_then(YamlValue::as_mapping)
                .and_then(|m| m.get(YamlValue::String("grpc-service-name".into())))
                .and_then(YamlValue::as_str)
                .map(|s| GrpcOpts {
                    service_name: s.to_string(),
                })
        } else {
            None
        };

        let sni = get_str("servername")
            .or_else(|| get_str("sni"))
            .or_else(|| {
                if server.parse::<IpAddr>().is_err() {
                    Some(server)
                } else {
                    None
                }
            });

        let reality = map
            .get(YamlValue::String("reality-opts".into()))
            .and_then(YamlValue::as_mapping)
            .and_then(|r| {
                let pk = r
                    .get(YamlValue::String("public-key".into()))
                    .and_then(YamlValue::as_str)?;
                let sid = r
                    .get(YamlValue::String("short-id".into()))
                    .and_then(YamlValue::as_str)
                    .unwrap_or("");
                Some(RealityConfig {
                    public_key: pk.to_string(),
                    short_id: sid.to_string(),
                })
            });

        let fingerprint = get_str("client-fingerprint").map(ToString::to_string);
        let udp = get_bool("udp").unwrap_or(true);
        let dialer_ref = get_str("dialer-proxy")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let parsed_node = match kind.as_str() {
            "vless" if get_bool("tls") == Some(true) || reality.is_some() => {
                let (Some(uuid), Some(server_name)) = (get_str("uuid"), sni) else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("clash-{}", idx + 1),
                    name: name.clone(),
                    protocol: ProxyProtocol::Vless,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint,
                        alpn: vec![],
                        reality,
                    }),
                    auth: NodeAuth::Vless {
                        uuid: uuid.to_string(),
                        flow: get_str("flow").map(ToString::to_string),
                        encryption: get_str("encryption").map(ToString::to_string),
                    },
                    ws_opts,
                    grpc_opts,
                    udp,
                    dialer_proxy: None,
                })
            }
            "vmess" if get_bool("tls") == Some(true) => {
                let (Some(uuid), Some(server_name)) = (get_str("uuid"), sni) else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("clash-{}", idx + 1),
                    name: name.clone(),
                    protocol: ProxyProtocol::Vmess,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint,
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Vmess {
                        uuid: uuid.to_string(),
                        alter_id: map
                            .get(YamlValue::String("alterId".into()))
                            .and_then(YamlValue::as_u64)
                            .and_then(|v| u16::try_from(v).ok())
                            .unwrap_or(0),
                        security: get_str("cipher").map(ToString::to_string),
                    },
                    ws_opts,
                    grpc_opts,
                    udp,
                    dialer_proxy: None,
                })
            }
            "trojan" => {
                let (Some(password), Some(server_name)) = (get_str("password"), sni) else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("clash-{}", idx + 1),
                    name: name.clone(),
                    protocol: ProxyProtocol::Trojan,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint,
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Trojan {
                        password: password.to_string(),
                    },
                    ws_opts,
                    grpc_opts,
                    udp,
                    dialer_proxy: None,
                })
            }
            "hysteria2" => {
                let (Some(password), Some(server_name)) = (get_str("password"), sni) else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("clash-{}", idx + 1),
                    name: name.clone(),
                    protocol: ProxyProtocol::Hysteria2,
                    pinned_ip,
                    port,
                    transport: NodeTransport::Udp,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint,
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Hysteria2 {
                        password: password.to_string(),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp: true,
                    dialer_proxy: None,
                })
            }
            "ss" => {
                let (Some(cipher), Some(password)) = (get_str("cipher"), get_str("password"))
                else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("clash-{}", idx + 1),
                    name: name.clone(),
                    protocol: ProxyProtocol::Shadowsocks,
                    pinned_ip,
                    port,
                    transport: NodeTransport::Tcp,
                    tls: None,
                    auth: NodeAuth::Shadowsocks {
                        cipher: cipher.to_string(),
                        password: password.to_string(),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp,
                    dialer_proxy: None,
                })
            }
            _ => None,
        };

        if let Some(node) = parsed_node {
            if let std::collections::hash_map::Entry::Vacant(slot) = raw_map.entry(name.clone()) {
                ordered_keys.push(name);
                slot.insert((node, dialer_ref));
            }
        }
    }

    let resolved = attach_chains(ordered_keys, raw_map);
    if resolved.is_empty() {
        if let Some(err) = last_resolve_err {
            return Err(err);
        }
    }
    Ok(resolved)
}

fn maybe_decode_base64_subscription(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if decoded.contains("://") {
                    return decoded;
                }
            }
        }
    }
    trimmed.to_string()
}

/// Import V2RayN share links (plain lines or Base64 subscription): `vless://`, `trojan://`, `hy2://`.
pub fn import_uri_lines<F>(raw: &str, mut resolve_host: F) -> Result<Vec<NodeSpec>, PolicyError>
where
    F: FnMut(&str) -> Result<IpAddr, PolicyError>,
{
    check_size(raw)?;
    let decoded = maybe_decode_base64_subscription(raw);
    let mut nodes = Vec::new();
    for (idx, line) in decoded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Ok(parsed) = Url::parse(line) else {
            continue;
        };
        let query: HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if query.get("allowInsecure").map(String::as_str) == Some("1")
            || query.get("insecure").map(String::as_str) == Some("1")
        {
            continue;
        }
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let Some(port) = parsed.port() else {
            continue;
        };
        let pinned_ip = match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => match resolve_host(host) {
                Ok(ip) => ip,
                Err(_) => continue,
            },
        };
        let name = sanitize_name(parsed.fragment().unwrap_or(""), &format!("uri-{}", idx + 1));
        let sni = query
            .get("sni")
            .cloned()
            .or_else(|| {
                if host.parse::<IpAddr>().is_err() {
                    Some(host.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();

        match parsed.scheme() {
            "vless" => {
                let security = query.get("security").map(String::as_str).unwrap_or("");
                if security != "tls" && security != "reality" {
                    continue;
                }
                if validate_hostname(&sni).is_err() {
                    continue;
                }
                let transport = match query.get("type").map(String::as_str).unwrap_or("tcp") {
                    "tcp" => NodeTransport::Tcp,
                    "ws" => NodeTransport::Ws,
                    "grpc" => NodeTransport::Grpc,
                    "httpupgrade" => NodeTransport::HttpUpgrade,
                    _ => continue,
                };
                let reality = if security == "reality" {
                    let Some(pbk) = query.get("pbk") else {
                        continue;
                    };
                    Some(RealityConfig {
                        public_key: pbk.clone(),
                        short_id: query.get("sid").cloned().unwrap_or_default(),
                    })
                } else {
                    None
                };
                let ws_opts = (transport == NodeTransport::Ws).then(|| WsOpts {
                    path: query.get("path").cloned().unwrap_or_else(|| "/".into()),
                    host: query.get("host").cloned(),
                });
                let grpc_opts = (transport == NodeTransport::Grpc).then(|| GrpcOpts {
                    service_name: query.get("serviceName").cloned().unwrap_or_default(),
                });
                nodes.push(NodeSpec {
                    id: format!("uri-{}", idx + 1),
                    name,
                    protocol: ProxyProtocol::Vless,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: sni,
                        fingerprint: query.get("fp").cloned(),
                        alpn: vec![],
                        reality,
                    }),
                    auth: NodeAuth::Vless {
                        uuid: parsed.username().to_string(),
                        flow: query.get("flow").cloned().filter(|s| !s.is_empty()),
                        encryption: query.get("encryption").cloned(),
                    },
                    ws_opts,
                    grpc_opts,
                    udp: true,
                    dialer_proxy: None,
                });
            }
            "trojan" => {
                if validate_hostname(&sni).is_err() {
                    continue;
                }
                nodes.push(NodeSpec {
                    id: format!("uri-{}", idx + 1),
                    name,
                    protocol: ProxyProtocol::Trojan,
                    pinned_ip,
                    port,
                    transport: NodeTransport::Tcp,
                    tls: Some(TlsConfig {
                        server_name: sni,
                        fingerprint: query.get("fp").cloned(),
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Trojan {
                        password: parsed.username().to_string(),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp: true,
                    dialer_proxy: None,
                });
            }
            "hysteria2" | "hy2" => {
                if validate_hostname(&sni).is_err() {
                    continue;
                }
                nodes.push(NodeSpec {
                    id: format!("uri-{}", idx + 1),
                    name,
                    protocol: ProxyProtocol::Hysteria2,
                    pinned_ip,
                    port,
                    transport: NodeTransport::Udp,
                    tls: Some(TlsConfig {
                        server_name: sni,
                        fingerprint: None,
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Hysteria2 {
                        password: parsed.username().to_string(),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp: true,
                    dialer_proxy: None,
                });
            }
            _ => {}
        }
    }
    Ok(nodes)
}

/// Import managed Level-1 nodes (including safe chained `dialerProxy` / `proxySettings.tag`)
/// from Xray-core / V2Ray JSON `outbounds`.
pub fn import_xray_json<F>(raw: &str, mut resolve_host: F) -> Result<Vec<NodeSpec>, PolicyError>
where
    F: FnMut(&str) -> Result<IpAddr, PolicyError>,
{
    check_size(raw)?;
    let doc: JsonValue =
        serde_json::from_str(raw).map_err(|e| PolicyError::ImportFailed(e.to_string()))?;
    let outbounds = doc
        .get("outbounds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| PolicyError::ImportFailed("Xray/V2Ray JSON 缺少 outbounds 数组".into()))?;

    let mut ordered_keys = Vec::new();
    let mut raw_map: HashMap<String, (NodeSpec, Option<String>)> = HashMap::new();

    for (idx, ob) in outbounds.iter().enumerate() {
        let Some(proto) = ob.get("protocol").and_then(JsonValue::as_str) else {
            continue;
        };
        let stream = ob.get("streamSettings");
        let security = stream
            .and_then(|s| s.get("security"))
            .and_then(JsonValue::as_str)
            .unwrap_or("none");
        let tls_settings = stream.and_then(|s| s.get("tlsSettings"));
        if tls_settings
            .and_then(|t| t.get("allowInsecure"))
            .and_then(JsonValue::as_bool)
            == Some(true)
        {
            continue;
        }
        let network = stream
            .and_then(|s| s.get("network"))
            .and_then(JsonValue::as_str)
            .unwrap_or("tcp");
        let transport = match network {
            "tcp" | "raw" => NodeTransport::Tcp,
            "ws" => NodeTransport::Ws,
            "grpc" => NodeTransport::Grpc,
            "httpupgrade" => NodeTransport::HttpUpgrade,
            _ => continue,
        };
        let tag = ob
            .get("tag")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("xray-{}", idx + 1));

        let dialer_ref = ob
            .pointer("/streamSettings/sockopt/dialerProxy")
            .and_then(JsonValue::as_str)
            .or_else(|| ob.pointer("/proxySettings/tag").and_then(JsonValue::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let parsed_node = match proto {
            "vless" if security == "tls" || security == "reality" => {
                let Some(vnext) = ob
                    .pointer("/settings/vnext/0")
                    .and_then(JsonValue::as_object)
                else {
                    continue;
                };
                let Some(addr) = vnext.get("address").and_then(JsonValue::as_str) else {
                    continue;
                };
                let Some(port) = vnext
                    .get("port")
                    .and_then(JsonValue::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                else {
                    continue;
                };
                let Some(user) = vnext
                    .get("users")
                    .and_then(JsonValue::as_array)
                    .and_then(|u| u.first())
                else {
                    continue;
                };
                let Some(uuid) = user.get("id").and_then(JsonValue::as_str) else {
                    continue;
                };
                let pinned_ip = match addr.parse::<IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => resolve_host(addr)?,
                };
                let sni = if security == "reality" {
                    stream
                        .and_then(|s| s.pointer("/realitySettings/serverName"))
                        .and_then(JsonValue::as_str)
                } else {
                    tls_settings
                        .and_then(|t| t.get("serverName"))
                        .and_then(JsonValue::as_str)
                }
                .or_else(|| {
                    if addr.parse::<IpAddr>().is_err() {
                        Some(addr)
                    } else {
                        None
                    }
                });
                let Some(server_name) = sni else {
                    continue;
                };
                let reality = if security == "reality" {
                    let Some(pk) = stream
                        .and_then(|s| s.pointer("/realitySettings/publicKey"))
                        .and_then(JsonValue::as_str)
                    else {
                        continue;
                    };
                    Some(RealityConfig {
                        public_key: pk.to_string(),
                        short_id: stream
                            .and_then(|s| s.pointer("/realitySettings/shortId"))
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                    })
                } else {
                    None
                };
                let fp = if security == "reality" {
                    stream
                        .and_then(|s| s.pointer("/realitySettings/fingerprint"))
                        .and_then(JsonValue::as_str)
                } else {
                    tls_settings
                        .and_then(|t| t.get("fingerprint"))
                        .and_then(JsonValue::as_str)
                }
                .map(ToString::to_string);

                Some(NodeSpec {
                    id: format!("xray-{}", idx + 1),
                    name: sanitize_name(&tag, &format!("xray-{}", idx + 1)),
                    protocol: ProxyProtocol::Vless,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint: fp,
                        alpn: vec![],
                        reality,
                    }),
                    auth: NodeAuth::Vless {
                        uuid: uuid.to_string(),
                        flow: user
                            .get("flow")
                            .and_then(JsonValue::as_str)
                            .filter(|f| !f.is_empty())
                            .map(ToString::to_string),
                        encryption: user
                            .get("encryption")
                            .and_then(JsonValue::as_str)
                            .map(ToString::to_string),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp: true,
                    dialer_proxy: None,
                })
            }
            "trojan" if security == "tls" => {
                let Some(srv) = ob
                    .pointer("/settings/servers/0")
                    .and_then(JsonValue::as_object)
                else {
                    continue;
                };
                let (Some(addr), Some(port), Some(password)) = (
                    srv.get("address").and_then(JsonValue::as_str),
                    srv.get("port")
                        .and_then(JsonValue::as_u64)
                        .and_then(|p| u16::try_from(p).ok()),
                    srv.get("password").and_then(JsonValue::as_str),
                ) else {
                    continue;
                };
                let pinned_ip = match addr.parse::<IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => resolve_host(addr)?,
                };
                let Some(server_name) = tls_settings
                    .and_then(|t| t.get("serverName"))
                    .and_then(JsonValue::as_str)
                    .or_else(|| {
                        if addr.parse::<IpAddr>().is_err() {
                            Some(addr)
                        } else {
                            None
                        }
                    })
                else {
                    continue;
                };
                Some(NodeSpec {
                    id: format!("xray-{}", idx + 1),
                    name: sanitize_name(&tag, &format!("xray-{}", idx + 1)),
                    protocol: ProxyProtocol::Trojan,
                    pinned_ip,
                    port,
                    transport,
                    tls: Some(TlsConfig {
                        server_name: server_name.to_string(),
                        fingerprint: tls_settings
                            .and_then(|t| t.get("fingerprint"))
                            .and_then(JsonValue::as_str)
                            .map(ToString::to_string),
                        alpn: vec![],
                        reality: None,
                    }),
                    auth: NodeAuth::Trojan {
                        password: password.to_string(),
                    },
                    ws_opts: None,
                    grpc_opts: None,
                    udp: true,
                    dialer_proxy: None,
                })
            }
            _ => None,
        };

        if let Some(node) = parsed_node {
            if let std::collections::hash_map::Entry::Vacant(slot) = raw_map.entry(tag.clone()) {
                ordered_keys.push(tag);
                slot.insert((node, dialer_ref));
            }
        }
    }

    Ok(attach_chains(ordered_keys, raw_map))
}

/// Level-2 Raw Xray/V2Ray Config Auditor: extracts physical first-hop endpoints (skipping chained
/// dialerProxy hops) and flags any `freedom` (DIRECT) outbounds that kernel firewall will block.
pub fn audit_raw_xray_json(raw: &str) -> Result<RawConfigAudit, PolicyError> {
    check_size(raw)?;
    let doc: JsonValue =
        serde_json::from_str(raw).map_err(|e| PolicyError::ImportFailed(e.to_string()))?;
    let outbounds = doc
        .get("outbounds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| PolicyError::ImportFailed("缺少 outbounds 数组".into()))?;

    let mut entry_hosts = BTreeSet::new();
    let mut has_direct = false;
    let mut warnings = Vec::new();

    for ob in outbounds {
        let proto = ob.get("protocol").and_then(JsonValue::as_str).unwrap_or("");
        if proto == "freedom" {
            has_direct = true;
            warnings.push(
                "检测到 freedom (DIRECT) 出站：内核防火墙将自动阻断一切未批准公网直连。".into(),
            );
            continue;
        }
        if proto == "blackhole" || proto == "dns" {
            continue;
        }
        let chained = ob
            .pointer("/proxySettings/tag")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty())
            || ob
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| !s.is_empty());
        if chained {
            continue;
        }

        let network = ob
            .pointer("/streamSettings/network")
            .and_then(JsonValue::as_str)
            .unwrap_or("tcp");
        let transport_proto = match network {
            "kcp" | "mkcp" | "quic" | "hysteria2" => TransportProto::Udp,
            _ => TransportProto::Tcp,
        };

        if let Some(vnext) = ob.pointer("/settings/vnext").and_then(JsonValue::as_array) {
            for item in vnext {
                if let (Some(addr), Some(port)) = (
                    item.get("address").and_then(JsonValue::as_str),
                    item.get("port")
                        .and_then(JsonValue::as_u64)
                        .and_then(|p| u16::try_from(p).ok()),
                ) {
                    entry_hosts.insert((addr.to_string(), port, transport_proto));
                }
            }
        }
        if let Some(servers) = ob
            .pointer("/settings/servers")
            .and_then(JsonValue::as_array)
        {
            for item in servers {
                if let (Some(addr), Some(port)) = (
                    item.get("address").and_then(JsonValue::as_str),
                    item.get("port")
                        .and_then(JsonValue::as_u64)
                        .and_then(|p| u16::try_from(p).ok()),
                ) {
                    entry_hosts.insert((addr.to_string(), port, transport_proto));
                }
            }
        }
    }

    Ok(RawConfigAudit {
        entry_hosts: entry_hosts.into_iter().collect(),
        has_direct_freedom_outbound: has_direct,
        warnings,
    })
}

/// Import managed Level-1 nodes (including safe `detour` chains) from sing-box JSON `outbounds`.
pub fn import_singbox_json<F>(raw: &str, mut resolve_host: F) -> Result<Vec<NodeSpec>, PolicyError>
where
    F: FnMut(&str) -> Result<IpAddr, PolicyError>,
{
    check_size(raw)?;
    let doc: JsonValue =
        serde_json::from_str(raw).map_err(|e| PolicyError::ImportFailed(e.to_string()))?;
    let outbounds = doc
        .get("outbounds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| PolicyError::ImportFailed("sing-box JSON 缺少 outbounds 数组".into()))?;

    let mut ordered_keys = Vec::new();
    let mut raw_map: HashMap<String, (NodeSpec, Option<String>)> = HashMap::new();

    for (idx, ob) in outbounds.iter().enumerate() {
        let Some(kind) = ob.get("type").and_then(JsonValue::as_str) else {
            continue;
        };
        if ob.pointer("/tls/insecure").and_then(JsonValue::as_bool) == Some(true) {
            continue;
        }
        let (Some(server), Some(port)) = (
            ob.get("server").and_then(JsonValue::as_str),
            ob.get("server_port")
                .and_then(JsonValue::as_u64)
                .and_then(|p| u16::try_from(p).ok()),
        ) else {
            continue;
        };
        let pinned_ip = match server.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => resolve_host(server)?,
        };
        let tag = ob
            .get("tag")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("sb-{}", idx + 1));
        let name = sanitize_name(&tag, &format!("sb-{}", idx + 1));
        let detour = ob
            .get("detour")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let sni = ob
            .pointer("/tls/server_name")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                if server.parse::<IpAddr>().is_err() {
                    Some(server)
                } else {
                    None
                }
            });

        let parsed_node = if kind == "vless"
            && ob.pointer("/tls/enabled").and_then(JsonValue::as_bool) == Some(true)
        {
            let (Some(uuid), Some(server_name)) = (ob.get("uuid").and_then(JsonValue::as_str), sni)
            else {
                continue;
            };
            let reality = if ob
                .pointer("/tls/reality/enabled")
                .and_then(JsonValue::as_bool)
                == Some(true)
            {
                let Some(pk) = ob
                    .pointer("/tls/reality/public_key")
                    .and_then(JsonValue::as_str)
                else {
                    continue;
                };
                Some(RealityConfig {
                    public_key: pk.to_string(),
                    short_id: ob
                        .pointer("/tls/reality/short_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
            } else {
                None
            };
            Some(NodeSpec {
                id: format!("sb-{}", idx + 1),
                name,
                protocol: ProxyProtocol::Vless,
                pinned_ip,
                port,
                transport: NodeTransport::Tcp,
                tls: Some(TlsConfig {
                    server_name: server_name.to_string(),
                    fingerprint: ob
                        .pointer("/tls/utls/fingerprint")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    alpn: vec![],
                    reality,
                }),
                auth: NodeAuth::Vless {
                    uuid: uuid.to_string(),
                    flow: ob
                        .get("flow")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    encryption: None,
                },
                ws_opts: None,
                grpc_opts: None,
                udp: true,
                dialer_proxy: None,
            })
        } else if kind == "hysteria2" {
            let (Some(password), Some(server_name)) =
                (ob.get("password").and_then(JsonValue::as_str), sni)
            else {
                continue;
            };
            Some(NodeSpec {
                id: format!("sb-{}", idx + 1),
                name,
                protocol: ProxyProtocol::Hysteria2,
                pinned_ip,
                port,
                transport: NodeTransport::Udp,
                tls: Some(TlsConfig {
                    server_name: server_name.to_string(),
                    fingerprint: None,
                    alpn: vec![],
                    reality: None,
                }),
                auth: NodeAuth::Hysteria2 {
                    password: password.to_string(),
                },
                ws_opts: None,
                grpc_opts: None,
                udp: true,
                dialer_proxy: None,
            })
        } else {
            None
        };

        if let Some(node) = parsed_node {
            if let std::collections::hash_map::Entry::Vacant(slot) = raw_map.entry(tag.clone()) {
                ordered_keys.push(tag);
                slot.insert((node, detour));
            }
        }
    }

    Ok(attach_chains(ordered_keys, raw_map))
}

pub fn resolve_audit_endpoints<F>(
    audit: &RawConfigAudit,
    mut resolve_host: F,
    allow_non_global_for_test: bool,
) -> Result<Vec<ApprovedEndpoint>, PolicyError>
where
    F: FnMut(&str) -> Result<IpAddr, PolicyError>,
{
    let mut out = BTreeSet::new();
    for (host, port, proto) in &audit.entry_hosts {
        let ip = match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => resolve_host(host)?,
        };
        if !allow_non_global_for_test {
            validate_public_ip(ip)?;
        }
        out.insert(ApprovedEndpoint {
            ip,
            port: *port,
            proto: *proto,
        });
    }
    Ok(out.into_iter().collect())
}
