use base64::Engine;
use guard_policy::{
    audit_raw_xray_json, compute_lan_subnets, evaluate_remote_sessions, import_clash_yaml,
    import_singbox_json, import_uri_lines, import_xray_json, intersect_doh_answers,
    parse_doh_json_ipv4, sanitize_confined_path, IsolationProfile, KernelRoute, NodeAuth, NodeSpec,
    NodeTransport, ProxyProtocol, RemoteSocket, TlsConfig,
};
use guard_protocol::{TransportProto, UplinkMode};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn debug_redacts_secrets() {
    let node = NodeSpec {
        id: "n1".into(),
        name: "Test".into(),
        protocol: ProxyProtocol::Vless,
        pinned_ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        port: 443,
        transport: NodeTransport::Tcp,
        tls: Some(TlsConfig {
            server_name: "edge.example.com".into(),
            fingerprint: None,
            alpn: vec![],
            reality: None,
        }),
        auth: NodeAuth::Vless {
            uuid: "85c56e70-657d-4a70-bbd4-32a0bd34f9b6".into(),
            flow: None,
            encryption: None,
        },
        ws_opts: None,
        grpc_opts: None,
        udp: true,
        dialer_proxy: None,
    };
    let formatted = format!("{node:?}");
    assert!(!formatted.contains("85c56e70"));
    assert!(formatted.contains("<redacted>"));
}

#[test]
fn rejects_fake_ip_and_private_ip_for_dialer() {
    let mut node = NodeSpec {
        id: "n1".into(),
        name: "Test".into(),
        protocol: ProxyProtocol::Vless,
        pinned_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
        port: 443,
        transport: NodeTransport::Tcp,
        tls: Some(TlsConfig {
            server_name: "edge.example.com".into(),
            fingerprint: None,
            alpn: vec![],
            reality: None,
        }),
        auth: NodeAuth::Vless {
            uuid: "85c56e70-657d-4a70-bbd4-32a0bd34f9b6".into(),
            flow: None,
            encryption: None,
        },
        ws_opts: None,
        grpc_opts: None,
        udp: true,
        dialer_proxy: None,
    };
    assert!(node.validate(false).is_err());

    node.pinned_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert!(node.validate(false).is_err());

    node.pinned_ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    assert!(node.validate(false).is_ok());
}

#[test]
fn imports_clash_yaml_resolves_safe_chains_and_strips_unsafe_nodes() {
    let yaml = r#"
proxies:
  - name: safe-transit
    type: vless
    server: 9.9.9.9
    port: 443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: transit.example.com
  - name: "US-LAX-Residential-01"
    type: vless
    server: 8.8.4.4
    port: 8443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: res-us.example.com
    dialer-proxy: safe-transit
  - name: unsafe-skip-verify
    type: vless
    server: 9.9.9.9
    port: 443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    skip-cert-verify: true
  - name: broken-dialer-ref
    type: vless
    server: 9.9.9.9
    port: 443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: bad.example.com
    dialer-proxy: DIRECT
"#;
    let nodes = import_clash_yaml(yaml, |_host| Ok(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "safe-transit");
    assert_eq!(nodes[1].name, "US-LAX-Residential-01");
    assert_eq!(nodes[1].hop_count(), 2);
    // CRITICAL SECURITY INVARIANT: physical firewall ONLY whitelists entry hop (9.9.9.9:443), NEVER landing hop (8.8.4.4:8443)!
    assert_eq!(
        nodes[1].approved_endpoint().ip,
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))
    );
    assert_eq!(nodes[1].approved_endpoint().port, 443);
    assert_eq!(
        nodes[1].sanitized().chain_entry_ip.as_deref(),
        Some("9.9.9.9")
    );
}

#[test]
fn imports_base64_v2ray_uri_subscription() {
    let raw = "vless://85c56e70-657d-4a70-bbd4-32a0bd34f9b6@9.9.9.9:443?security=tls&sni=edge.example.com&type=tcp#Tokyo\n\
               vless://85c56e70-657d-4a70-bbd4-32a0bd34f9b6@8.8.8.8:443?security=tls&sni=bad.example.com&allowInsecure=1#Insecure\n\
               hy2://secretpass@1.1.1.1:8443?sni=hy2.example.com#Hy2Node";
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    let nodes = import_uri_lines(&encoded, |_| unreachable!()).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol, ProxyProtocol::Vless);
    assert_eq!(nodes[1].protocol, ProxyProtocol::Hysteria2);
    assert_eq!(nodes[1].approved_endpoint().proto, TransportProto::Udp);
}

#[test]
fn imports_and_audits_xray_and_singbox_json() {
    let xray = r#"{
      "outbounds": [
        {
          "tag": "entry-vless",
          "protocol": "vless",
          "settings": {
            "vnext": [{
              "address": "9.9.9.9",
              "port": 443,
              "users": [{"id": "85c56e70-657d-4a70-bbd4-32a0bd34f9b6", "encryption": "none"}]
            }]
          },
          "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "xray.example.com"}
          }
        },
        {
          "tag": "chained-hop",
          "protocol": "vless",
          "proxySettings": {"tag": "entry-vless"},
          "settings": {
            "vnext": [{"address": "8.8.4.4", "port": 443, "users": [{"id": "85c56e70-657d-4a70-bbd4-32a0bd34f9b6"}]}]
          }
        },
        {"tag": "direct", "protocol": "freedom"}
      ]
    }"#;
    let nodes = import_xray_json(xray, |_| unreachable!()).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "entry-vless");

    let audit = audit_raw_xray_json(xray).unwrap();
    assert!(audit.has_direct_freedom_outbound);
    assert_eq!(
        audit.entry_hosts,
        vec![("9.9.9.9".into(), 443, TransportProto::Tcp)]
    );

    let singbox = r#"{
      "outbounds": [{
        "type": "vless",
        "tag": "sb-reality",
        "server": "9.9.9.9",
        "server_port": 443,
        "uuid": "85c56e70-657d-4a70-bbd4-32a0bd34f9b6",
        "tls": {
          "enabled": true,
          "server_name": "sb.example.com",
          "reality": {"enabled": true, "public_key": "abc123", "short_id": "01"}
        }
      }]
    }"#;
    let sb_nodes = import_singbox_json(singbox, |_| unreachable!()).unwrap();
    assert_eq!(sb_nodes.len(), 1);
    assert!(sb_nodes[0].tls.as_ref().unwrap().reality.is_some());
}

#[test]
fn doh_consensus_requires_matching_public_ipv4() {
    let cf = parse_doh_json_ipv4(
        r#"{"Answer":[{"type":1,"data":"10.0.0.1"},{"type":1,"data":"9.9.9.9"},{"type":1,"data":"8.8.8.8"}]}"#,
    )
    .unwrap();
    let gg = parse_doh_json_ipv4(r#"{"Answer":[{"type":1,"data":"8.8.8.8"}]}"#).unwrap();
    assert_eq!(
        intersect_doh_answers(&cf, &gg).unwrap(),
        Ipv4Addr::new(8, 8, 8, 8)
    );

    let disjoint = parse_doh_json_ipv4(r#"{"Answer":[{"type":1,"data":"1.1.1.1"}]}"#).unwrap();
    assert!(intersect_doh_answers(&cf, &disjoint).is_err());
}

#[test]
fn lan_subnets_and_remote_session_lockout_guard() {
    let routes = vec![
        KernelRoute {
            dev: "wifi0".into(),
            dst: "192.168.1.0/24".into(),
            is_kernel_onlink: true,
            has_gateway: false,
        },
        KernelRoute {
            dev: "wifi0".into(),
            dst: "192.168.1.128/25".into(),
            is_kernel_onlink: true,
            has_gateway: false,
        },
        KernelRoute {
            dev: "wired0".into(),
            dst: "10.20.0.0/24".into(),
            is_kernel_onlink: true,
            has_gateway: false,
        },
        KernelRoute {
            dev: "wifi0".into(),
            dst: "10.50.0.0/24".into(),
            is_kernel_onlink: false,
            has_gateway: true,
        },
        KernelRoute {
            dev: "wifi0".into(),
            dst: "8.8.8.0/24".into(),
            is_kernel_onlink: true,
            has_gateway: false,
        },
        KernelRoute {
            dev: "docker0".into(),
            dst: "172.17.0.0/16".into(),
            is_kernel_onlink: true,
            has_gateway: false,
        },
    ];
    let subnets = compute_lan_subnets(&["wired0".into(), "wifi0".into()], &routes);
    assert_eq!(subnets.len(), 2);
    assert_eq!(subnets[0].0, "wifi0");
    assert_eq!(subnets[0].1.to_string(), "192.168.1.0/24");
    assert_eq!(subnets[1].0, "wired0");
    assert_eq!(subnets[1].1.to_string(), "10.20.0.0/24");

    let lan_policy = guard_protocol::LanPolicy {
        mode: guard_protocol::LanAccessMode::AllowListedPeers,
        inbound_remote_ports: vec![22, 3389, 8080],
        custom_rules: vec![guard_protocol::LanExclusionRule {
            id: "dev-mac".into(),
            label: "跨网段开发机".into(),
            target_cidr: "10.99.1.5".into(),
            direction: guard_protocol::LanDirection::Bidirectional,
            proto: guard_protocol::LanProto::Tcp,
            ports: guard_protocol::LanPortSpec::Ports {
                ports: vec![22, 2222],
            },
            enabled: true,
        }],
        block_lan_dns: true,
        allow_lan_icmp: true,
    };
    let validated = guard_policy::validate_lan_policy(&lan_policy).unwrap();
    assert_eq!(validated.custom_rules[0].target_cidr, "10.99.1.5/32");

    // Public IP or 0.0.0.0/0 MUST be strictly rejected in LAN rules!
    let mut bad_policy = lan_policy.clone();
    bad_policy.custom_rules[0].target_cidr = "8.8.8.8/32".into();
    assert!(guard_policy::validate_lan_policy(&bad_policy).is_err());
    bad_policy.custom_rules[0].target_cidr = "0.0.0.0/0".into();
    assert!(guard_policy::validate_lan_policy(&bad_policy).is_err());

    let warnings = evaluate_remote_sessions(
        &[
            RemoteSocket {
                peer_ip: Ipv4Addr::new(192, 168, 1, 44),
                local_port: 22,
            },
            RemoteSocket {
                peer_ip: Ipv4Addr::new(10, 99, 1, 5),
                local_port: 22,
            },
            RemoteSocket {
                peer_ip: Ipv4Addr::new(10, 99, 1, 6),
                local_port: 22,
            },
        ],
        &subnets,
        &validated,
    );
    assert!(warnings[0].covered_by_lan_allowlist);
    assert!(warnings[1].covered_by_lan_allowlist);
    assert!(!warnings[2].covered_by_lan_allowlist);
}

#[test]
fn path_guard_blocks_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let ok_file = dir.path().join("config.json");
    std::fs::write(&ok_file, "{}").unwrap();
    assert!(sanitize_confined_path(dir.path(), &ok_file).is_ok());
    assert!(sanitize_confined_path(dir.path(), std::path::Path::new("../etc/passwd")).is_err());

    let profile = IsolationProfile {
        nodes: vec![],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    assert!(profile.validate().is_err());
}
