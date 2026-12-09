use guard_drivers::mihomo::compile_mihomo_config;
use guard_drivers::singbox::compile_singbox_config;
use guard_drivers::v2ray::compile_v2ray_config;
use guard_drivers::xray::compile_xray_config;
use guard_drivers::{driver_for, RenderContext};
use guard_policy::{
    IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol, RealityConfig, TlsConfig,
};
use guard_protocol::{
    ApprovedEndpoint, CaptureMode, CustomBinarySpec, EngineKind, TransportProto, UplinkMode,
};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

fn sample_vless_node(with_reality: bool) -> NodeSpec {
    NodeSpec {
        id: "n1".into(),
        name: "TestNode".into(),
        protocol: ProxyProtocol::Vless,
        pinned_ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        port: 443,
        transport: NodeTransport::Tcp,
        tls: Some(TlsConfig {
            server_name: "edge.example.com".into(),
            fingerprint: Some("chrome".into()),
            alpn: vec![],
            reality: with_reality.then(|| RealityConfig {
                public_key: "pub123".into(),
                short_id: "01ab".into(),
            }),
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
    }
}

#[test]
fn all_four_drivers_compile_two_hop_residential_chains() {
    let entry = sample_vless_node(false);
    let mut landing = sample_vless_node(false);
    landing.id = "us-res".into();
    landing.name = "US-Residential".into();
    landing.pinned_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
    landing.port = 8443;
    landing.dialer_proxy = Some(Box::new(entry));

    let profile = IsolationProfile {
        nodes: vec![landing],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    let ctx = sample_ctx(CaptureMode::UnifiedTunSocks5);
    assert!(compile_xray_config(&profile, &ctx)
        .unwrap()
        .to_string()
        .contains("\"dialerProxy\":\"guard-1-via\""));
    assert!(compile_v2ray_config(&profile, &ctx)
        .unwrap()
        .to_string()
        .contains("\"proxySettings\":{\"tag\":\"guard-1-via\"}"));
    assert!(compile_mihomo_config(&profile, &ctx)
        .unwrap()
        .to_string()
        .contains("\"dialer-proxy\":\"guard-1-via\""));
    assert!(compile_singbox_config(&profile, &ctx)
        .unwrap()
        .to_string()
        .contains("\"detour\":\"guard-1-via\""));
}

fn sample_ctx(mode: CaptureMode) -> RenderContext {
    RenderContext {
        local_socks_port: 19080,
        socks_username: "ng_user".into(),
        socks_password: "ng_secret_password".into(),
        capture_mode: mode,
        tun_interface: "ng0".into(),
        dns_listen_addr: "127.77.0.1".into(),
        binary_override: None,
        controller_port: (mode == CaptureMode::NativeTun).then_some(19090),
        controller_secret: (mode == CaptureMode::NativeTun).then(|| "ng_ctrl_secret".into()),
    }
}

#[test]
fn xray_config_has_authenticated_loopback_socks_and_no_freedom() {
    let profile = IsolationProfile {
        nodes: vec![sample_vless_node(true)],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    let cfg = compile_xray_config(&profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["inbounds"][0]["settings"]["auth"], "password");
    let raw = cfg.to_string();
    assert!(!raw.contains("\"freedom\""));
    assert!(raw.contains("\"blackhole\""));
    assert!(raw.contains("\"reality\""));
}

#[test]
fn v2ray_driver_rejects_reality_and_compiles_tls() {
    let reality_profile = IsolationProfile {
        nodes: vec![sample_vless_node(true)],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    assert!(
        compile_v2ray_config(&reality_profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).is_err()
    );

    let tls_profile = IsolationProfile {
        nodes: vec![sample_vless_node(false)],
        ..reality_profile
    };
    let cfg =
        compile_v2ray_config(&tls_profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert!(!cfg.to_string().contains("\"freedom\""));
}

#[test]
fn mihomo_supports_both_unified_socks_and_native_tun() {
    let profile = IsolationProfile {
        nodes: vec![sample_vless_node(false)],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    let mode_a =
        compile_mihomo_config(&profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(mode_a["tun"]["enable"], false);
    assert_eq!(mode_a["socks-port"], 19080);

    let mode_b = compile_mihomo_config(&profile, &sample_ctx(CaptureMode::NativeTun)).unwrap();
    assert_eq!(mode_b["tun"]["enable"], true);
    assert_eq!(mode_b["tun"]["device"], "ng0");
    assert_eq!(mode_b["dns"]["enhanced-mode"], "fake-ip");
    assert_eq!(mode_b["dns"]["fake-ip-range"], "198.19.0.1/17");
    assert_eq!(mode_b["socks-port"], 19080);
    assert_eq!(mode_b["external-controller"], "127.0.0.1:19090");
    assert!(mode_b["proxy-groups"][0].get("empty-fallback").is_none());

    // Multi-node UnifiedTunSocks5 uses pure-IP fallback probe without empty-fallback REJECT deadlock.
    let mut second = sample_vless_node(false);
    second.id = "n2".into();
    second.pinned_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
    let multi_profile = IsolationProfile {
        nodes: vec![sample_vless_node(false), second],
        ..profile
    };
    let multi_a =
        compile_mihomo_config(&multi_profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(multi_a["proxy-groups"][0]["type"], "fallback");
    assert_eq!(
        multi_a["proxy-groups"][0]["url"],
        "http://1.1.1.1/cdn-cgi/trace"
    );
    assert!(multi_a["proxy-groups"][0].get("empty-fallback").is_none());
}

#[test]
fn singbox_compiles_without_direct_outbound() {
    let mut ws_node = sample_vless_node(false);
    ws_node.transport = NodeTransport::HttpUpgrade;
    ws_node.ws_opts = Some(guard_policy::WsOpts {
        path: "/edge-up".into(),
        host: Some("cdn.example.com".into()),
    });
    ws_node.tls.as_mut().unwrap().alpn = vec!["http/1.1".into()];

    let profile = IsolationProfile {
        nodes: vec![sample_vless_node(true), ws_node],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };
    let cfg = compile_singbox_config(&profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["outbounds"][1]["transport"]["type"], "httpupgrade");
    assert_eq!(cfg["outbounds"][1]["transport"]["path"], "/edge-up");
    assert_eq!(cfg["outbounds"][1]["tls"]["alpn"][0], "http/1.1");
    assert!(!cfg.to_string().contains("\"direct\""));

    let mihomo_cfg =
        compile_mihomo_config(&profile, &sample_ctx(CaptureMode::UnifiedTunSocks5)).unwrap();
    assert_eq!(mihomo_cfg["proxies"][1]["network"], "ws");
    assert_eq!(
        mihomo_cfg["proxies"][1]["ws-opts"]["v2ray-http-upgrade"],
        true
    );
    assert_eq!(mihomo_cfg["proxies"][1]["alpn"][0], "http/1.1");
}

#[test]
fn custom_binary_driver_enforces_sha256_pin() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("fake-proxy");
    std::fs::write(&bin, b"dummy binary payload").unwrap();
    let good_sha = guard_policy::sha256_file(&bin).unwrap();

    let mut profile = IsolationProfile {
        nodes: vec![],
        custom_binary: Some(CustomBinarySpec {
            binary_path: bin.display().to_string(),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000".into(),
            config_path: None,
            args: vec!["--socks".into(), "127.0.0.1:10808".into()],
            local_socks_port: 10808,
            approved_endpoints: vec![ApprovedEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                port: 443,
                proto: TransportProto::Tcp,
            }],
        }),
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    };

    let drv = driver_for(EngineKind::CustomBinary);
    let ctx = sample_ctx(CaptureMode::UnifiedTunSocks5);
    assert!(drv
        .render_launch_spec(&profile, &ctx, Path::new("/tmp/x"), dir.path())
        .is_err());

    profile.custom_binary.as_mut().unwrap().sha256 = good_sha;
    let spec = drv
        .render_launch_spec(&profile, &ctx, Path::new("/tmp/x"), dir.path())
        .unwrap();
    assert!(!spec.needs_tun_privilege);
    assert_eq!(spec.local_socks_port, 10808);
}
