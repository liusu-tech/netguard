use guard_engine::fake::FaultInjection;
use guard_engine::{FakePlatform, GuardEngine};
use guard_policy::{IsolationProfile, NodeAuth, NodeSpec, NodeTransport, ProxyProtocol, TlsConfig};
use guard_protocol::{
    CaptureMode, DaemonResponse, EngineKind, ErrorCode, GuardState, Phase, UplinkMode,
};
use std::net::{IpAddr, Ipv4Addr};

fn sample_profile(ip: Ipv4Addr, port: u16) -> IsolationProfile {
    IsolationProfile {
        nodes: vec![NodeSpec {
            id: format!("node-{ip}"),
            name: format!("Node {ip}"),
            protocol: ProxyProtocol::Vless,
            pinned_ip: IpAddr::V4(ip),
            port,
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
        }],
        custom_binary: None,
        uplink_mode: UplinkMode::AutoPhysical,
        bridges: vec![],
        block_ipv6: true,
        allow_non_global_test_endpoints: false,
    }
}

fn new_engine(dir: &std::path::Path, fake: FakePlatform) -> GuardEngine<FakePlatform> {
    let dummy_bin = dir.join("dummy-core");
    std::fs::write(&dummy_bin, b"ok").unwrap();
    GuardEngine::new(fake, &dir.join("state"), &dir.join("run"))
        .unwrap()
        .with_binary_override(Some(dummy_bin))
}

#[test]
fn activation_failure_keeps_firewall_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let DaemonResponse::Prepared {
        plan_id,
        policy_version,
        ..
    } = engine
        .prepare(
            "op-prep".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!("expected Prepared");
    };

    engine
        .arm("op-arm".into(), &plan_id, policy_version)
        .unwrap();
    assert!(fake.firewall_active());

    // Inject DNS failure during activate -> firewall MUST remain active!
    fake.set_faults(FaultInjection {
        fail_apply_dns: true,
        ..Default::default()
    });
    let err = engine.activate("op-act".into(), &plan_id, 1).unwrap_err();
    assert_eq!(err.code, ErrorCode::DnsApplyFailed);
    assert!(fake.firewall_active());
    assert_eq!(engine.status().phase, Phase::Faulted);
}

#[test]
fn restore_failure_never_removes_firewall() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-1".into(),
            EngineKind::V2Ray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!("expected Prepared");
    };
    engine.arm("op-2".into(), &plan_id, 0).unwrap();
    engine.activate("op-3".into(), &plan_id, 1).unwrap();
    engine.begin_disable("op-4".into(), 2).unwrap();
    assert!(fake.firewall_active());

    fake.set_faults(FaultInjection {
        fail_restore_network: true,
        ..Default::default()
    });
    let err = engine.finish_disable("op-5".into(), 3).unwrap_err();
    assert_eq!(err.code, ErrorCode::RestoreFailed);
    assert!(fake.firewall_active());

    // Clear fault and retry finish_disable -> cleanly restores Normal.
    fake.set_faults(FaultInjection::default());
    engine.finish_disable("op-6".into(), 3).unwrap();
    assert!(!fake.firewall_active());
    assert_eq!(engine.status().phase, Phase::Normal);
}

#[test]
fn two_phase_hot_engine_switch_commits_and_rolls_back_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-1".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!("expected Prepared");
    };
    engine.arm("op-2".into(), &plan_id, 0).unwrap();
    engine.activate("op-3".into(), &plan_id, 1).unwrap();
    assert_eq!(fake.running_engine().as_deref(), Some("xray"));

    // 1. Hot-switch from Xray(9.9.9.9) -> Mihomo(8.8.8.8): succeeds with 2-phase union then shrink!
    engine
        .rotate_or_switch(
            "op-rot-ok".into(),
            2,
            EngineKind::Mihomo,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(8, 8, 8, 8), 8443),
        )
        .unwrap();
    assert_eq!(fake.running_engine().as_deref(), Some("mihomo"));
    let history = fake.applied_policies();
    // [arm(9.9.9.9), expand(8.8.8.8 U 9.9.9.9), shrink(8.8.8.8)]
    assert_eq!(history.len(), 3);
    assert_eq!(history[1].approved_endpoints.len(), 2);
    assert_eq!(history[2].approved_endpoints.len(), 1);
    assert_eq!(
        history[2].approved_endpoints[0].ip,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    );

    // 2. Hot-switch to unreachable node -> rolls back cleanly to Mihomo(8.8.8.8) without dropping wall!
    fake.set_faults(FaultInjection {
        fail_probe: true,
        ..Default::default()
    });
    let err = engine
        .rotate_or_switch(
            "op-rot-fail".into(),
            3,
            EngineKind::V2Ray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(1, 1, 1, 1), 443),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProxyUnreachable);
    assert!(fake.firewall_active());
    assert_eq!(fake.running_engine().as_deref(), Some("mihomo"));
    assert_eq!(
        fake.last_policy().unwrap().approved_endpoints[0].ip,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    );
}

#[test]
fn idempotent_retry_version_conflict_wal_recovery_and_tamper_heal() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let resp1 = engine
        .prepare(
            "op-prep-1".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap();
    // Exact same operation_id returns cached response idempotently.
    let resp2 = engine
        .prepare(
            "op-prep-1".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap();
    assert_eq!(resp1, resp2);

    let DaemonResponse::Prepared { plan_id, .. } = resp1 else {
        panic!();
    };
    // Stale version fails with VersionConflict.
    assert_eq!(
        engine
            .arm("op-bad-ver".into(), &plan_id, 99)
            .unwrap_err()
            .code,
        ErrorCode::VersionConflict
    );

    engine.arm("op-arm-1".into(), &plan_id, 0).unwrap();
    engine.activate("op-act-1".into(), &plan_id, 1).unwrap();

    // Simulate external tool (e.g. ufw/firewalld) flushing our firewall table!
    fake.simulate_external_firewall_flush();
    assert!(!fake.firewall_active());
    assert!(engine.check_tamper_and_heal().unwrap());
    assert!(fake.firewall_active());
    assert_eq!(engine.status().guard_state, GuardState::Tampered);

    // Simulate daemon crash + restart against persisted WAL -> MUST remain Fail-Closed!
    let fresh_fake = FakePlatform::new();
    let mut restarted = new_engine(dir.path(), fresh_fake.clone());
    let st = restarted.reconcile_on_startup().unwrap();
    assert!(fresh_fake.firewall_active());
    assert_eq!(st.phase, Phase::Faulted);

    // Independent emergency disable recovers cleanly.
    restarted.emergency_disable("op-emg".into()).unwrap();
    assert!(!fresh_fake.firewall_active());
    assert_eq!(restarted.status().phase, Phase::Normal);
}

#[test]
fn live_update_lan_policy_reloads_firewall_and_rejects_public_cidr() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-lan-prep".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    engine.arm("op-lan-arm".into(), &plan_id, 0).unwrap();
    engine.activate("op-lan-act".into(), &plan_id, 1).unwrap();

    // Add another LAN computer (192.168.1.88) and custom ports live while Active!
    let next_lan = guard_protocol::LanPolicy {
        mode: guard_protocol::LanAccessMode::AllowListedPeers,
        inbound_remote_ports: vec![22, 3389, 445, 8080],
        custom_rules: vec![guard_protocol::LanExclusionRule {
            id: "office-nas".into(),
            label: "办公室 NAS".into(),
            target_cidr: "192.168.1.88".into(),
            direction: guard_protocol::LanDirection::Bidirectional,
            proto: guard_protocol::LanProto::Tcp,
            ports: guard_protocol::LanPortSpec::Ports {
                ports: vec![445, 5001],
            },
            enabled: true,
        }],
        block_lan_dns: true,
        allow_lan_icmp: true,
    };
    let DaemonResponse::Status(st) = engine
        .update_lan_policy("op-lan-upd".into(), 2, next_lan)
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(st.policy_version, 3);
    assert_eq!(st.lan_policy.custom_rules[0].target_cidr, "192.168.1.88/32");
    assert_eq!(
        fake.last_policy().unwrap().lan_policy.inbound_remote_ports,
        vec![22, 445, 3389, 8080]
    );

    // Reject public IP injection into LAN policy!
    let bad_lan = guard_protocol::LanPolicy {
        custom_rules: vec![guard_protocol::LanExclusionRule {
            id: "evil".into(),
            label: "Public Leak".into(),
            target_cidr: "1.1.1.1/32".into(),
            direction: guard_protocol::LanDirection::Outbound,
            proto: guard_protocol::LanProto::Tcp,
            ports: guard_protocol::LanPortSpec::Any,
            enabled: true,
        }],
        ..Default::default()
    };
    assert_eq!(
        engine
            .update_lan_policy("op-lan-bad".into(), 3, bad_lan)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
}

#[test]
fn zero_leak_handover_arms_firewall_before_yielding_external_tun_and_restores_on_disable() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    // Simulate Clash Verge TUN already active on the machine!
    fake.set_faults(FaultInjection {
        fail_check_conflicts: true,
        ..Default::default()
    });
    let mut engine = new_engine(dir.path(), fake.clone());

    let handover = guard_protocol::ExternalHandoverSpec {
        client_kind: guard_protocol::ExternalClientKind::ClashVergeRev,
        controller_addr: Some("127.0.0.1:9097".into()),
        controller_secret: None,
        restore_on_disable: true,
    };

    // Prepare succeeds despite active external TUN because a handover spec is attached!
    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-ho-prep".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            Some(handover),
        )
        .unwrap()
    else {
        panic!();
    };
    // Arm locks the firewall FIRST while external TUN is still alive!
    engine.arm("op-ho-arm".into(), &plan_id, 0).unwrap();
    assert!(fake.firewall_active());
    assert!(!fake.handover_yielded());

    // Activate calls yield_external_proxy (asserts firewall_active == true!) and clears conflict.
    engine.activate("op-ho-act".into(), &plan_id, 1).unwrap();
    assert!(fake.handover_yielded());
    assert_eq!(engine.status().phase, Phase::Active);

    // Disable restores external proxy TUN automatically after normal network is restored!
    engine.begin_disable("op-ho-bd".into(), 2).unwrap();
    engine.finish_disable("op-ho-fd".into(), 3).unwrap();
    assert!(fake.handover_restored());
    assert!(!fake.firewall_active());
}

#[test]
fn wal_never_persists_plaintext_node_secrets_and_scrubs_legacy_wal_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake);

    let handover = guard_protocol::ExternalHandoverSpec {
        client_kind: guard_protocol::ExternalClientKind::FlClash,
        controller_addr: Some("127.0.0.1:9090".into()),
        controller_secret: Some("super_secret_bearer_token_999".into()),
        restore_on_disable: true,
    };

    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-sec-1".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            Some(handover),
        )
        .unwrap()
    else {
        panic!();
    };
    engine.arm("op-sec-2".into(), &plan_id, 0).unwrap();
    engine.activate("op-sec-3".into(), &plan_id, 1).unwrap();

    let wal_path = dir.path().join("state").join("wal_state.json");
    let active_wal = std::fs::read_to_string(&wal_path).unwrap();
    assert!(
        !active_wal.contains("85c56e70-657d-4a70-bbd4-32a0bd34f9b6"),
        "WAL must never contain plaintext node UUID!"
    );
    assert!(
        !active_wal.contains("super_secret_bearer_token_999"),
        "WAL must never contain controller bearer secret!"
    );

    engine.begin_disable("op-sec-4".into(), 2).unwrap();
    engine.finish_disable("op-sec-5".into(), 3).unwrap();
    let disabled_wal = std::fs::read_to_string(&wal_path).unwrap();
    assert!(!disabled_wal.contains("85c56e70-657d-4a70-bbd4-32a0bd34f9b6"));
    assert!(disabled_wal.contains("\"handover\": null"));

    // 模拟旧版本遗留在磁盘上的明文 profile WAL，加载后应立即自动擦除磁盘敏感字段。
    let legacy = serde_json::json!({
        "phase": "Normal",
        "policy_version": 5,
        "desired_isolated": false,
        "active_engine": "Xray",
        "capture_mode": "UnifiedTunSocks5",
        "profile": sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
        "network_snapshot": null,
        "last_firewall_policy": null,
        "last_operation_id": null
    });
    std::fs::write(&wal_path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();
    let _reloaded = new_engine(dir.path(), FakePlatform::new());
    let scrubbed = std::fs::read_to_string(&wal_path).unwrap();
    assert!(
        !scrubbed.contains("85c56e70-657d-4a70-bbd4-32a0bd34f9b6"),
        "Legacy plaintext WAL must be automatically scrubbed on load!"
    );
}

#[test]
fn hot_switch_rollback_failure_and_commit_failure_enter_faulted_fail_closed() {
    // 场景 A：新核心探测失败，且回滚旧核心也失败 -> 严禁写入 Active，必须进入 Faulted 并保持防火墙激活！
    {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakePlatform::new();
        let mut engine = new_engine(dir.path(), fake.clone());
        let DaemonResponse::Prepared { plan_id, .. } = engine
            .prepare(
                "op-a1".into(),
                EngineKind::Xray,
                CaptureMode::UnifiedTunSocks5,
                sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
                None,
                None,
            )
            .unwrap()
        else {
            panic!();
        };
        engine.arm("op-a2".into(), &plan_id, 0).unwrap();
        engine.activate("op-a3".into(), &plan_id, 1).unwrap();

        // 第 1 次 swap（切新核心）成功，probe 失败，第 2 次 swap（回滚旧核心）失败！
        fake.set_faults(FaultInjection {
            fail_probe: true,
            fail_swap_core_on_call: Some(2),
            ..Default::default()
        });
        let _ = engine.rotate_or_switch(
            "op-a4".into(),
            2,
            EngineKind::Mihomo,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(8, 8, 8, 8), 443),
        );
        assert!(fake.firewall_active());
        assert_eq!(engine.status().phase, Phase::Faulted);
    }

    // 场景 B：Phase C 收紧提交防火墙失败且回滚防火墙也失败 -> 绝不悬停在 Rotating，进入 Faulted！
    {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakePlatform::new();
        let mut engine = new_engine(dir.path(), fake.clone());
        let DaemonResponse::Prepared { plan_id, .. } = engine
            .prepare(
                "op-b1".into(),
                EngineKind::Xray,
                CaptureMode::UnifiedTunSocks5,
                sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
                None,
                None,
            )
            .unwrap()
        else {
            panic!();
        };
        engine.arm("op-b2".into(), &plan_id, 0).unwrap();
        engine.activate("op-b3".into(), &plan_id, 1).unwrap();

        // Phase A expand 是第 1 次 apply_firewall（成功），Phase C commit 是第 2 次（失败），回滚 swap 失败触发 Faulted！
        fake.set_faults(FaultInjection {
            fail_apply_firewall_on_call: Some(2),
            fail_swap_core_on_call: Some(2),
            ..Default::default()
        });
        let _ = engine.rotate_or_switch(
            "op-b4".into(),
            2,
            EngineKind::Mihomo,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(8, 8, 8, 8), 443),
        );
        assert!(fake.firewall_active());
        assert_eq!(engine.status().phase, Phase::Faulted);
    }
}

#[test]
fn recovers_directly_from_faulted_phase_without_fail_open_disable_and_emergency_never_traps() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakePlatform::new();
    let mut engine = new_engine(dir.path(), fake.clone());

    let DaemonResponse::Prepared { plan_id, .. } = engine
        .prepare(
            "op-f1".into(),
            EngineKind::Xray,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(9, 9, 9, 9), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    engine.arm("op-f2".into(), &plan_id, 0).unwrap();
    engine.activate("op-f3".into(), &plan_id, 1).unwrap();

    // Simulate daemon restart against redacted WAL -> enters `Phase::Faulted` with firewall armed.
    let fresh_fake = FakePlatform::new();
    let mut restarted = new_engine(dir.path(), fresh_fake.clone());
    let st = restarted.reconcile_on_startup().unwrap();
    assert_eq!(st.phase, Phase::Faulted);
    assert!(fresh_fake.firewall_active());

    // Recover directly via `prepare -> arm -> activate` WITHOUT ever dropping the Fail-Closed firewall!
    let DaemonResponse::Prepared {
        plan_id: rec_plan,
        policy_version: rec_ver,
        ..
    } = restarted
        .prepare(
            "op-rec-1".into(),
            EngineKind::Mihomo,
            CaptureMode::UnifiedTunSocks5,
            sample_profile(Ipv4Addr::new(1, 1, 1, 1), 443),
            None,
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(fresh_fake.firewall_active());
    assert_eq!(restarted.status().phase, Phase::Faulted);

    let DaemonResponse::Status(armed_st) = restarted
        .arm("op-rec-2".into(), &rec_plan, rec_ver)
        .unwrap()
    else {
        panic!();
    };
    assert!(fresh_fake.firewall_active());
    restarted
        .activate("op-rec-3".into(), &rec_plan, armed_st.policy_version)
        .unwrap();
    assert!(fresh_fake.firewall_active());
    assert_eq!(restarted.status().phase, Phase::Active);

    // Even if an unplugged NIC causes restore_dns / restore_normal_network to error,
    // `emergency_disable` MUST unconditionally unlock the firewall and reset WAL to `Normal`!
    fresh_fake.set_faults(FaultInjection {
        fail_restore_dns: true,
        fail_restore_network: true,
        ..Default::default()
    });
    restarted.emergency_disable("op-emg-safe".into()).unwrap();
    assert!(!fresh_fake.firewall_active());
    assert_eq!(restarted.status().phase, Phase::Normal);
}
