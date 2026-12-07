use crate::platform::{NetworkSnapshot, Platform};
use crate::EngineError;
use guard_drivers::CoreLaunchSpec;
use guard_policy::{DialerIdentity, FirewallPolicy};
use guard_protocol::{
    CapabilityMatrix, CapabilitySupport, ErrorCode, ExternalHandoverSpec, FirewallCounters,
    LanPolicy, ProbeState, ProxyProbeResult, RemoteSessionWarning, UplinkMode,
};
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

#[derive(Debug, Default, Clone)]
pub struct FaultInjection {
    pub fail_check_conflicts: bool,
    pub fail_apply_firewall: bool,
    pub fail_apply_firewall_on_call: Option<usize>,
    pub fail_start_core: bool,
    pub fail_swap_core: bool,
    pub fail_swap_core_on_call: Option<usize>,
    pub fail_apply_routes: bool,
    pub fail_apply_dns: bool,
    pub fail_probe: bool,
    pub fail_restore_dns: bool,
    pub fail_restore_network: bool,
}

#[derive(Debug, Default)]
struct FakeInner {
    faults: FaultInjection,
    apply_fw_calls: usize,
    swap_core_calls: usize,
    firewall_active: bool,
    last_policy: Option<FirewallPolicy>,
    applied_policies_history: Vec<FirewallPolicy>,
    capture_ready: bool,
    running_engine: Option<String>,
    routes_active: bool,
    dns_active: bool,
    restored_network: bool,
    handover_yielded: bool,
    handover_restored: bool,
    counters: FirewallCounters,
}

/// Deterministic in-memory OS fake for millisecond exhaustive fault testing.
#[derive(Clone, Default)]
pub struct FakePlatform {
    inner: Arc<Mutex<FakeInner>>,
}

impl FakePlatform {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_faults(&self, faults: FaultInjection) {
        let mut g = self.inner.lock().unwrap();
        g.apply_fw_calls = 0;
        g.swap_core_calls = 0;
        g.faults = faults;
    }

    pub fn simulate_external_firewall_flush(&self) {
        self.inner.lock().unwrap().firewall_active = false;
    }

    pub fn firewall_active(&self) -> bool {
        self.inner.lock().unwrap().firewall_active
    }

    pub fn last_policy(&self) -> Option<FirewallPolicy> {
        self.inner.lock().unwrap().last_policy.clone()
    }

    pub fn applied_policies_count(&self) -> usize {
        self.inner.lock().unwrap().applied_policies_history.len()
    }

    pub fn applied_policies(&self) -> Vec<FirewallPolicy> {
        self.inner.lock().unwrap().applied_policies_history.clone()
    }

    pub fn running_engine(&self) -> Option<String> {
        self.inner.lock().unwrap().running_engine.clone()
    }

    pub fn handover_yielded(&self) -> bool {
        self.inner.lock().unwrap().handover_yielded
    }

    pub fn handover_restored(&self) -> bool {
        self.inner.lock().unwrap().handover_restored
    }
}

impl Platform for FakePlatform {
    fn capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix {
            platform: "fake".into(),
            runtime_block: CapabilitySupport::Verified,
            crash_fail_closed: CapabilitySupport::Verified,
            boot_pre_login: CapabilitySupport::Verified,
            lan_remote_preserve: CapabilitySupport::Verified,
            hot_engine_switch: CapabilitySupport::Verified,
            container_isolation: CapabilitySupport::Verified,
        }
    }

    fn dialer_identity(&self) -> Result<DialerIdentity, EngineError> {
        Ok(DialerIdentity::UnixUid {
            uid: 998,
            cgroup_path: Some("/system.slice/netguard-core.slice".into()),
        })
    }

    fn detect_uplinks_and_bridges(
        &self,
        mode: &UplinkMode,
        configured_bridges: &[String],
    ) -> Result<(Vec<String>, Vec<String>), EngineError> {
        let uplinks = match mode {
            UplinkMode::AutoPhysical => vec!["eth0".into()],
            UplinkMode::Pinned { interfaces } => interfaces.clone(),
        };
        Ok((uplinks, configured_bridges.to_vec()))
    }

    fn check_conflicts(
        &self,
        _uplinks: &[String],
        _bridges: &[String],
        _allow_own_tun: bool,
    ) -> Result<(), EngineError> {
        if self.inner.lock().unwrap().faults.fail_check_conflicts {
            return Err(EngineError::new(
                ErrorCode::ConflictDetected,
                "模拟冲突：检测到外部冲突 TUN",
            ));
        }
        Ok(())
    }

    fn snapshot_normal_network(&self) -> Result<NetworkSnapshot, EngineError> {
        Ok(NetworkSnapshot {
            captured_at_unix: 1_700_000_000,
            dns_backend: "fake-dns".into(),
            original_resolv_conf: Some("nameserver 192.168.1.1\n".into()),
            had_system_proxy: false,
            platform_opaque: None,
        })
    }

    fn restore_normal_network(&self, _snapshot: &NetworkSnapshot) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if g.faults.fail_restore_network {
            return Err(EngineError::new(
                ErrorCode::RestoreFailed,
                "模拟故障：无法恢复普通网络快照",
            ));
        }
        g.restored_network = true;
        Ok(())
    }

    fn compute_lan_and_sessions(
        &self,
        uplinks: &[String],
        _lan_policy: &LanPolicy,
    ) -> Result<(Vec<(String, Ipv4Net)>, Vec<RemoteSessionWarning>), EngineError> {
        let iface = uplinks.first().cloned().unwrap_or_else(|| "eth0".into());
        Ok((
            vec![(iface, "192.168.1.0/24".parse().unwrap())],
            vec![RemoteSessionWarning {
                peer_ip: "192.168.1.50".into(),
                local_port: 22,
                covered_by_lan_allowlist: true,
            }],
        ))
    }

    fn apply_firewall(&self, policy: &FirewallPolicy) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        g.apply_fw_calls += 1;
        if g.faults.fail_apply_firewall
            || g.faults.fail_apply_firewall_on_call == Some(g.apply_fw_calls)
        {
            return Err(EngineError::new(
                ErrorCode::FirewallApplyFailed,
                "模拟故障：防火墙装载失败",
            ));
        }
        g.firewall_active = true;
        g.last_policy = Some(policy.clone());
        g.applied_policies_history.push(policy.clone());
        Ok(())
    }

    fn update_lan_allowlist(&self, subnets: &[(String, Ipv4Net)]) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if let Some(p) = &mut g.last_policy {
            p.lan_subnets = subnets.to_vec();
        }
        Ok(())
    }

    fn remove_firewall(&self) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        g.firewall_active = false;
        g.last_policy = None;
        Ok(())
    }

    fn is_firewall_active(&self) -> Result<bool, EngineError> {
        Ok(self.inner.lock().unwrap().firewall_active)
    }

    fn firewall_counters(&self) -> FirewallCounters {
        self.inner.lock().unwrap().counters.clone()
    }

    fn validate_core_config(&self, _spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        Ok(())
    }

    fn start_capture_and_core(
        &self,
        spec: &CoreLaunchSpec,
        _policy: &FirewallPolicy,
    ) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if g.faults.fail_start_core {
            return Err(EngineError::new(
                ErrorCode::CoreStartFailed,
                "模拟故障：代理核心启动失败",
            ));
        }
        g.capture_ready = true;
        g.running_engine = Some(spec.engine.as_str().to_string());
        Ok(())
    }

    fn swap_core_backend(&self, spec: &CoreLaunchSpec) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        g.swap_core_calls += 1;
        if g.faults.fail_swap_core || g.faults.fail_swap_core_on_call == Some(g.swap_core_calls) {
            return Err(EngineError::new(
                ErrorCode::CoreStartFailed,
                "模拟故障：热切换新核心启动失败",
            ));
        }
        g.running_engine = Some(spec.engine.as_str().to_string());
        Ok(())
    }

    fn stop_capture_and_core(&self) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        g.capture_ready = false;
        g.running_engine = None;
        Ok(())
    }

    fn is_capture_ready(&self) -> bool {
        self.inner.lock().unwrap().capture_ready
    }

    fn apply_routes(&self, _policy: &FirewallPolicy) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if g.faults.fail_apply_routes {
            return Err(EngineError::new(
                ErrorCode::RouteApplyFailed,
                "模拟故障：策略路由配置失败",
            ));
        }
        g.routes_active = true;
        Ok(())
    }

    fn remove_routes(&self, _policy: &FirewallPolicy) -> Result<(), EngineError> {
        self.inner.lock().unwrap().routes_active = false;
        Ok(())
    }

    fn apply_dns(&self, _dns_ip: Ipv4Addr) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if g.faults.fail_apply_dns {
            return Err(EngineError::new(
                ErrorCode::DnsApplyFailed,
                "模拟故障：DNS 接管失败",
            ));
        }
        g.dns_active = true;
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        if g.faults.fail_restore_dns {
            return Err(EngineError::new(
                ErrorCode::RestoreFailed,
                "模拟故障：DNS 恢复失败",
            ));
        }
        g.dns_active = false;
        Ok(())
    }

    fn probe_proxy(&self, _spec: &CoreLaunchSpec) -> ProxyProbeResult {
        if self.inner.lock().unwrap().faults.fail_probe {
            ProxyProbeResult {
                state: ProbeState::Unreachable,
                latency_ms: None,
                active_node_id: None,
            }
        } else {
            ProxyProbeResult {
                state: ProbeState::Reachable,
                latency_ms: Some(42),
                active_node_id: Some("n1".into()),
            }
        }
    }

    fn yield_external_proxy(&self, _spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        let mut g = self.inner.lock().unwrap();
        assert!(
            g.firewall_active,
            "ZERO-LEAK INVARIANT: firewall MUST already be armed before yielding external TUN!"
        );
        g.handover_yielded = true;
        g.faults.fail_check_conflicts = false;
        Ok(())
    }

    fn restore_external_proxy(&self, spec: &ExternalHandoverSpec) -> Result<(), EngineError> {
        if spec.restore_on_disable {
            self.inner.lock().unwrap().handover_restored = true;
        }
        Ok(())
    }
}
