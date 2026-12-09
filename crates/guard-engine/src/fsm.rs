use crate::platform::{NetworkSnapshot, Platform};
use crate::wal::{WalState, WalStore};
use crate::EngineError;
use guard_drivers::{driver_for, CoreLaunchSpec, RenderContext};
use guard_policy::{validate_lan_policy, FirewallPolicy, IsolationProfile};
use guard_protocol::{
    CaptureMode, CaptureState, DaemonResponse, EngineKind, ErrorCode, ExternalHandoverSpec,
    GuardState, LanPolicy, Phase, ProbeState, ProxyProbeResult, RemoteSessionWarning,
    StatusSnapshot, DEFAULT_DNS_LISTEN_IPV4,
};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

const PLAN_TTL: Duration = Duration::from_secs(120);

fn pick_free_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(19081)
}

struct PendingPlan {
    plan_id: String,
    created_at: Instant,
    engine: EngineKind,
    capture_mode: CaptureMode,
    profile: IsolationProfile,
    firewall_policy: FirewallPolicy,
    network_snapshot: NetworkSnapshot,
    lan_policy: LanPolicy,
    handover: Option<ExternalHandoverSpec>,
}

pub struct GuardEngine<P: Platform> {
    platform: P,
    wal: WalStore,
    state: WalState,
    runtime_dir: PathBuf,
    binary_override: Option<PathBuf>,
    pending_plan: Option<PendingPlan>,
    active_spec: Option<CoreLaunchSpec>,
    active_since: Option<Instant>,
    live_handover: Option<ExternalHandoverSpec>,
    daemon_sha256: Option<String>,
    last_probe: ProxyProbeResult,
    last_error: Option<(ErrorCode, String)>,
    last_warnings: Vec<RemoteSessionWarning>,
    op_cache: HashMap<String, DaemonResponse>,
    tamper_flagged: bool,
}

impl<P: Platform> GuardEngine<P> {
    pub fn new(platform: P, state_dir: &Path, runtime_dir: &Path) -> Result<Self, EngineError> {
        let wal = WalStore::new(state_dir)?;
        let state = wal.load()?;
        std::fs::create_dir_all(runtime_dir).map_err(|e| {
            EngineError::new(
                ErrorCode::InternalError,
                format!("无法创建运行时目录 {}: {e}", runtime_dir.display()),
            )
        })?;
        #[cfg(windows)]
        {
            let _ = crate::wal::apply_strict_private_dacl(runtime_dir);
        }
        let daemon_sha256 = std::env::current_exe()
            .ok()
            .and_then(|p| guard_policy::sha256_file(&p).ok());
        Ok(Self {
            platform,
            wal,
            state,
            runtime_dir: runtime_dir.to_path_buf(),
            binary_override: None,
            pending_plan: None,
            active_spec: None,
            active_since: None,
            live_handover: None,
            daemon_sha256,
            last_probe: ProxyProbeResult {
                state: ProbeState::Unknown,
                latency_ms: None,
                active_node_id: None,
            },
            last_error: None,
            last_warnings: Vec::new(),
            op_cache: HashMap::new(),
            tamper_flagged: false,
        })
    }

    pub fn with_binary_override(mut self, path: Option<PathBuf>) -> Self {
        self.binary_override = path;
        self
    }

    pub fn platform(&self) -> &P {
        &self.platform
    }

    /// Reconcile WAL state after daemon startup or reboot:
    /// Strict Fail-Closed invariant — NEVER silently removes the firewall if interrupted!
    pub fn reconcile_on_startup(&mut self) -> Result<StatusSnapshot, EngineError> {
        match self.state.phase {
            Phase::Normal => Ok(self.status()),
            Phase::Prepared => {
                self.state.phase = Phase::Normal;
                self.wal.save(&self.state)?;
                Ok(self.status())
            }
            Phase::Armed | Phase::Activating | Phase::Active | Phase::Rotating | Phase::Faulted => {
                let policy = self.state.last_firewall_policy.clone().unwrap_or_else(|| {
                    let id = self.platform.dialer_identity().unwrap_or(
                        guard_policy::DialerIdentity::UnixUid {
                            uid: 0,
                            cgroup_path: None,
                        },
                    );
                    FirewallPolicy::deny_all(id)
                });
                self.platform.apply_firewall(&policy)?;
                self.state.phase = Phase::Faulted;
                self.wal.save(&self.state)?;
                self.last_error = Some((
                    ErrorCode::ProxyUnreachable,
                    "守护进程重启后已保持内核阻断，请重新激活或执行关闭恢复。".into(),
                ));
                Ok(self.status())
            }
            Phase::Disabling => {
                // Interrupted mid-disable before finish_disable succeeded: stay Fail-Closed!
                let policy = self.state.last_firewall_policy.clone().unwrap_or_else(|| {
                    let id = self.platform.dialer_identity().unwrap_or(
                        guard_policy::DialerIdentity::UnixUid {
                            uid: 0,
                            cgroup_path: None,
                        },
                    );
                    FirewallPolicy::deny_all(id)
                });
                self.platform.apply_firewall(&policy)?;
                self.last_error = Some((
                    ErrorCode::RestoreFailed,
                    "上次关闭恢复未完成，物理出口保持阻断，请重试关闭或执行应急恢复。".into(),
                ));
                Ok(self.status())
            }
        }
    }

    pub fn status(&self) -> StatusSnapshot {
        let fw_active = self.platform.is_firewall_active().ok();
        let guard_state = if self.tamper_flagged {
            GuardState::Tampered
        } else {
            match (self.state.phase, fw_active) {
                (Phase::Normal | Phase::Prepared, Some(false)) => GuardState::Inactive,
                (_, Some(true)) => GuardState::Confirmed,
                (Phase::Normal | Phase::Prepared, None) => GuardState::Unconfirmed,
                (_, Some(false)) | (_, None) => GuardState::Unconfirmed,
            }
        };

        let capture_state = if self.platform.is_capture_ready() {
            CaptureState::TunReady
        } else if matches!(self.state.phase, Phase::Activating | Phase::Rotating) {
            CaptureState::Starting
        } else if matches!(self.state.phase, Phase::Faulted) {
            CaptureState::Failed
        } else {
            CaptureState::Stopped
        };

        let lan_remote_cidrs = self
            .state
            .last_firewall_policy
            .as_ref()
            .map(|p| {
                p.lan_subnets
                    .iter()
                    .map(|(iface, net)| format!("{iface}:{net}"))
                    .collect()
            })
            .unwrap_or_default();

        let (error_code, message) = match &self.last_error {
            Some((code, msg)) => (Some(*code), Some(msg.clone())),
            None => (
                None,
                Some(match self.state.phase {
                    Phase::Normal => "正常网络模式".into(),
                    Phase::Prepared => "已准备隔离方案，等待加载防火墙".into(),
                    Phase::Armed => "内核阻断已生效，等待启动代理核心".into(),
                    Phase::Activating => "正在启动隔离代理核心".into(),
                    Phase::Active => format!(
                        "隔离已启用（{} · {}）",
                        self.state.active_engine.as_str(),
                        if capture_state == CaptureState::TunReady {
                            "TUN 已就绪"
                        } else {
                            "TUN 未就绪"
                        }
                    ),
                    Phase::Rotating => "正在执行两阶段热切换".into(),
                    Phase::Disabling => "正在停止隔离并恢复正常网络（防直连保持开启）".into(),
                    Phase::Faulted => "代理不可用，公网直连仍保持阻断".into(),
                }),
            ),
        };

        StatusSnapshot {
            phase: self.state.phase,
            guard_state,
            capture_state,
            capture_mode: self.state.capture_mode,
            active_engine: self.state.active_engine,
            access_tier: self.state.active_engine.access_tier(),
            proxy_probe: self.last_probe.clone(),
            uptime_seconds: self.active_since.map(|t| t.elapsed().as_secs()),
            policy_version: self.state.policy_version,
            active_operation_id: self.state.last_operation_id.clone(),
            lan_remote_cidrs,
            lan_policy: self.state.lan_policy.clone(),
            remote_session_warnings: self.last_warnings.clone(),
            firewall_counters: self.platform.firewall_counters(),
            capabilities: self.platform.capabilities(),
            error_code,
            message,
            daemon_sha256: self.daemon_sha256.clone(),
        }
    }

    fn render_spec(
        &self,
        engine: EngineKind,
        capture_mode: CaptureMode,
        profile: &IsolationProfile,
        tun_interface: &str,
    ) -> Result<CoreLaunchSpec, EngineError> {
        let driver = driver_for(engine);
        if !driver.supports_capture_mode(capture_mode) {
            return Err(EngineError::new(
                ErrorCode::InvalidInput,
                format!("引擎 {} 不支持接管模式 {:?}", engine.as_str(), capture_mode),
            ));
        }
        let (user, pass) = RenderContext::random_credentials();
        let port = profile
            .custom_binary
            .as_ref()
            .map(|c| c.local_socks_port)
            .unwrap_or_else(pick_free_loopback_port);
        let (controller_port, controller_secret) =
            if capture_mode == CaptureMode::NativeTun && engine == EngineKind::Mihomo {
                let mut ctrl_port = pick_free_loopback_port();
                if ctrl_port == port {
                    ctrl_port = pick_free_loopback_port();
                }
                let (_, secret) = RenderContext::random_credentials();
                (Some(ctrl_port), Some(secret))
            } else {
                (None, None)
            };
        let ctx = RenderContext {
            local_socks_port: port,
            socks_username: user,
            socks_password: pass,
            capture_mode,
            tun_interface: tun_interface.to_string(),
            dns_listen_addr: DEFAULT_DNS_LISTEN_IPV4.to_string(),
            binary_override: self.binary_override.clone(),
            controller_port,
            controller_secret,
        };
        let cfg_path = self
            .runtime_dir
            .join("core-cfg")
            .join(format!("core-{}-{port}.json", engine.as_str()));
        let core_home = self.runtime_dir.join("core-home");
        driver
            .render_launch_spec(profile, &ctx, &cfg_path, &core_home)
            .map_err(|e| EngineError::new(ErrorCode::CoreValidationFailed, e.to_string()))
    }

    pub fn prepare(
        &mut self,
        operation_id: String,
        engine: EngineKind,
        capture_mode: CaptureMode,
        profile: IsolationProfile,
        lan_policy: Option<LanPolicy>,
        handover: Option<ExternalHandoverSpec>,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if !matches!(
            self.state.phase,
            Phase::Normal | Phase::Prepared | Phase::Faulted
        ) {
            return Err(EngineError::new(
                ErrorCode::InvalidTransition,
                "当前已处于隔离流程，请先关闭恢复或使用热切换",
            ));
        }
        let was_faulted = self.state.phase == Phase::Faulted;
        if self.op_cache.len() > 256 {
            self.op_cache.clear();
        }
        profile
            .validate()
            .map_err(|e| EngineError::new(ErrorCode::InvalidInput, e.to_string()))?;

        let raw_lan = lan_policy.unwrap_or_else(|| self.state.lan_policy.clone());
        let validated_lan = validate_lan_policy(&raw_lan)
            .map_err(|e| EngineError::new(ErrorCode::InvalidInput, e.to_string()))?;

        let tun_interface = self.platform.tun_interface_name();
        // Validate driver config compilation early so bad engine/node pairs fail fast.
        let spec = self.render_spec(engine, capture_mode, &profile, &tun_interface)?;
        self.platform.validate_core_config(&spec)?;

        let (uplinks, bridges) = self
            .platform
            .detect_uplinks_and_bridges(&profile.uplink_mode, &profile.bridges)?;
        // When a valid external proxy controller handover plan is provided, defer external TUN conflict check
        // until AFTER `arm` has locked the kernel firewall (eliminates the manual-toggle leak gap!).
        let has_live_handover = handover.as_ref().is_some_and(|h| {
            h.controller_addr
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        });
        if !has_live_handover {
            self.platform
                .check_conflicts(&uplinks, &bridges, was_faulted)?;
        }
        let snapshot = if was_faulted {
            match self.state.network_snapshot.clone() {
                Some(existing) => existing,
                None => self.platform.snapshot_normal_network()?,
            }
        } else {
            self.platform.snapshot_normal_network()?
        };
        let (lan_subnets, remote_warnings) = self
            .platform
            .compute_lan_and_sessions(&uplinks, &validated_lan)?;
        let dialer_identity = self.platform.dialer_identity()?;

        let firewall_policy = FirewallPolicy {
            tun_interface,
            dns_listen_addr: DEFAULT_DNS_LISTEN_IPV4
                .parse()
                .expect("valid static DNS IPv4"),
            uplinks,
            bridges,
            approved_endpoints: profile.approved_endpoints(),
            dialer_identity,
            lan_policy: validated_lan.clone(),
            lan_subnets,
            block_ipv6: profile.block_ipv6,
            deny_all_mode: false,
        };

        let sanitized_nodes = profile.nodes.iter().map(|n| n.sanitized()).collect();
        let plan_id = Uuid::new_v4().to_string();
        self.last_warnings = remote_warnings.clone();
        self.pending_plan = Some(PendingPlan {
            plan_id: plan_id.clone(),
            created_at: Instant::now(),
            engine,
            capture_mode,
            profile,
            firewall_policy,
            network_snapshot: snapshot,
            lan_policy: validated_lan.clone(),
            handover,
        });
        self.state.lan_policy = validated_lan;
        // Preserve `Phase::Faulted` (and its active Fail-Closed firewall + watchdog) until `arm` replaces it!
        if !was_faulted {
            self.state.phase = Phase::Prepared;
            self.last_error = None;
        }
        self.state.last_operation_id = Some(operation_id.clone());

        let resp = DaemonResponse::Prepared {
            plan_id,
            policy_version: self.state.policy_version,
            expires_in_seconds: PLAN_TTL.as_secs(),
            remote_session_warnings: remote_warnings,
            sanitized_nodes,
        };
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    pub fn arm(
        &mut self,
        operation_id: String,
        plan_id: &str,
        expected_version: u64,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本已变更，请刷新状态后重试",
            ));
        }
        let Some(plan) = &self.pending_plan else {
            return Err(EngineError::new(
                ErrorCode::InvalidTransition,
                "缺少有效的预检计划，请先调用 prepare",
            ));
        };
        let was_faulted = self.state.phase == Phase::Faulted;
        if plan.plan_id != plan_id || plan.created_at.elapsed() > PLAN_TTL {
            self.pending_plan = None;
            if !was_faulted {
                self.state.phase = Phase::Normal;
            }
            return Err(EngineError::new(
                ErrorCode::PlanExpired,
                "预检计划已过期或编号不匹配，请重新 prepare",
            ));
        }

        // Write WAL BEFORE mutating kernel firewall (Fail-Closed transaction).
        self.state.phase = Phase::Armed;
        self.state.desired_isolated = true;
        self.state.active_engine = plan.engine;
        self.state.capture_mode = plan.capture_mode;
        self.state.profile = Some(plan.profile.clone());
        self.state.network_snapshot = Some(plan.network_snapshot.clone());
        self.state.last_firewall_policy = Some(plan.firewall_policy.clone());
        self.state.lan_policy = plan.lan_policy.clone();
        self.live_handover = plan.handover.clone();
        self.state.handover = plan.handover.clone();
        self.state.last_operation_id = Some(operation_id.clone());
        self.wal.save(&self.state)?;

        if let Err(err) = self.platform.apply_firewall(&plan.firewall_policy) {
            if was_faulted {
                // Keep Fail-Closed lock active if recovering from `Faulted` failed!
                self.state.phase = Phase::Faulted;
                self.state.desired_isolated = true;
            } else {
                // Firewall never applied; revert WAL back to Normal cleanly.
                self.state.phase = Phase::Normal;
                self.state.desired_isolated = false;
                self.state.profile = None;
                self.state.handover = None;
                self.live_handover = None;
            }
            let _ = self.wal.save(&self.state);
            self.last_error = Some((err.code, err.message.clone()));
            return Err(err);
        }

        self.state.policy_version += 1;
        self.tamper_flagged = false;
        self.last_error = None;
        self.wal.save(&self.state)?;

        let resp = DaemonResponse::Status(self.status());
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    pub fn activate(
        &mut self,
        operation_id: String,
        plan_id: &str,
        expected_version: u64,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本冲突，请刷新状态",
            ));
        }
        if !matches!(self.state.phase, Phase::Armed | Phase::Faulted) {
            return Err(EngineError::new(
                ErrorCode::InvalidTransition,
                "必须先完成 arm 加载防火墙后才能 activate",
            ));
        }
        if let Some(plan) = &self.pending_plan {
            if plan.plan_id != plan_id {
                return Err(EngineError::new(ErrorCode::PlanExpired, "plan_id 不匹配"));
            }
        }
        let Some(profile) = self.state.profile.clone() else {
            return Err(EngineError::new(
                ErrorCode::InvalidInput,
                "缺少已持久化的隔离配置",
            ));
        };
        let Some(policy) = self.state.last_firewall_policy.clone() else {
            return Err(EngineError::new(
                ErrorCode::InternalError,
                "缺少已持久化的防火墙策略",
            ));
        };

        self.state.phase = Phase::Activating;
        self.state.last_operation_id = Some(operation_id.clone());
        self.wal.save(&self.state)?;

        let result = (|| -> Result<CoreLaunchSpec, EngineError> {
            // Zero-Leak Handover: kernel firewall is ALREADY armed; now cleanly release external TUN!
            if let Some(handover) = self
                .live_handover
                .clone()
                .or_else(|| self.state.handover.clone())
            {
                if handover
                    .controller_addr
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    self.platform.yield_external_proxy(&handover)?;
                    // Re-snapshot clean physical gateway & DNS now that the external TUN has torn down
                    // and restored the host's genuine pre-VPN resolver/gateway settings.
                    if let Ok(fresh_snap) = self.platform.snapshot_normal_network() {
                        self.state.network_snapshot = Some(fresh_snap);
                        let _ = self.wal.save(&self.state);
                    }
                }
                self.platform
                    .check_conflicts(&policy.uplinks, &policy.bridges, false)?;
            }
            let spec = self.render_spec(
                self.state.active_engine,
                self.state.capture_mode,
                &profile,
                &policy.tun_interface,
            )?;
            self.platform.validate_core_config(&spec)?;
            self.platform.start_capture_and_core(&spec, &policy)?;
            self.platform.apply_routes(&policy)?;
            self.platform.apply_dns(policy.dns_listen_addr)?;
            Ok(spec)
        })();

        match result {
            Ok(spec) => {
                let probe = self.platform.probe_proxy(&spec);
                self.active_spec = Some(spec);
                self.active_since = Some(Instant::now());
                self.last_probe = probe.clone();
                self.pending_plan = None;
                self.state.phase = Phase::Active;
                self.state.policy_version += 1;
                if probe.state == ProbeState::Unreachable {
                    self.last_error = Some((
                        ErrorCode::ProxyUnreachable,
                        "隔离已启用，但代理连通性暂未通过验证，物理出口保持阻断。".into(),
                    ));
                } else {
                    self.last_error = None;
                }
                self.wal.save(&self.state)?;
                let resp = DaemonResponse::Status(self.status());
                self.op_cache.insert(operation_id, resp.clone());
                Ok(resp)
            }
            Err(err) => {
                // Fail-Closed: keep firewall active! Clean up partial capture/routes only.
                let _ = self.platform.stop_capture_and_core();
                let _ = self.platform.remove_routes(&policy);
                self.state.phase = Phase::Faulted;
                self.last_error = Some((
                    err.code,
                    format!("{}（物理出口保持阻断，可使用关闭恢复）", err.message),
                ));
                let _ = self.wal.save(&self.state);
                Err(err)
            }
        }
    }

    /// Two-Phase Firewall Commit for in-isolation node/IP rotation or live engine switching
    /// (e.g. Xray -> Mihomo or V2Ray) with ZERO fail-open gap and automatic rollback on failure!
    pub fn rotate_or_switch(
        &mut self,
        operation_id: String,
        expected_version: u64,
        new_engine: EngineKind,
        new_capture_mode: CaptureMode,
        new_profile: IsolationProfile,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本冲突，无法执行热切换",
            ));
        }
        if self.state.phase != Phase::Active {
            return Err(EngineError::new(
                ErrorCode::InvalidTransition,
                "仅在隔离 Active 状态下支持零中断热切换",
            ));
        }
        new_profile
            .validate()
            .map_err(|e| EngineError::new(ErrorCode::InvalidInput, e.to_string()))?;

        let old_policy = self
            .state
            .last_firewall_policy
            .clone()
            .ok_or_else(|| EngineError::new(ErrorCode::InternalError, "缺少当前防火墙策略"))?;
        let old_spec = self
            .active_spec
            .clone()
            .ok_or_else(|| EngineError::new(ErrorCode::InternalError, "缺少当前运行核心描述"))?;

        let new_spec = self.render_spec(
            new_engine,
            new_capture_mode,
            &new_profile,
            &old_policy.tun_interface,
        )?;
        self.platform.validate_core_config(&new_spec)?;

        // Phase A: Expand firewall allowlist to old_endpoints ∪ new_endpoints.
        let mut union_endpoints: BTreeSet<_> =
            old_policy.approved_endpoints.iter().cloned().collect();
        for ep in new_profile.approved_endpoints() {
            union_endpoints.insert(ep);
        }
        let mut expanded_policy = old_policy.clone();
        expanded_policy.approved_endpoints = union_endpoints.into_iter().collect();

        let mut target_policy = old_policy.clone();
        target_policy.approved_endpoints = new_profile.approved_endpoints();
        target_policy.block_ipv6 = new_profile.block_ipv6;

        self.state.phase = Phase::Rotating;
        self.wal.save(&self.state)?;
        self.platform.apply_firewall(&expanded_policy)?;

        // Phase B: Swap backend core and verify connectivity.
        let swap_ok = self.platform.swap_core_backend(&new_spec).and_then(|_| {
            let probe = self.platform.probe_proxy(&new_spec);
            if probe.state == ProbeState::Reachable {
                Ok(probe)
            } else {
                Err(EngineError::new(
                    ErrorCode::ProxyUnreachable,
                    "新节点/新引擎连通性验证未通过，已回滚至上一版可用隔离配置",
                ))
            }
        });

        match swap_ok {
            Ok(probe) => {
                // Phase C (Commit): Shrink firewall to new endpoints only.
                if let Err(commit_err) = self.platform.apply_firewall(&target_policy) {
                    // 最终收紧策略失败时绝不可悬停在 Rotating：尝试回滚至旧核心与旧策略，若回滚仍失败则停核心进入 Faulted 保持锁墙。
                    let rb_core_ok = self.platform.swap_core_backend(&old_spec).is_ok();
                    let rb_fw_ok = self.platform.apply_firewall(&old_policy).is_ok();
                    if rb_core_ok && rb_fw_ok {
                        self.state.phase = Phase::Active;
                        self.last_error = Some((
                            commit_err.code,
                            format!(
                                "收紧新防火墙规则失败，已安全回滚至上一版配置: {}",
                                commit_err.message
                            ),
                        ));
                    } else {
                        let _ = self.platform.stop_capture_and_core();
                        if !rb_fw_ok {
                            if let Ok(id) = self.platform.dialer_identity() {
                                let _ = self.platform.apply_firewall(&FirewallPolicy::deny_all(id));
                            }
                        }
                        self.active_spec = None;
                        self.state.phase = Phase::Faulted;
                        self.last_error = Some((
                            commit_err.code,
                            format!(
                                "热切提交与回滚均未完成，已进入内核阻断保护态: {}",
                                commit_err.message
                            ),
                        ));
                    }
                    let _ = self.wal.save(&self.state);
                    return Err(commit_err);
                }

                self.active_spec = Some(new_spec);
                self.last_probe = probe;
                self.state.phase = Phase::Active;
                self.state.active_engine = new_engine;
                self.state.capture_mode = new_capture_mode;
                self.state.profile = Some(new_profile);
                self.state.last_firewall_policy = Some(target_policy);
                self.state.policy_version += 1;
                self.state.last_operation_id = Some(operation_id.clone());
                self.last_error = None;
                self.wal.save(&self.state)?;

                let resp = DaemonResponse::Status(self.status());
                self.op_cache.insert(operation_id, resp.clone());
                Ok(resp)
            }
            Err(err) => {
                // Phase C (Rollback): 严格验证旧核心与旧防火墙均成功恢复后才允许回到 Active；否则立即进入 Faulted 并维持阻断！
                let rb_core_ok = self.platform.swap_core_backend(&old_spec).is_ok();
                let rb_fw_ok = self.platform.apply_firewall(&old_policy).is_ok();
                if rb_core_ok && rb_fw_ok {
                    self.state.phase = Phase::Active;
                    self.last_error = Some((err.code, err.message.clone()));
                } else {
                    let _ = self.platform.stop_capture_and_core();
                    if !rb_fw_ok {
                        if let Ok(id) = self.platform.dialer_identity() {
                            let _ = self.platform.apply_firewall(&FirewallPolicy::deny_all(id));
                        }
                    }
                    self.active_spec = None;
                    self.state.phase = Phase::Faulted;
                    self.last_error = Some((
                        err.code,
                        format!(
                            "{}（回滚旧链路失败，已保持内核阻断保护，请执行关闭恢复或重新激活）",
                            err.message
                        ),
                    ));
                }
                let _ = self.wal.save(&self.state);
                Err(err)
            }
        }
    }

    pub fn begin_disable(
        &mut self,
        operation_id: String,
        expected_version: u64,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本冲突，请刷新状态",
            ));
        }
        if self.state.phase == Phase::Normal {
            return Ok(DaemonResponse::Status(self.status()));
        }

        self.state.phase = Phase::Disabling;
        self.state.desired_isolated = false;
        self.state.last_operation_id = Some(operation_id.clone());
        self.wal.save(&self.state)?;

        // Stop proxy core & undo routes/DNS while KEEPING firewall active!
        self.platform.stop_capture_and_core()?;
        if let Some(policy) = &self.state.last_firewall_policy {
            self.platform.remove_routes(policy)?;
        }
        self.platform.restore_dns()?;
        self.active_spec = None;
        self.active_since = None;
        self.last_probe = ProxyProbeResult {
            state: ProbeState::Unknown,
            latency_ms: None,
            active_node_id: None,
        };
        self.state.policy_version += 1;
        self.wal.save(&self.state)?;

        let resp = DaemonResponse::Status(self.status());
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    pub fn finish_disable(
        &mut self,
        operation_id: String,
        expected_version: u64,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本冲突，请刷新状态",
            ));
        }
        if self.state.phase != Phase::Disabling {
            return Err(EngineError::new(
                ErrorCode::InvalidTransition,
                "必须先完成 beginDisable 后才能 finishDisable",
            ));
        }

        // Fail-Closed invariant: NEVER remove firewall if normal network restoration fails!
        if let Some(snapshot) = &self.state.network_snapshot {
            if let Err(err) = self.platform.restore_normal_network(snapshot) {
                self.last_error = Some((
                    ErrorCode::RestoreFailed,
                    format!("恢复普通网络设置失败，防直连保持启用: {}", err.message),
                ));
                return Err(err);
            }
        }

        self.platform.remove_firewall()?;
        let handover = self
            .live_handover
            .take()
            .or_else(|| self.state.handover.take());
        self.state.handover = None;
        if let Some(h) = handover {
            let _ = self.platform.restore_external_proxy(&h);
        }
        self.pending_plan = None;
        self.tamper_flagged = false;
        self.last_error = None;
        self.state.phase = Phase::Normal;
        self.state.desired_isolated = false;
        self.state.profile = None;
        self.state.network_snapshot = None;
        self.state.last_firewall_policy = None;
        self.state.policy_version += 1;
        self.state.last_operation_id = Some(operation_id.clone());
        self.wal.save(&self.state)?;

        let resp = DaemonResponse::Status(self.status());
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    /// Independent offline emergency recovery entry point (for CLI `netguard-ctl disable --emergency`).
    pub fn emergency_disable(
        &mut self,
        operation_id: String,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        self.state.phase = Phase::Disabling;
        self.state.desired_isolated = false;
        let _ = self.wal.save(&self.state);

        // Best-effort unconditional teardown: NEVER abort before `remove_firewall()` and WAL reset
        // (e.g. if a USB NIC recorded in `network_snapshot` was unplugged during isolation).
        let _ = self.platform.stop_capture_and_core();
        if let Some(policy) = &self.state.last_firewall_policy {
            let _ = self.platform.remove_routes(policy);
        }
        let _ = self.platform.restore_dns();
        if let Some(snapshot) = &self.state.network_snapshot {
            let _ = self.platform.restore_normal_network(snapshot);
        }
        let fw_res = self.platform.remove_firewall();
        if let Some(handover) = self.live_handover.as_ref().or(self.state.handover.as_ref()) {
            let _ = self.platform.restore_external_proxy(handover);
        }

        self.active_spec = None;
        self.active_since = None;
        self.pending_plan = None;
        self.live_handover = None;
        self.tamper_flagged = false;
        self.last_error = None;
        self.state.phase = Phase::Normal;
        self.state.profile = None;
        self.state.handover = None;
        self.state.network_snapshot = None;
        self.state.last_firewall_policy = None;
        self.state.policy_version += 1;
        self.state.last_operation_id = Some(operation_id.clone());
        let _ = self.wal.save(&self.state);
        fw_res?;

        let resp = DaemonResponse::Status(self.status());
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    /// Watchdog check: if an external tool (e.g. ufw/firewalld) flushed our table during isolation,
    /// immediately reload the fail-closed firewall policy and raise TamperDetected!
    pub fn check_tamper_and_heal(&mut self) -> Result<bool, EngineError> {
        if matches!(self.state.phase, Phase::Normal | Phase::Prepared) {
            return Ok(false);
        }
        let active = self.platform.is_firewall_active()?;
        if !active {
            if let Some(policy) = &self.state.last_firewall_policy {
                self.platform.apply_firewall(policy)?;
            }
            self.tamper_flagged = true;
            self.last_error = Some((
                ErrorCode::TamperDetected,
                "检测到隔离防火墙规则被外部清空，看门狗已自动重新加载阻断规则。".into(),
            ));
            return Ok(true);
        }
        Ok(false)
    }

    /// Atomically update LAN exclusion rules (other LAN computers, NAS, custom ports, subnet mode)
    /// either before enabling OR live during active isolation without dropping TUN or proxy core!
    pub fn update_lan_policy(
        &mut self,
        operation_id: String,
        expected_version: u64,
        lan_policy: LanPolicy,
    ) -> Result<DaemonResponse, EngineError> {
        if let Some(cached) = self.op_cache.get(&operation_id) {
            return Ok(cached.clone());
        }
        if expected_version != self.state.policy_version {
            return Err(EngineError::new(
                ErrorCode::VersionConflict,
                "策略版本冲突，请刷新状态后重试",
            ));
        }
        let validated = validate_lan_policy(&lan_policy)
            .map_err(|e| EngineError::new(ErrorCode::InvalidInput, e.to_string()))?;

        if let Some(mut policy) = self.state.last_firewall_policy.clone() {
            let (subnets, warnings) = self
                .platform
                .compute_lan_and_sessions(&policy.uplinks, &validated)?;
            policy.lan_policy = validated.clone();
            policy.lan_subnets = subnets;
            if !matches!(self.state.phase, Phase::Normal | Phase::Prepared) {
                self.platform.apply_firewall(&policy)?;
            }
            self.state.last_firewall_policy = Some(policy);
            self.last_warnings = warnings;
        }
        if let Some(plan) = &mut self.pending_plan {
            plan.lan_policy = validated.clone();
            plan.firewall_policy.lan_policy = validated.clone();
        }
        self.state.lan_policy = validated;
        self.state.policy_version += 1;
        self.state.last_operation_id = Some(operation_id.clone());
        self.wal.save(&self.state)?;

        let resp = DaemonResponse::Status(self.status());
        self.op_cache.insert(operation_id, resp.clone());
        Ok(resp)
    }

    pub fn refresh_lan(&mut self) -> Result<StatusSnapshot, EngineError> {
        let Some(mut policy) = self.state.last_firewall_policy.clone() else {
            return Ok(self.status());
        };
        let (subnets, warnings) = self
            .platform
            .compute_lan_and_sessions(&policy.uplinks, &policy.lan_policy)?;
        self.platform.update_lan_allowlist(&subnets)?;
        policy.lan_subnets = subnets;
        self.state.last_firewall_policy = Some(policy);
        self.last_warnings = warnings;
        self.wal.save(&self.state)?;
        Ok(self.status())
    }

    pub fn connections_snapshot(&self) -> guard_protocol::ConnectionsSnapshot {
        let mut snap = self.platform.connections_snapshot();
        let active_outbound = self
            .state
            .profile
            .as_ref()
            .and_then(|p| p.nodes.first())
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("{:?} 出口", self.state.active_engine));
        for conn in &mut snap.connections {
            if conn.outbound.is_empty() {
                conn.outbound = active_outbound.clone();
            }
        }
        snap
    }

    pub fn close_connection(
        &self,
        id: &str,
    ) -> Result<guard_protocol::ConnectionsSnapshot, EngineError> {
        self.platform.close_connection(id)?;
        Ok(self.connections_snapshot())
    }

    pub fn close_all_connections(
        &self,
    ) -> Result<guard_protocol::ConnectionsSnapshot, EngineError> {
        self.platform.close_all_connections()?;
        Ok(self.connections_snapshot())
    }
}
