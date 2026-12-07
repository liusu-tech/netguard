//! Native Win32 Windows Filtering Platform (WFP) transactional execution engine.
//! Translates `WfpTransactionPlan` into atomic `FwpmTransactionBegin0` .. `FwpmTransactionCommit0`
//! kernel filters with Persistent + BootTime flags and dedicated high-weight Sublayer (`0xFFFF`).

use crate::wfp_plan::{WfpAction, WfpFilterRule, WfpLayer, WfpTransactionPlan};
use guard_protocol::{FirewallCounters, TransportProto};
use std::collections::HashSet;
use std::ffi::{c_void, OsStr};
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use uuid::Uuid;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmEngineSetOption0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmNetEventSubscribe0,
    FwpmNetEventUnsubscribe0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_ENGINE_COLLECT_NET_EVENTS, FWPM_FILTER0, FWPM_FILTER0_0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_NET_EVENT1, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
    FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED, FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL,
    FWP_MATCH_NOT_EQUAL, FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT32,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// 本次 WFP 原子事务成功写入内核的过滤规则 ID 分类索引，用于事件订阅器精确过滤 NetGuard 自身规则。
#[derive(Debug, Default, Clone)]
pub struct WfpAppliedFilters {
    pub block_filter_ids: HashSet<u64>,
    pub dialer_filter_ids: HashSet<u64>,
    pub lan_reply_filter_ids: HashSet<u64>,
}

/// 线程安全且回调路径无锁的 WFP 拦截/放行计数器状态。
#[derive(Default)]
pub struct WfpCounterState {
    block_ids: RwLock<HashSet<u64>>,
    dialer_ids: RwLock<HashSet<u64>>,
    lan_reply_ids: RwLock<HashSet<u64>>,
    allowed_dialer_packets: AtomicU64,
    allowed_lan_reply_packets: AtomicU64,
    dropped_outbound_packets: AtomicU64,
    dropped_forward_packets: AtomicU64,
}

impl WfpCounterState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 原子替换当前活跃的 NetGuard 过滤器 ID 集合。
    pub fn update_filters(&self, applied: WfpAppliedFilters) {
        if let Ok(mut g) = self.block_ids.write() {
            *g = applied.block_filter_ids;
        }
        if let Ok(mut g) = self.dialer_ids.write() {
            *g = applied.dialer_filter_ids;
        }
        if let Ok(mut g) = self.lan_reply_ids.write() {
            *g = applied.lan_reply_filter_ids;
        }
    }

    /// 清空过滤器索引并归零所有计数（关闭隔离时调用）。
    pub fn reset(&self) {
        if let Ok(mut g) = self.block_ids.write() {
            g.clear();
        }
        if let Ok(mut g) = self.dialer_ids.write() {
            g.clear();
        }
        if let Ok(mut g) = self.lan_reply_ids.write() {
            g.clear();
        }
        self.allowed_dialer_packets.store(0, Ordering::Relaxed);
        self.allowed_lan_reply_packets.store(0, Ordering::Relaxed);
        self.dropped_outbound_packets.store(0, Ordering::Relaxed);
        self.dropped_forward_packets.store(0, Ordering::Relaxed);
    }

    /// 在 WFP 回调线程记录一次 CLASSIFY_DROP 事件；仅统计命中 NetGuard 规则且非回环的拦截。
    pub fn record_classify_drop(&self, filter_id: u64, is_loopback: bool) {
        if is_loopback || filter_id == 0 {
            return;
        }
        // 使用 try_read 保证 BFE 回调线程绝不阻塞。
        if let Ok(guard) = self.block_ids.try_read() {
            if guard.contains(&filter_id) {
                self.dropped_outbound_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 记录一次命中 NetGuard 放行规则的事件（供未来按需启用 ALLOW 事件关键字时复用）。
    pub fn record_classify_allow(&self, filter_id: u64, is_loopback: bool) {
        if is_loopback || filter_id == 0 {
            return;
        }
        if let Ok(guard) = self.dialer_ids.try_read() {
            if guard.contains(&filter_id) {
                self.allowed_dialer_packets.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        if let Ok(guard) = self.lan_reply_ids.try_read() {
            if guard.contains(&filter_id) {
                self.allowed_lan_reply_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 读取当前实时计数快照（纯原子读，零锁竞争）。
    pub fn snapshot(&self) -> FirewallCounters {
        FirewallCounters {
            allowed_dialer_packets: self.allowed_dialer_packets.load(Ordering::Relaxed),
            allowed_lan_reply_packets: self.allowed_lan_reply_packets.load(Ordering::Relaxed),
            dropped_outbound_packets: self.dropped_outbound_packets.load(Ordering::Relaxed),
            dropped_forward_packets: self.dropped_forward_packets.load(Ordering::Relaxed),
        }
    }
}

/// BFE 异步回调：过滤并累加命中 NetGuard 阻断规则的出站丢包计数。
unsafe extern "system" fn wfp_net_event_callback(
    context: *mut c_void,
    event: *const FWPM_NET_EVENT1,
) {
    if context.is_null() || event.is_null() {
        return;
    }
    let ev = &*event;
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let drop_ptr = ev.Anonymous.classifyDrop;
    if drop_ptr.is_null() {
        return;
    }
    let drop_ev = &*drop_ptr;
    let state = &*(context.cast::<WfpCounterState>());
    state.record_classify_drop(drop_ev.filterId, drop_ev.isLoopback != 0);
}

/// 托管 WFP `FwpmNetEventSubscribe0` 订阅句柄的 RAII 监控器。
/// 销毁时严格按「先反订阅等待回调退出 → 再释放 Arc 上下文 → 最后关闭引擎句柄」顺序清理。
pub struct WfpNetEventMonitor {
    engine: EngineGuard,
    sub_handle: HANDLE,
    ctx_raw: *const WfpCounterState,
}

// SAFETY: 句柄与原始指针受外层 Mutex 保护，且仅在 Drop 中于反订阅同步完成后释放。
unsafe impl Send for WfpNetEventMonitor {}

impl WfpNetEventMonitor {
    pub fn start(state: Arc<WfpCounterState>) -> Result<Self, String> {
        let engine = EngineGuard::open()?;
        // SAFETY: 开启当前 BFE 引擎的网络事件采集选项（仅采集 DROP 事件，开销极低）。
        let enable_val = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: 1 },
        };
        let opt_rc =
            unsafe { FwpmEngineSetOption0(engine.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &enable_val) };
        if opt_rc != ERROR_SUCCESS {
            return Err(format!(
                "开启 WFP 网络事件采集选项失败 (code 0x{opt_rc:08x})"
            ));
        }

        let sub: FWPM_NET_EVENT_SUBSCRIPTION0 = unsafe { std::mem::zeroed() };
        let ctx_raw = Arc::into_raw(state);
        let mut sub_handle: HANDLE = ptr::null_mut();
        // SAFETY: `ctx_raw` 指向有效的 Arc<WfpCounterState>，存活期持续至 Drop 中反订阅完成。
        let rc = unsafe {
            FwpmNetEventSubscribe0(
                engine.0,
                &sub,
                Some(wfp_net_event_callback),
                ctx_raw.cast::<c_void>(),
                &mut sub_handle,
            )
        };
        if rc != ERROR_SUCCESS || sub_handle.is_null() {
            // 订阅失败时立即归还引用计数，杜绝内存泄漏。
            unsafe {
                drop(Arc::from_raw(ctx_raw));
            }
            return Err(format!("FwpmNetEventSubscribe0 失败 (code 0x{rc:08x})"));
        }

        Ok(Self {
            engine,
            sub_handle,
            ctx_raw,
        })
    }
}

impl Drop for WfpNetEventMonitor {
    fn drop(&mut self) {
        if !self.sub_handle.is_null() {
            // SAFETY: FwpmNetEventUnsubscribe0 会同步等待所有运行中的回调返回。
            unsafe {
                let _ = FwpmNetEventUnsubscribe0(self.engine.0, self.sub_handle);
            }
            self.sub_handle = ptr::null_mut();
        }
        if !self.ctx_raw.is_null() {
            // SAFETY: 反订阅已完成，不会再有回调访问该上下文指针，可安全回收 Arc 引用。
            unsafe {
                drop(Arc::from_raw(self.ctx_raw));
            }
            self.ctx_raw = ptr::null();
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn parse_guid(raw: &str) -> Result<GUID, String> {
    let u = Uuid::parse_str(raw).map_err(|e| format!("无效 GUID {raw}: {e}"))?;
    Ok(GUID::from_u128(u.as_u128()))
}

fn layer_guid(layer: WfpLayer) -> GUID {
    match layer {
        WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        WfpLayer::OutboundTransportV4 => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        WfpLayer::OutboundTransportV6 => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    }
}

struct EngineGuard(HANDLE);

impl EngineGuard {
    fn open() -> Result<Self, String> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: Standard Win32 FwpmEngineOpen0 call using WinNT local auth.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                ptr::null(),
                &mut handle,
            )
        };
        if rc != ERROR_SUCCESS || handle.is_null() {
            return Err(format!("FwpmEngineOpen0 失败 (code 0x{rc:08x})"));
        }
        Ok(Self(handle))
    }
}

impl Drop for EngineGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Valid engine handle opened by FwpmEngineOpen0.
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }
}

/// NetGuard 在 Windows 上挂载过滤规则的全部合法 WFP 层，按层逐一枚举可彻底清理 Persistent + BootTime 规则。
const NETGUARD_WFP_LAYERS: [GUID; 5] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
];

fn fwp_err_label(code: u32) -> &'static str {
    match code {
        0x8032_0002 => "FWP_E_CONDITION_NOT_FOUND",
        0x8032_0004 => "FWP_E_LAYER_NOT_FOUND",
        0x8032_0005 => "FWP_E_PROVIDER_NOT_FOUND",
        0x8032_0007 => "FWP_E_SUBLAYER_NOT_FOUND",
        0x8032_0009 => "FWP_E_ALREADY_EXISTS",
        0x8032_000A => "FWP_E_IN_USE",
        0x8032_001E => "FWP_E_INVALID_FLAGS",
        0x8032_0025 => "FWP_E_INVALID_WEIGHT",
        0x8032_0026 => "FWP_E_MATCH_TYPE_MISMATCH",
        0x8032_002C => "FWP_E_WRONG_SESSION",
        _ => "FWP_E_UNKNOWN",
    }
}

fn format_wfp_err(op: &str, code: u32) -> String {
    format!("{op} 失败 (0x{code:08x} {})", fwp_err_label(code))
}

/// 将规则逻辑权重 (0..=15) 映射为 WFP 显式 `FWP_UINT64` 权重，兼顾 Persistent 与 BootTime 过滤器兼容性。
fn filter_weight_u64(weight: u8) -> u64 {
    u64::from(weight.min(15)) + 1
}

unsafe fn delete_filters_for_provider(
    engine: HANDLE,
    provider_guid: &mut GUID,
) -> Result<(), String> {
    for layer in NETGUARD_WFP_LAYERS {
        let mut tmpl: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
        tmpl.providerKey = provider_guid as *mut GUID;
        tmpl.layerKey = layer;
        tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        tmpl.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
        tmpl.actionMask = 0xFFFF_FFFF;

        let mut enum_handle: HANDLE = ptr::null_mut();
        let rc = FwpmFilterCreateEnumHandle0(engine, &tmpl, &mut enum_handle);
        if rc != ERROR_SUCCESS {
            return Err(format_wfp_err("FwpmFilterCreateEnumHandle0", rc));
        }

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
            let mut count: u32 = 0;
            let enum_rc = FwpmFilterEnum0(engine, enum_handle, 512, &mut entries, &mut count);
            if enum_rc != ERROR_SUCCESS {
                let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
                return Err(format_wfp_err("FwpmFilterEnum0", enum_rc));
            }
            if count == 0 || entries.is_null() {
                if !entries.is_null() {
                    let mut raw_ptr = entries.cast::<c_void>();
                    FwpmFreeMemory0(&mut raw_ptr);
                }
                break;
            }
            let slice = std::slice::from_raw_parts(entries, count as usize);
            for &flt in slice {
                if !flt.is_null() {
                    let _ = FwpmFilterDeleteById0(engine, (*flt).filterId);
                }
            }
            let mut raw_ptr = entries.cast::<c_void>();
            FwpmFreeMemory0(&mut raw_ptr);
        }
        let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    }
    Ok(())
}

unsafe fn add_single_filter(
    engine: HANDLE,
    provider_guid: &mut GUID,
    sublayer_guid: &GUID,
    rule: &WfpFilterRule,
    tun_luid: Option<u64>,
) -> Result<Option<u64>, String> {
    let mut name_w = to_wide(&rule.name);
    let mut desc_w = to_wide(&rule.description);

    // 在整个 FwpmFilterAdd0 调用期间保持条件指向的堆内存有效。
    let mut v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
    let mut v6_addrs: Vec<Box<FWP_BYTE_ARRAY16>> = Vec::new();
    let mut ranges: Vec<Box<FWP_RANGE0>> = Vec::new();
    let mut u64_vals: Vec<Box<u64>> = Vec::new();
    let mut app_blobs: Vec<*mut FWP_BYTE_BLOB> = Vec::new();
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();

    if let Some(ip) = rule.remote_ip {
        match ip {
            IpAddr::V4(v4) => {
                let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
                val.r#type = FWP_UINT32;
                val.Anonymous = FWP_CONDITION_VALUE0_0 {
                    uint32: u32::from(v4),
                };
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: val,
                });
            }
            IpAddr::V6(v6) => {
                v6_addrs.push(Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: v6.octets(),
                }));
                let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
                val.r#type = FWP_BYTE_ARRAY16_TYPE;
                val.Anonymous = FWP_CONDITION_VALUE0_0 {
                    byteArray16: v6_addrs.last_mut().unwrap().as_mut(),
                };
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: val,
                });
            }
        }
    }

    if let Some(cidr) = rule.remote_cidr {
        v4_masks.push(Box::new(FWP_V4_ADDR_AND_MASK {
            addr: u32::from(cidr.network()),
            mask: u32::from(cidr.netmask()),
        }));
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_V4_ADDR_MASK;
        val.Anonymous = FWP_CONDITION_VALUE0_0 {
            v4AddrMask: v4_masks.last_mut().unwrap().as_mut(),
        };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
    }

    if let Some(port) = rule.remote_port {
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_UINT16;
        val.Anonymous = FWP_CONDITION_VALUE0_0 { uint16: port };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
    }

    if let Some((start, end)) = rule.remote_port_range {
        let mut low: FWP_VALUE0 = std::mem::zeroed();
        low.r#type = FWP_UINT16;
        low.Anonymous = FWP_VALUE0_0 { uint16: start };
        let mut high: FWP_VALUE0 = std::mem::zeroed();
        high.r#type = FWP_UINT16;
        high.Anonymous = FWP_VALUE0_0 { uint16: end };
        ranges.push(Box::new(FWP_RANGE0 {
            valueLow: low,
            valueHigh: high,
        }));
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_RANGE_TYPE;
        val.Anonymous = FWP_CONDITION_VALUE0_0 {
            rangeValue: ranges.last_mut().unwrap().as_mut(),
        };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: FWP_MATCH_RANGE,
            conditionValue: val,
        });
    }

    if let Some(lport) = rule.local_port {
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_UINT16;
        val.Anonymous = FWP_CONDITION_VALUE0_0 { uint16: lport };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
    }

    if let Some((start, end)) = rule.local_port_range {
        let mut low: FWP_VALUE0 = std::mem::zeroed();
        low.r#type = FWP_UINT16;
        low.Anonymous = FWP_VALUE0_0 { uint16: start };
        let mut high: FWP_VALUE0 = std::mem::zeroed();
        high.r#type = FWP_UINT16;
        high.Anonymous = FWP_VALUE0_0 { uint16: end };
        ranges.push(Box::new(FWP_RANGE0 {
            valueLow: low,
            valueHigh: high,
        }));
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_RANGE_TYPE;
        val.Anonymous = FWP_CONDITION_VALUE0_0 {
            rangeValue: ranges.last_mut().unwrap().as_mut(),
        };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
            matchType: FWP_MATCH_RANGE,
            conditionValue: val,
        });
    }

    if let Some(proto) = rule.proto {
        let proto_num: u8 = match proto {
            TransportProto::Tcp => 6,
            TransportProto::Udp => 17,
        };
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_UINT8;
        val.Anonymous = FWP_CONDITION_VALUE0_0 { uint8: proto_num };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
    }

    if let Some(ref app_path) = rule.match_app_path {
        let normalized_path = app_path.strip_prefix(r"\\?\").unwrap_or(app_path);
        if !std::path::Path::new(normalized_path).is_file() {
            // Fail-Closed：在精确代理核心二进制路径存在前，严禁降级安装无 AppID 条件的放行规则。
            return Ok(None);
        }
        let app_w = to_wide(normalized_path);
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        let rc = FwpmGetAppIdFromFileName0(app_w.as_ptr(), &mut blob);
        if rc != ERROR_SUCCESS || blob.is_null() {
            return Err(format_wfp_err(
                &format!("FwpmGetAppIdFromFileName0 ({normalized_path})"),
                rc,
            ));
        }
        app_blobs.push(blob);
        let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
        val.r#type = FWP_BYTE_BLOB_TYPE;
        val.Anonymous = FWP_CONDITION_VALUE0_0 { byteBlob: blob };
        conds.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
    }

    // BootTime 规则在开机早期生效，此时动态 Wintun 适配器尚未创建，仅对运行时 Persistent 规则附加 LUID 豁免。
    if rule.only_non_tun_interfaces && !rule.boottime {
        if let Some(luid) = tun_luid {
            u64_vals.push(Box::new(luid));
            let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
            val.r#type = FWP_UINT64;
            val.Anonymous = FWP_CONDITION_VALUE0_0 {
                uint64: u64_vals.last_mut().unwrap().as_mut(),
            };
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_NOT_EQUAL,
                conditionValue: val,
            });
        }
    }

    let mut weight_u64 = filter_weight_u64(rule.weight);
    let mut filter: FWPM_FILTER0 = std::mem::zeroed();
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name_w.as_mut_ptr(),
        description: desc_w.as_mut_ptr(),
    };
    filter.flags = if rule.boottime {
        FWPM_FILTER_FLAG_BOOTTIME
    } else if rule.persistent {
        FWPM_FILTER_FLAG_PERSISTENT
    } else {
        0
    };
    filter.providerKey = provider_guid as *mut GUID;
    filter.layerKey = layer_guid(rule.layer);
    filter.subLayerKey = *sublayer_guid;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut weight_u64,
        },
    };
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        ptr::null_mut()
    } else {
        conds.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: match rule.action {
            WfpAction::Permit => FWP_ACTION_PERMIT,
            WfpAction::Block => FWP_ACTION_BLOCK,
        },
        Anonymous: FWPM_ACTION0_0 {
            filterType: std::mem::zeroed(),
        },
    };
    filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };

    let mut filter_id: u64 = 0;
    let rc = FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id);

    for blob in app_blobs {
        let mut raw = blob.cast::<c_void>();
        FwpmFreeMemory0(&mut raw);
    }

    if rc != ERROR_SUCCESS {
        return Err(format_wfp_err(
            &format!("FwpmFilterAdd0 ({})", rule.name),
            rc,
        ));
    }
    Ok(Some(filter_id))
}

/// 当 `ng0` Wintun 适配器已就绪时，在 `AleAuthConnectV4` 层以最高权重显式放行路由进入 `ng0` 的本地 TCP/UDP 流量
/// （含绕过 NRPT 的 Chromium 浏览器内置异步 DNS 查询与截胡过来的外部虚拟网卡 DNS 查询）。
unsafe fn add_tun_permit_filter(
    engine: HANDLE,
    provider_guid: &mut GUID,
    sublayer_guid: &GUID,
    luid: u64,
) -> Result<u64, String> {
    let mut name_w = to_wide("ng_permit_tun_iface_v4");
    let mut desc_w = to_wide("Explicitly permit all local IPv4 traffic routed into ng0 tunnel");
    let mut luid_box = Box::new(luid);
    let mut val: FWP_CONDITION_VALUE0 = std::mem::zeroed();
    val.r#type = FWP_UINT64;
    val.Anonymous = FWP_CONDITION_VALUE0_0 {
        uint64: luid_box.as_mut(),
    };
    let mut cond = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: val,
    };

    let mut weight_u64 = filter_weight_u64(15);
    let mut filter: FWPM_FILTER0 = std::mem::zeroed();
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name_w.as_mut_ptr(),
        description: desc_w.as_mut_ptr(),
    };
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.providerKey = provider_guid as *mut GUID;
    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    filter.subLayerKey = *sublayer_guid;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut weight_u64,
        },
    };
    filter.numFilterConditions = 1;
    filter.filterCondition = &mut cond;
    filter.action = FWPM_ACTION0 {
        r#type: FWP_ACTION_PERMIT,
        Anonymous: FWPM_ACTION0_0 {
            filterType: std::mem::zeroed(),
        },
    };
    filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };

    let mut filter_id: u64 = 0;
    let rc = FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id);
    if rc != ERROR_SUCCESS {
        return Err(format_wfp_err(
            "FwpmFilterAdd0 (ng_permit_tun_iface_v4)",
            rc,
        ));
    }
    Ok(filter_id)
}

/// 检查本机 SCM 注册表中是否已注册 `NetGuardService`（便携版直接运行 `serve` 时可能未注册服务）。
fn is_netguard_service_registered() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };
    let subkey = to_wide(r"SYSTEM\CurrentControlSet\Services\NetGuardService");
    let mut hkey: HKEY = ptr::null_mut();
    unsafe {
        let rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey);
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            let _ = RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

/// 在单个 WFP 原子事务内替换 NetGuard 的 Provider、Sublayer 与全部过滤规则，
/// 并返回内核分配的规则 ID 分类索引供事件订阅计数器使用。
pub fn apply_wfp_plan(
    plan: &WfpTransactionPlan,
    tun_luid: Option<u64>,
) -> Result<WfpAppliedFilters, String> {
    let engine = EngineGuard::open()?;
    let mut provider_guid = parse_guid(&plan.provider_guid)?;
    let sublayer_guid = parse_guid(&plan.sublayer_guid)?;
    let has_service = is_netguard_service_registered();

    // SAFETY: 所有指针生命周期均覆盖至 FwpmTransactionCommit0/Abort0 完成。
    unsafe {
        let rc = FwpmTransactionBegin0(engine.0, 0);
        if rc != ERROR_SUCCESS {
            return Err(format!("FwpmTransactionBegin0 失败 (0x{rc:08x})"));
        }

        let res: Result<WfpAppliedFilters, String> = (|| {
            let mut prov_name = to_wide("NetGuard Isolation Provider");
            let mut prov_desc = to_wide("NetGuard kernel Fail-Closed WFP provider");
            let mut svc_name = to_wide("NetGuardService");
            let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
            provider.providerKey = provider_guid;
            provider.displayData = FWPM_DISPLAY_DATA0 {
                name: prov_name.as_mut_ptr(),
                description: prov_desc.as_mut_ptr(),
            };
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            provider.serviceName = if has_service {
                svc_name.as_mut_ptr()
            } else {
                ptr::null_mut()
            };
            let p_rc = FwpmProviderAdd0(engine.0, &provider, ptr::null_mut());
            if p_rc != ERROR_SUCCESS && p_rc != FWP_E_ALREADY_EXISTS as u32 {
                return Err(format!("FwpmProviderAdd0 失败 (0x{p_rc:08x})"));
            }

            let mut sub_name = to_wide("NetGuard Isolation Sublayer");
            let mut sub_desc = to_wide("NetGuard high-weight Fail-Closed sublayer");
            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = sublayer_guid;
            sublayer.displayData = FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: sub_desc.as_mut_ptr(),
            };
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sublayer.providerKey = &mut provider_guid;
            sublayer.weight = plan.sublayer_weight;
            let s_rc = FwpmSubLayerAdd0(engine.0, &sublayer, ptr::null_mut());
            if s_rc != ERROR_SUCCESS && s_rc != FWP_E_ALREADY_EXISTS as u32 {
                return Err(format!("FwpmSubLayerAdd0 失败 (0x{s_rc:08x})"));
            }

            // 在写入新规则集前原子清除 NetGuard 先前安装的旧规则。
            delete_filters_for_provider(engine.0, &mut provider_guid)?;

            let mut applied = WfpAppliedFilters::default();
            if let Some(luid) = tun_luid {
                let _ = add_tun_permit_filter(engine.0, &mut provider_guid, &sublayer_guid, luid)?;
            }
            for rule in &plan.filters {
                if let Some(fid) =
                    add_single_filter(engine.0, &mut provider_guid, &sublayer_guid, rule, tun_luid)?
                {
                    if fid != 0 {
                        match rule.action {
                            WfpAction::Block => {
                                applied.block_filter_ids.insert(fid);
                            }
                            WfpAction::Permit => {
                                if rule.name.starts_with("ng_permit_dialer_") {
                                    applied.dialer_filter_ids.insert(fid);
                                } else if rule.name.starts_with("ng_lan_") {
                                    applied.lan_reply_filter_ids.insert(fid);
                                }
                            }
                        }
                    }
                }
            }
            Ok(applied)
        })();

        match res {
            Ok(applied) => {
                let c_rc = FwpmTransactionCommit0(engine.0);
                if c_rc != ERROR_SUCCESS {
                    let _ = FwpmTransactionAbort0(engine.0);
                    return Err(format!("FwpmTransactionCommit0 失败 (0x{c_rc:08x})"));
                }
                Ok(applied)
            }
            Err(err) => {
                let _ = FwpmTransactionAbort0(engine.0);
                Err(err)
            }
        }
    }
}

/// Atomically uninstall all NetGuard WFP filters, sublayer, and provider.
pub fn remove_wfp_rules(provider_guid_str: &str, sublayer_guid_str: &str) -> Result<(), String> {
    let engine = EngineGuard::open()?;
    let mut provider_guid = parse_guid(provider_guid_str)?;
    let sublayer_guid = parse_guid(sublayer_guid_str)?;

    unsafe {
        let rc = FwpmTransactionBegin0(engine.0, 0);
        if rc != ERROR_SUCCESS {
            return Err(format!("FwpmTransactionBegin0 失败 (0x{rc:08x})"));
        }
        let _ = delete_filters_for_provider(engine.0, &mut provider_guid);
        let s_rc = FwpmSubLayerDeleteByKey0(engine.0, &sublayer_guid);
        if s_rc != ERROR_SUCCESS && s_rc != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            let _ = FwpmTransactionAbort0(engine.0);
            return Err(format!("FwpmSubLayerDeleteByKey0 失败 (0x{s_rc:08x})"));
        }
        let p_rc = FwpmProviderDeleteByKey0(engine.0, &provider_guid);
        if p_rc != ERROR_SUCCESS && p_rc != FWP_E_PROVIDER_NOT_FOUND as u32 {
            let _ = FwpmTransactionAbort0(engine.0);
            return Err(format!("FwpmProviderDeleteByKey0 失败 (0x{p_rc:08x})"));
        }
        let c_rc = FwpmTransactionCommit0(engine.0);
        if c_rc != ERROR_SUCCESS {
            let _ = FwpmTransactionAbort0(engine.0);
            return Err(format!("FwpmTransactionCommit0 失败 (0x{c_rc:08x})"));
        }
    }
    Ok(())
}

/// WFP `FWPM_FILTER_FLAG_DISABLED` 标志位（Windows SDK 定义为 `0x0000_0010`）。
const WFP_FILTER_DISABLED_MASK: u32 = 0x0000_0010;

/// 纯逻辑健康判定函数（支持离线单元测试注入各种篡改场景）：
/// 要求子层存在，且在 `ALE_AUTH_CONNECT_V4`（及需要阻断 IPv6 时的 `ALE_AUTH_CONNECT_V6`）中必须存在处于启用态的持久 `BLOCK` 兜底规则。
pub fn evaluate_wfp_health(
    sublayer_exists: bool,
    enabled_v4_persistent_blocks: usize,
    enabled_v6_persistent_blocks: usize,
    require_ipv6_block: bool,
) -> bool {
    if !sublayer_exists || enabled_v4_persistent_blocks == 0 {
        return false;
    }
    if require_ipv6_block && enabled_v6_persistent_blocks == 0 {
        return false;
    }
    true
}

unsafe fn count_enabled_persistent_block_filters(
    engine: HANDLE,
    provider_guid: &mut GUID,
    sublayer_guid: &GUID,
    layer: GUID,
) -> Result<usize, String> {
    let mut tmpl: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
    tmpl.providerKey = provider_guid as *mut GUID;
    tmpl.layerKey = layer;
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
    tmpl.actionMask = 0xFFFF_FFFF;

    let mut enum_handle: HANDLE = ptr::null_mut();
    let rc = FwpmFilterCreateEnumHandle0(engine, &tmpl, &mut enum_handle);
    if rc != ERROR_SUCCESS {
        return Err(format_wfp_err("FwpmFilterCreateEnumHandle0", rc));
    }

    let mut enabled_blocks = 0usize;
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
        let mut count: u32 = 0;
        let enum_rc = FwpmFilterEnum0(engine, enum_handle, 256, &mut entries, &mut count);
        if enum_rc != ERROR_SUCCESS {
            let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
            return Err(format_wfp_err("FwpmFilterEnum0", enum_rc));
        }
        if count == 0 || entries.is_null() {
            if !entries.is_null() {
                let mut raw_ptr = entries.cast::<c_void>();
                FwpmFreeMemory0(&mut raw_ptr);
            }
            break;
        }
        let slice = std::slice::from_raw_parts(entries, count as usize);
        for &flt_ptr in slice {
            if !flt_ptr.is_null() {
                let flt = &*flt_ptr;
                let in_sublayer = flt.subLayerKey.data1 == sublayer_guid.data1
                    && flt.subLayerKey.data2 == sublayer_guid.data2
                    && flt.subLayerKey.data3 == sublayer_guid.data3
                    && flt.subLayerKey.data4 == sublayer_guid.data4;
                let is_block = flt.action.r#type == FWP_ACTION_BLOCK;
                let is_persistent = (flt.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
                let is_disabled = (flt.flags & WFP_FILTER_DISABLED_MASK) != 0;
                if in_sublayer && is_block && is_persistent && !is_disabled {
                    enabled_blocks += 1;
                }
            }
        }
        let mut raw_ptr = entries.cast::<c_void>();
        FwpmFreeMemory0(&mut raw_ptr);
    }
    let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    Ok(enabled_blocks)
}

/// Watchdog deep health probe: verifies BOTH NetGuard's WFP sublayer AND its active persistent BLOCK rules!
pub fn verify_wfp_rules_healthy(
    provider_guid_str: &str,
    sublayer_guid_str: &str,
    require_ipv6_block: bool,
) -> Result<bool, String> {
    let engine = EngineGuard::open()?;
    let mut provider_guid = parse_guid(provider_guid_str)?;
    let sublayer_guid = parse_guid(sublayer_guid_str)?;
    let mut out: *mut FWPM_SUBLAYER0 = ptr::null_mut();
    let sublayer_exists = unsafe {
        let rc = FwpmSubLayerGetByKey0(engine.0, &sublayer_guid, &mut out);
        if rc == ERROR_SUCCESS && !out.is_null() {
            let mut raw = out.cast::<c_void>();
            FwpmFreeMemory0(&mut raw);
            true
        } else {
            false
        }
    };
    if !sublayer_exists {
        return Ok(false);
    }
    let v4_blocks = unsafe {
        count_enabled_persistent_block_filters(
            engine.0,
            &mut provider_guid,
            &sublayer_guid,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        )?
    };
    let v6_blocks = if require_ipv6_block {
        unsafe {
            count_enabled_persistent_block_filters(
                engine.0,
                &mut provider_guid,
                &sublayer_guid,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            )?
        }
    } else {
        0
    };
    Ok(evaluate_wfp_health(
        sublayer_exists,
        v4_blocks,
        v6_blocks,
        require_ipv6_block,
    ))
}

/// Watchdog probe: checks whether NetGuard's WFP sublayer and catch-all block filters are active in BFE.
pub fn is_wfp_sublayer_active(sublayer_guid_str: &str) -> Result<bool, String> {
    verify_wfp_rules_healthy(
        crate::wfp_plan::NETGUARD_WFP_PROVIDER_GUID,
        sublayer_guid_str,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_state_only_counts_non_loopback_netguard_block_filters() {
        let state = WfpCounterState::new();
        let mut applied = WfpAppliedFilters::default();
        applied.block_filter_ids.insert(1001);
        applied.block_filter_ids.insert(1002);
        applied.dialer_filter_ids.insert(2001);
        applied.lan_reply_filter_ids.insert(3001);
        state.update_filters(applied);

        // 命中 NetGuard 规则的非回环丢包与放行应准确归类计数
        state.record_classify_drop(1001, false);
        state.record_classify_drop(1002, false);
        state.record_classify_allow(2001, false);
        state.record_classify_allow(3001, false);
        // 回环流量与第三方规则 ID 必须忽略
        state.record_classify_drop(1001, true);
        state.record_classify_drop(9999, false);
        state.record_classify_drop(0, false);
        state.record_classify_allow(2001, true);
        state.record_classify_allow(8888, false);

        let snap = state.snapshot();
        assert_eq!(snap.dropped_outbound_packets, 2);
        assert_eq!(snap.dropped_forward_packets, 0);
        assert_eq!(snap.allowed_dialer_packets, 1);
        assert_eq!(snap.allowed_lan_reply_packets, 1);

        state.reset();
        assert_eq!(state.snapshot().dropped_outbound_packets, 0);
        // 重置后原有规则 ID 不再计数
        state.record_classify_drop(1001, false);
        assert_eq!(state.snapshot().dropped_outbound_packets, 0);
    }

    #[test]
    fn explicit_u64_weights_preserve_strict_ordering_and_error_labels() {
        assert!(filter_weight_u64(15) > filter_weight_u64(14));
        assert!(filter_weight_u64(13) > filter_weight_u64(8));
        assert!(filter_weight_u64(8) > filter_weight_u64(1));
        assert_eq!(filter_weight_u64(255), filter_weight_u64(15));
        assert_eq!(fwp_err_label(0x8032_0004), "FWP_E_LAYER_NOT_FOUND");
        assert_eq!(fwp_err_label(0x8032_0025), "FWP_E_INVALID_WEIGHT");
    }

    #[test]
    fn watchdog_health_detects_missing_or_disabled_block_filters_even_when_sublayer_exists() {
        // 子层存在但关键 IPv4 阻断规则被删除或禁用 -> 必须判定为不健康 (false)
        assert!(!evaluate_wfp_health(true, 0, 1, true));
        // 子层存在、IPv4 阻断存在，但策略要求 IPv6 阻断而 IPv6 阻断被删除/禁用 -> 必须判定为不健康 (false)
        assert!(!evaluate_wfp_health(true, 1, 0, true));
        // 子层本身被删除 -> 判定为不健康 (false)
        assert!(!evaluate_wfp_health(false, 2, 1, true));
        // 子层与必需的启用态阻断规则均完整 -> 判定为健康 (true)
        assert!(evaluate_wfp_health(true, 2, 1, true));
        assert!(evaluate_wfp_health(true, 1, 0, false));
    }
}
