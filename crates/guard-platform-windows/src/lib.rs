//! Windows platform backend: WFP declarative transaction compiler (Persistent + BootTime,
//! dedicated high-weight Sublayer, AppID + Service SID dual match, SMHNR DNS block,
//! LAN RDP/SSH reply preservation, and per-endpoint `/32` host routes for engine-agnostic loop prevention),
//! plus native Win32 WFP execution, Wintun capture, and `WindowsPlatform` runtime.

#[cfg(target_os = "windows")]
pub mod nrpt_win32;
pub mod parse_net;
pub mod wfp_plan;
#[cfg(target_os = "windows")]
pub mod wfp_win32;
#[cfg(target_os = "windows")]
pub mod windows;

pub use wfp_plan::{
    compile_wfp_transaction, HostRouteEntry, WfpAction, WfpFilterRule, WfpLayer,
    WfpTransactionPlan, NETGUARD_PIPE_READ_SDDL, NETGUARD_PIPE_WRITE_SDDL,
    NETGUARD_WFP_PROVIDER_GUID, NETGUARD_WFP_SUBLAYER_GUID,
};
#[cfg(target_os = "windows")]
pub use windows::WindowsPlatform;
