# Changelog

All notable changes to **NetGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-07

### Added
- **Three-Plane Fail-Closed Architecture**: Decoupled kernel firewall plane, pure-Rust `smoltcp` TUN/DNS capture plane (`guard-tun`), and sandboxed external proxy engine plane (`guard-drivers`).
- **Cross-Platform Kernel Enforcement**:
  - **Windows**: `NetGuardService` with atomic WFP transactions (`0xFFFF` sublayer, `BootTime` + `Persistent` filters, `AppID` & `SID` verification), Wintun `ng0` LUID binding, `/2` longest-prefix routing, NRPT + port `53/853` (DNS/DoT/DoQ) lockdown, and Win32 Job Object sandboxing.
  - **Linux**: Dedicated `nftables` table, `ip rule` policy routing, multi-backend DNS management, and anti-tamper watchdog.
  - **macOS**: `LaunchDaemon` with reference-counted private `pf` anchor, `/32` host routing, and `SCDynamicStore` DNS reconciliation.
- **Multi-Engine & Multi-Hop Support**: Native configuration compilers for `Mihomo` (including `NativeTun`), `Xray-core`, `V2Ray`, `sing-box`, and custom binaries, with 2–3 hop residential ISP chain entry-only firewall whitelisting.
- **Zero-Downtime Hot Swap**: In-memory controller reload for `Mihomo` and two-phase atomic firewall rotation (`old ∪ new` -> live probe -> commit/rollback) across engines.
- **Zero-Leak External Proxy Handover**: Automatic discovery of active local proxy clients (Clash Verge Rev, FlClash, Mihomo Party, v2rayN, Nekoray) with gapless firewall-first takeover.
- **100-Point Purity Diagnostics & Anti-Correlation Suite**: 6-dimension composite scoring, 3-exit split-leak detection, single-trip RTT extraction, and non-invasive timezone/locale-aligned browser & terminal launcher.
- **Desktop UX & Security Hardening**: System tray background persistence, real-time 3-column SVG Sankey connection visualizer with instant TCP RST termination, user-bound DPAPI encrypted vault, strict CSP, and standalone `netguard-ctl disable --emergency` recovery CLI.
