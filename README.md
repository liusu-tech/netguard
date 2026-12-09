<div align="center">

# NetGuard

**Cross-Platform Multi-Engine Fail-Closed Network Isolation Platform**

Built with **Rust** & **Tauri 2** · Kernel-Level Zero-Leak Enforcement · Pluggable Proxy Sandbox

[**English**](./README.md) | [**简体中文**](./README.zh-CN.md)

[![CI](https://github.com/liusu-tech/netguard/actions/workflows/ci.yml/badge.svg)](https://github.com/liusu-tech/netguard/actions/workflows/ci.yml)
[![Windows Release](https://github.com/liusu-tech/netguard/actions/workflows/release-windows.yml/badge.svg)](https://github.com/liusu-tech/netguard/actions/workflows/release-windows.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./LICENSE)
[![Rust: 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](./Cargo.toml)
[![Tauri: 2.0](https://img.shields.io/badge/tauri-2.0-24C8DB.svg)](./src-tauri/tauri.conf.json)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#platform-capability-matrix)

</div>

---

## Overview

**NetGuard** is a cross-platform network isolation desktop client and privileged system daemon designed for high-assurance, zero-leak network environments. Unlike conventional system-proxy or split-TUN wrappers that fall back to direct broadband connections upon process crashes, DNS races, or adapter resets, NetGuard enforces **strict kernel-level Fail-Closed isolation** across **Windows**, **Linux**, and **macOS**.

It adopts a **Three-Plane Decoupled Architecture** separating kernel firewall enforcement, userspace TUN/DNS packet capture, and external unprivileged proxy engines (**Mihomo**, **Xray-core**, **V2Ray**, **sing-box**, or custom binaries).

---

## Download (Windows 10 / 11 x64)

Prebuilt release packages are available directly from [**GitHub Releases**](https://github.com/liusu-tech/netguard/releases/latest) or the [`release/`](./release) folder in this repository:

| Package | Description | Direct Download | SHA-256 |
| :--- | :--- | :---: | :--- |
| **Standard Installer** | NSIS setup (installs `NetGuardService` & desktop app) | [**NetGuard_0.1.0_x64-setup.exe**](https://github.com/liusu-tech/netguard/raw/main/release/NetGuard_0.1.0_x64-setup.exe) | `a6fb938707dff3007348ea4ca2950771881a309bb581804ab0027755587a4d91` |
| **Portable Archive** | Zero-install green package (extract & run `NetGuard.exe`) | [**NetGuard_0.1.0_windows-x64-portable.zip**](https://github.com/liusu-tech/netguard/raw/main/release/NetGuard_0.1.0_windows-x64-portable.zip) | `996ff83cca7864a36c15a50786303514e299e6527d563e37606221a781159cbd` |

---

## Key Features

- **Kernel-Level Fail-Closed Isolation**
  - **Windows**: `NetGuardService` + Windows Filtering Platform (**WFP** atomic transactions with `0xFFFF` high-weight sublayer, `BootTime` + `Persistent` filter handoff, strict `AppID` & `SID` dual verification, `/2` priority routing, NRPT DNS lockdown, and Win32 Job Object sandboxing).
  - **Linux**: Dedicated `nftables` table + `ip rule` policy routing + `rtnetlink` interface monitoring + multi-backend DNS lockdown (`systemd-resolved` / `NetworkManager` / `/etc/resolv.conf`) + anti-tamper watchdog.
  - **macOS**: `LaunchDaemon` + private `pf` anchor with reference-counted tokens + `/32` host routing + `SCDynamicStore` DNS reconciliation.
- **Engine-Agnostic Zero-Privilege Sandbox**
  - Built-in pure-Rust `guard-tun` (`smoltcp` userspace TCP/IP -> authenticated local SOCKS5) and `guard-dns` (DoH-over-SOCKS5) enable `Xray`, `V2Ray`, `Mihomo`, `sing-box`, or custom proxy binaries to achieve full-machine & container-grade isolation without granting root/administrator privileges to third-party proxy cores.
  - Optional high-throughput `NativeTun` mode for `Mihomo` (Google gVisor stack + Fake-IP DNS) bound directly to kernel WFP adapter `LUID` rules.
- **Multi-Hop Residential Chain Security**
  - First-class support for 2–3 hop chained residential ISP proxies. The physical kernel firewall strictly whitelists **only the entry hop `IP:Port`**, guaranteeing that landing hops are never directly dialed from the physical NIC.
- **Zero-Downtime Atomic Hot Swap**
  - Switch proxy nodes or swap underlying proxy engines (`Mihomo <-> Xray`) while remaining strictly isolated. Uses a two-phase kernel firewall transaction (`old ∪ new` expansion -> live connectivity probe -> shrink commit or automatic rollback) with **0 ms exposure of local broadband IP**.
- **WAL Transactional State Machine & Emergency Recovery**
  - Crash-safe Write-Ahead Log (`prepare -> arm -> activate -> rotate -> begin_disable -> finish_disable`) with redacted persistence and strict private DACLs. Includes a standalone offline recovery CLI (`netguard-ctl disable --emergency`).
- **Zero-Leak External Proxy Handover**
  - Automatically discovers running local proxy clients (Clash Verge Rev, FlClash, Mihomo Party, v2rayN, Nekoray) and performs gapless takeover by locking the kernel firewall *before* suspending external TUN adapters.
- **100-Point Purity Diagnostics & Anti-Correlation Launcher**
  - Built-in 6-dimension environment scoring: 3-exit split-routing convergence check, IP purity & 5-flag risk intel, IPv6/DNS/WebRTC/DoQ leak auditing, single-trip application RTT measurement, and a **non-invasive process-scoped browser/terminal launcher** that aligns timezone (`TZ`) and locale (`--lang`) to the exit IP without altering the host OS clock.

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["Desktop Control Plane (Tauri 2 + React 19, Unprivileged)"]
        WebView["Strict-CSP React UI"]
        Vault["Rust Host Vault (OS DPAPI Encrypted Credentials)"]
        Probe["Diagnostics & Anti-Correlation Launcher"]
    end

    subgraph IPC["Privilege Boundary (Dual SDDL Named Pipes / Unix Socket)"]
        ReadPipe["Read-Only Status Channel"]
        AdminPipe["Admin Mutation Channel (UAC / Polkit)"]
    end

    subgraph Daemon["Privileged Isolation Daemon (netguardd)"]
        FSM["WAL Transactional State Machine & 2s Watchdog"]
        FW["Kernel Firewall Plane (WFP / nftables / PF Fail-Closed)"]
        TUN["Unified Capture Plane (Wintun ng0 + smoltcp / NativeTun)"]
    end

    subgraph Core["Pluggable Proxy Engine Plane (Sandboxed External Process)"]
        Engines["Mihomo / Xray-core / V2Ray / sing-box / Custom Binary"]
    end

    WebView <-->|"Redacted Summaries Only"| Vault
    Vault <--> ReadPipe
    Vault <--> AdminPipe
    ReadPipe <--> FSM
    AdminPipe <--> FSM
    FSM --> FW
    FSM --> TUN
    TUN <-->|"Loopback Authenticated SOCKS5"| Engines
    Engines -->|"Whitelisted Entry Hop (/32)"| Internet["Encrypted Upstream"]
```

---

## Platform Capability Matrix

| Capability | Windows 10 / 11 (x64) | Linux (x86_64 / aarch64) | macOS (Track A) |
| :--- | :---: | :---: | :---: |
| Kernel Fail-Closed Outbound Block | **Verified** (WFP `0xFFFF` Sublayer) | **Verified** (`nftables`) | **Verified** (`pf` Private Anchor) |
| Crash & Boot-Time Leak Protection | **Verified** (`BootTime` + `Persistent`) | **Verified** (`systemd` unit) | **Verified** (`LaunchDaemon`) |
| LAN & Remote Session (SSH / RDP) Guard | **Verified** (RFC1918 Scoped Allowlist) | **Verified** | **Verified** |
| Zero-Downtime Engine / Node Hot Swap | **Verified** (In-Memory & Two-Phase WFP) | **Verified** | **Verified** |
| Physical DNS / DoT / DoQ (`53/853`) Block | **Verified** (WFP + NRPT) | **Verified** | **Verified** |
| License-Clean External Core Sandboxing | **Verified** (Win32 Job Object) | **Verified** | **Verified** |

---

## Repository Structure

```text
netguard/
├── crates/
│   ├── guard-protocol/          # Strongly-typed IPC protocol, status snapshots & capability matrix
│   ├── guard-policy/            # Canonical Node IR, multi-format importers, dual-DoH & LAN guardrails
│   ├── guard-drivers/           # Engine config compilers (Mihomo / Xray / V2Ray / sing-box / Custom)
│   ├── guard-tun/               # Pure-Rust Wintun/TUN -> SOCKS5 stack (smoltcp) & DNS proxy
│   ├── guard-discovery/         # Local proxy client discovery & zero-leak TUN handover
│   ├── guard-engine/            # Platform-agnostic WAL state machine & fault-injection test suite
│   ├── guard-platform-windows/  # Windows WFP atomic engine, Wintun LUID binding, NRPT & route manager
│   ├── guard-platform-linux/    # Linux nftables, policy routing, multi-DNS & process supervisor
│   ├── guard-platform-macos/    # macOS PF private anchor, host routes & SCDynamicStore DNS
│   ├── guard-daemon/            # Privileged isolation daemon & Windows Service (netguardd)
│   ├── guard-cli/               # Standalone control & offline emergency recovery CLI (netguard-ctl)
│   └── guard-probe/             # Multi-exit convergence, IP purity & 100-point scoring engine
├── src/                         # React 19 + TypeScript + Tailwind CSS v4 + Zustand frontend
├── src-tauri/                   # Tauri 2 unprivileged desktop host, DPAPI vault & system tray
├── deploy/                      # Windows NSIS hooks, Linux systemd/polkit, macOS launchd templates
└── scripts/                     # Unified CI gate (check.mjs) & platform packaging scripts
```

---

## Getting Started

### Prerequisites

- **Rust**: `1.85+` (`stable` toolchain; MSVC target `x86_64-pc-windows-msvc` on Windows)
- **Node.js**: `20+` with `npm`
- **Windows Build Tools** (Windows only): Visual Studio 2022 Build Tools (Desktop development with C++ & Windows 10/11 SDK)

### Development & Verification

Run the full frontend and Rust quality gate (TypeScript typecheck, Vitest, Vite production build, `rustfmt`, strict `clippy -D warnings`, and workspace unit/integration tests):

```bash
npm ci
npm run check
```

Run the Tauri host crate checks and unit tests:

```bash
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

Start the frontend UI in browser mock mode (`http://localhost:1420/?mock`):

```bash
npm run dev
```

### Building Windows Release Packages (`.exe` Installer & Portable `.zip`)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

Outputs are staged into `release/`:
- `release/NetGuard_0.1.0_x64-setup.exe` — NSIS installer (registers `NetGuardService`)
- `release/NetGuard_0.1.0_windows-x64-portable.zip` — Zero-install portable archive

> **Proxy Core Setup**: To maintain strict license separation, third-party proxy binaries are **never** bundled in NetGuard installers. After launching NetGuard, navigate to **Proxies & Nodes -> Proxy Engine** and click **One-Click Download** (or place `mihomo.exe` / `xray.exe` into the controlled `engines/` directory).

### Building macOS Release Packages (`.dmg` & `.pkg`)

```bash
# Build native architecture bundle (Apple Silicon arm64 or Intel x64)
bash ./scripts/package-macos.sh

# Build Universal binary bundle (arm64 + x86_64)
bash ./scripts/package-macos.sh --universal
```

Outputs are staged into `release/`:
- `release/NetGuard_0.1.0_macos-<arch>.dmg` — Drag-and-drop disk image (prompts once via Touch ID / Admin on first launch to provision `LaunchDaemon`)
- `release/NetGuard_0.1.0_macos-<arch>.pkg` — System installer package (automatically registers `_netguard` sandbox account and `org.netguard.daemon`)

### Offline Emergency Network Recovery

If an unexpected power loss or manual service termination leaves the system in a Fail-Closed kernel block state, run the standalone CLI with Administrator/root privileges to atomically roll back all firewall filters, routes, and DNS policies:

```powershell
# Windows (Administrator PowerShell)
netguard-ctl.exe disable --emergency

# Linux / macOS
sudo netguard-ctl disable --emergency
```

---

## Security Design Invariants

1. **Zero Secret Exposure to WebView**: Proxy UUIDs, passwords, and bearer tokens reside exclusively in Rust memory and user-bound OS storage (Windows DPAPI); the frontend receives only redacted summaries, and clipboard/subscription imports are processed natively in Rust.
2. **Strict Content Security Policy**: `style-src 'self'` and `script-src 'self'` with zero inline styles or remote script execution.
3. **Fail-Closed AppID Verification**: Kernel firewall `PERMIT` rules for proxy dialers require verified binary path + cryptographic hash identity; resolution failures abort activation rather than degrading to open rules.
4. **Privilege Separation**: Read-only telemetry (`netguard-read`) and privileged mutations (`netguard-admin`) are isolated across distinct OS-enforced SDDL/permission channels.

See [SECURITY.md](./SECURITY.md) for full threat model details and vulnerability reporting guidelines.

---

## License

Licensed under either of:

- **MIT License** ([LICENSE](./LICENSE) or https://opensource.org/licenses/MIT)
- **Apache License, Version 2.0** (https://www.apache.org/licenses/LICENSE-2.0)

at your option.

Third-party proxy cores (`Mihomo`, `Xray-core`, `V2Ray`, `sing-box`) are not linked into or distributed with this repository and execute strictly as user-installed external processes under their respective upstream licenses.
