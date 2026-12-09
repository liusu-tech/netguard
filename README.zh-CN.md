<div align="center">

# NetGuard

**跨平台多引擎严格网络隔离平台（Fail-Closed Network Isolation）**

基于 **Rust** 与 **Tauri 2** 构建 · 内核级零泄漏阻断 · 零特权可插拔代理引擎沙箱

[**English**](./README.md) | [**简体中文**](./README.zh-CN.md)

[![CI](https://github.com/liusu-tech/netguard/actions/workflows/ci.yml/badge.svg)](https://github.com/liusu-tech/netguard/actions/workflows/ci.yml)
[![Windows Release](https://github.com/liusu-tech/netguard/actions/workflows/release-windows.yml/badge.svg)](https://github.com/liusu-tech/netguard/actions/workflows/release-windows.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./LICENSE)
[![Rust: 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](./Cargo.toml)
[![Tauri: 2.0](https://img.shields.io/badge/tauri-2.0-24C8DB.svg)](./src-tauri/tauri.conf.json)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#跨平台内核能力矩阵)

</div>

---

## 项目简介

**NetGuard** 是一款面向高安全防关联与零泄漏网络场景设计的跨平台桌面客户端及特权守护进程（支持 **Windows**、**Linux**、**macOS**）。与传统系统代理或普通虚拟网卡客户端在进程崩溃、DNS 抢答、网卡闪断时自动退回本地真实宽带直连不同，NetGuard 在操作系统内核层实施严格的 **Fail-Closed（故障即阻断）** 策略。

项目采用 **三平面解耦架构**（内核级 Fail-Closed 防火墙平面 + 统一内建 TUN/DNS 接管平面 + 外置零特权代理引擎平面），原生兼容 **Mihomo**、**Xray-core**、**V2Ray**、**sing-box** 及任意自定义代理核心。

---

## 安装包下载（Windows 10 / 11 x64）

可直接从 [**GitHub Releases 发布页**](https://github.com/liusu-tech/netguard/releases/latest) 或本仓库 [`release/`](./release) 目录一键下载正式构建产物：

| 版本类型 | 说明 | 一键下载直链 | SHA-256 校验值 |
| :--- | :--- | :---: | :--- |
| **标准安装版（推荐）** | NSIS 安装包（自动注册 `NetGuardService` 系统服务） | [**NetGuard_0.1.0_x64-setup.exe**](https://github.com/liusu-tech/netguard/raw/main/release/NetGuard_0.1.0_x64-setup.exe) | `a6fb938707dff3007348ea4ca2950771881a309bb581804ab0027755587a4d91` |
| **免安装绿色便携版** | 解压后直接双击 `NetGuard.exe` 即可使用 | [**NetGuard_0.1.0_windows-x64-portable.zip**](https://github.com/liusu-tech/netguard/raw/main/release/NetGuard_0.1.0_windows-x64-portable.zip) | `996ff83cca7864a36c15a50786303514e299e6527d563e37606221a781159cbd` |

---

## 核心特性

- **三端原生内核级 Fail-Closed 隔离**
  - **Windows**：`NetGuardService` 系统服务 + **WFP（Windows Filtering Platform）** 原子事务（`0xFFFF` 最高权重子层、`BootTime` + `Persistent` 启动态与持久态无缝交接、`AppID & SID` 双重身份校验、`/2` 最长前缀压制路由、NRPT 全局 DNS 锁闭、Win32 Job Object 子进程沙箱）。
  - **Linux**：独立 `nftables` 表 + `ip rule` 策略路由 + `rtnetlink` 网卡动态监控 + 多 DNS 后端接管（`systemd-resolved` / `NetworkManager` / `/etc/resolv.conf`）+ 防篡改自愈看门狗。
  - **macOS**：`LaunchDaemon` + `pf` 私有 Anchor 引用计数管理 + `/32` 主机路由 + `SCDynamicStore` DNS 动态对齐。
- **引擎无关的零特权沙箱架构**
  - 内建纯 Rust `guard-tun`（基于 `smoltcp` 用户态协议栈 -> 本地随机鉴权 SOCKS5）与 `guard-dns`（DoH-over-SOCKS5），使 `Xray`、`V2Ray`、`Mihomo`、`sing-box` 或任意自定义二进制无需管理员/root 权限即可实现全机与容器级流量隔离。
  - 支持 `Mihomo` 原生高性能 `NativeTun` 模式（Google gVisor 协议栈 + 0ms Fake-IP DNS），并由内核 WFP 精确绑定 `ng0` 虚拟网卡 `LUID`。
- **多跳住宅 ISP 链式代理隔离**
  - 原生支持 2～3 跳链式住宅代理（中转入口 -> 落地住宅 ISP）。物理网卡内核防火墙**严格仅放行首跳入口 `IP:Port`**，彻底杜绝本机物理网卡直接向落地节点发包。
- **隔离态零断流 / 零泄漏热切（Hot Swap）**
  - 在已开启严格隔离期间，无需退回本地宽带即可直接无缝更换代理节点或跨引擎切换（如 `Mihomo <-> Xray`）。采用两阶段内核防火墙原子事务（先扩展 `旧节点 ∪ 新节点` -> 内存热重载/切换并自动测活 -> 提交收紧或自动回滚旧链路），**全程 0 毫秒暴露本地真实 IP**。
- **WAL 预写日志事务状态机与离线应急恢复**
  - 完整覆盖 `prepare -> arm -> activate -> rotate -> begin_disable -> finish_disable` 生命周期，状态脱敏落盘并施加严格私有 DACL，崩溃重启自动对账，同时提供独立离线恢复工具 `netguard-ctl disable --emergency`。
- **多代理软件无缝接管（零直连空窗）**
  - 自动发现运行中的本地代理客户端（Clash Verge Rev、FlClash、Mihomo Party、v2rayN、Nekoray），按「先锁定内核防火墙 -> 再接管虚拟网卡路由」顺序切换，免手动关闭原软件且零泄漏空窗。
- **100 分实时纯净度综合体检与免改系统防关联启动器**
  - 内置 6 维度实时环境评分：三路出口分流收敛检测、IP 纯净度与 5 项风控标记审计、IPv6 / DNS / DoQ(`UDP 853`) / WebRTC 泄漏检测、单次真实应用层 RTT 测量；并提供**不修改宿主机真实时钟与系统语言**的进程级防关联浏览器与终端一键启动器（自动对齐出口时区 `TZ` 与语言 `--lang`）。

---

## 系统架构

```mermaid
flowchart TB
    subgraph UI["桌面控制平面 (Tauri 2 + React 19，普通用户权限)"]
        WebView["严格 CSP 前端界面"]
        Vault["Rust 宿主凭据保险库 (DPAPI 加密存储)"]
        Probe["100 分纯净度体检与防关联启动器"]
    end

    subgraph IPC["特权隔离边界 (双 SDDL 命名管道 / Unix Socket)"]
        ReadPipe["只读状态监控通道"]
        AdminPipe["管理员变更通道 (UAC / Polkit)"]
    end

    subgraph Daemon["特权隔离守护进程 (netguardd)"]
        FSM["WAL 事务状态机与 2s 自愈看门狗"]
        FW["内核防火墙平面 (WFP / nftables / PF Fail-Closed)"]
        TUN["统一流量接管平面 (Wintun ng0 + smoltcp / NativeTun)"]
    end

    subgraph Core["可插拔代理引擎平面 (受控沙箱外部子进程)"]
        Engines["Mihomo / Xray-core / V2Ray / sing-box / 自定义核心"]
    end

    WebView <-->|"仅传递脱敏节点摘要"| Vault
    Vault <--> ReadPipe
    Vault <--> AdminPipe
    ReadPipe <--> FSM
    AdminPipe <--> FSM
    FSM --> FW
    FSM --> TUN
    TUN <-->|"本地环回随机鉴权 SOCKS5"| Engines
    Engines -->|"仅放行首跳入口 (/32)"| Internet["加密代理上行链路"]
```

---

## 跨平台内核能力矩阵

| 安全能力 | Windows 10 / 11 (x64) | Linux (x86_64 / aarch64) | macOS (Track A) |
| :--- | :---: | :---: | :---: |
| 内核级 Fail-Closed 出站强阻断 | **已验证** (WFP `0xFFFF` 高权子层) | **已验证** (`nftables`) | **已验证** (`pf` 私有 Anchor) |
| 崩溃与开机登录前（Boot-Time）防泄漏 | **已验证** (`BootTime` + `Persistent`) | **已验证** (`systemd` 服务) | **已验证** (`LaunchDaemon`) |
| 局域网与远程会话（SSH / RDP）防锁死护栏 | **已验证** (仅限 RFC1918 私网白名单) | **已验证** | **已验证** |
| 隔离态零断流节点 / 引擎热切换 | **已验证** (内存热重载 + 两阶段 WFP) | **已验证** | **已验证** |
| 物理网卡 DNS / DoT / DoQ (`53/853`) 封堵 | **已验证** (WFP + NRPT) | **已验证** | **已验证** |
| 许可证隔离的外部代理核心沙箱托管 | **已验证** (Win32 Job Object) | **已验证** | **已验证** |

---

## 目录结构

```text
netguard/
├── crates/
│   ├── guard-protocol/          # 强类型 IPC 协议、状态快照与跨平台能力矩阵
│   ├── guard-policy/            # 规范节点 IR、多格式导入、双 DoH 交叉验签与局域网安全护栏
│   ├── guard-drivers/           # 多引擎配置编译器 (Mihomo / Xray / V2Ray / sing-box / Custom)
│   ├── guard-tun/               # 纯 Rust Wintun/TUN -> SOCKS5 协议栈 (smoltcp) 与统一 DNS 代理
│   ├── guard-discovery/         # 本地代理客户端自动发现与零空窗虚拟网卡交接
│   ├── guard-engine/            # 平台无关 WAL 事务状态机与故障注入穷举单测套件
│   ├── guard-platform-windows/  # Windows WFP 原子事务引擎、Wintun LUID 绑定、NRPT 与路由管理
│   ├── guard-platform-linux/    # Linux nftables、策略路由、多 DNS 后端与沙箱进程监管
│   ├── guard-platform-macos/    # macOS PF 私有 Anchor、主机路由与 SCDynamicStore DNS 管理
│   ├── guard-daemon/            # 特权守护进程与 Windows 服务入口 (netguardd)
│   ├── guard-cli/               # 独立命令行控制与离线应急恢复工具 (netguard-ctl)
│   └── guard-probe/             # 多出口收敛探测、IP 纯净度情报与 100 分综合评分引擎
├── src/                         # React 19 + TypeScript + Tailwind CSS v4 + Zustand 桌面前端
├── src-tauri/                   # Tauri 2 普通权限桌面宿主、DPAPI 凭据库与系统托盘驻留
├── deploy/                      # Windows NSIS 钩子、Linux systemd/polkit、macOS launchd 部署模板
└── scripts/                     # 全量本地 CI 门禁 (check.mjs) 与跨平台一键打包脚本
```

---

## 快速开始与源码构建

### 环境要求

- **Rust**：`1.85+`（`stable` 工具链；Windows 下使用 `x86_64-pc-windows-msvc`）
- **Node.js**：`20+`（含 `npm`）
- **Windows 编译组件**（仅 Windows 需要）：Visual Studio 2022 Build Tools（勾选「使用 C++ 的桌面开发」与 Windows 10/11 SDK）

### 本地开发与全量质量门禁

一键运行前端与 Rust 全量门禁检查（TypeScript 类型检查、Vitest 单元测试、Vite 生产构建、`rustfmt` 格式检查、`clippy -D warnings` 零警告静态分析及全部 Rust 单元/集成测试）：

```bash
npm ci
npm run check
```

运行 Tauri 桌面宿主静态检查与单元测试：

```bash
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

启动前端浏览器 Mock 预览模式（`http://localhost:1420/?mock`）：

```bash
npm run dev
```

### 构建 Windows 安装包与便携包

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

构建完成后产物位于 `release/` 目录：
- `release/NetGuard_0.1.0_x64-setup.exe` —— NSIS 标准安装包（自动注册 `NetGuardService` 系统服务）
- `release/NetGuard_0.1.0_windows-x64-portable.zip` —— 免安装绿色便携包

> **代理核心说明**：为严格遵循开源许可证边界，发布包**绝不捆绑**任何第三方代理核心二进制。启动软件后，可在 **「代理与节点 -> 代理引擎选择」** 中点击 **「一键下载」** 自动安装官方核心，或手动将 `mihomo.exe` / `xray.exe` 放入受控 `engines/` 目录。

### 构建 macOS 安装包（`.dmg` 镜像与 `.pkg` 安装器）

```bash
# 构建当前架构包（Apple Silicon arm64 或 Intel x64）
bash ./scripts/package-macos.sh

# 构建双架构通用包（Universal: arm64 + x86_64）
bash ./scripts/package-macos.sh --universal
```

构建完成后产物位于 `release/` 目录：
- `release/NetGuard_0.1.0_macos-<arch>.dmg` —— 拖拽式应用镜像（首次启动自动引导 Touch ID / 管理员授权部署 `LaunchDaemon`）
- `release/NetGuard_0.1.0_macos-<arch>.pkg` —— 标准系统安装包（安装阶段自动配置 `_netguard` 沙箱账户与 `org.netguard.daemon` 服务）

### 离线应急网络恢复

如遇意外断电或人为强杀系统服务导致机器处于内核 Fail-Closed 断网保护状态，可以管理员/root 权限运行独立恢复命令，一键回退全部内核防火墙规则、路由与 DNS 策略：

```powershell
# Windows（管理员 PowerShell）
netguard-ctl.exe disable --emergency

# Linux / macOS
sudo netguard-ctl disable --emergency
```

---

## 安全架构红线

1. **凭据零前端暴露**：节点 UUID、密码与控制端密钥仅驻留于 Rust 原生进程内存与用户态加密保险库（Windows DPAPI），WebView 仅接收脱敏摘要；剪贴板与订阅拉取均由原生后端闭环处理。
2. **严格 CSP 策略**：强制 `style-src 'self'` 与 `script-src 'self'`，零内联样式与远程脚本执行。
3. **Fail-Closed 身份校验**：代理核心出站放行规则强制校验受控目录二进制路径与 SHA-256 身份，解析失败立即中止并保持阻断，绝不降级安装宽泛放行规则。
4. **双通道最小权限隔离**：只读状态查询（`netguard-read`）与特权状态变更（`netguard-admin`）在操作系统内核 ACL 层严格物理分离。

完整威胁模型与安全漏洞报告指引请参阅 [SECURITY.md](./SECURITY.md)。

---

## 开源许可

本项目采用双许可证授权，您可任选其一使用：

- **MIT License**（详见 [LICENSE](./LICENSE) 或 https://opensource.org/licenses/MIT）
- **Apache License, Version 2.0**（https://www.apache.org/licenses/LICENSE-2.0）

第三方代理引擎（`Mihomo`、`Xray-core`、`V2Ray`、`sing-box`）不包含在本代码仓库或发布产物中，仅作为用户独立安装的外部子进程按其各自上游许可证运行。
