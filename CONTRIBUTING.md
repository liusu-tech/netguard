# Contributing to NetGuard / 贡献指南

Thank you for your interest in contributing to **NetGuard**! To preserve kernel isolation guarantees and cross-platform reliability, all changes must adhere to the engineering gates below.

感谢关注与参与 **NetGuard** 开发！为保障内核级网络隔离的安全性与跨平台稳定性，所有提交均需满足以下工程与安全规范。

---

## Development Setup / 开发环境

- **Rust**: `1.85+` (`rustup component add rustfmt clippy`)
- **Node.js**: `20+`
- **Windows**: Visual Studio 2022 Build Tools (C++ Desktop workload + Windows 10/11 SDK)

Install frontend dependencies:

```bash
npm ci
```

---

## Mandatory Quality Gate / 提交前必跑门禁

Before opening a Pull Request, ensure every check passes with **zero warnings**:

在提交 Pull Request 前，请确保以下命令全部通过且**零警告**：

```bash
# 1. Frontend typecheck, Vitest, Vite production build + Rust workspace fmt, clippy (-D warnings), and unit tests
npm run check

# 2. Tauri desktop host crate fmt, clippy (-D warnings), and unit tests
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

---

## Architectural Guardrails / 架构红线检查清单

- **No Inline Styles**: React components must use CSS classes in `src/styles/theme.css` / Tailwind utilities; inline `style={{...}}` violates the strict `style-src 'self'` CSP.
- **No Secret Leakage**: Never pass proxy credentials, subscription URLs, or controller tokens through `argv`, WebView props, or plaintext WAL files. Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and standard RFC 1918 (`192.168.1.0/24`) addresses in tests.
- **No Bundled Proxy Binaries**: Never commit `mihomo`, `xray`, `v2ray`, `sing-box`, or compiled `.exe` / `.dll` artifacts to Git.
- **Non-Blocking Watchdog**: The 2-second firewall watchdog must never block on long-held state machine mutexes (`try_lock` + `spawn_blocking`).

---

## Commit Message Convention / 提交信息规范

Follow Conventional Commits:
- `feat:` — New capability or platform support
- `fix:` — Bug fix, race condition fix, or leak remediation
- `security:` — Hardening ACLs, firewall rules, or credential boundaries
- `docs:` — Documentation updates
- `test:` — Fault-injection or unit test coverage
