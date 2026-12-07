# Security Policy / 安全策略

## Supported Versions / 支持版本

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

---

## Security Architecture Invariants / 核心安全不变量

NetGuard enforces strict architectural invariants that must never be weakened:

1. **Kernel-Level Fail-Closed Enforcement (内核级故障即阻断)**
   - Physical outbound traffic is locked via kernel firewall primitives (Windows WFP `0xFFFF` sublayer, Linux `nftables`, macOS `pf`) *before* proxy tunnels or external TUN handovers occur.
   - If proxy dialer `AppID` / binary identity resolution fails, NetGuard aborts activation rather than installing an unverified `PERMIT` rule.
2. **Credential Isolation (凭据零明文暴露)**
   - Node UUIDs, passwords, subscription URLs, and controller secrets are never exposed to WebView JavaScript state, child process command-line `argv`, unencrypted WAL snapshots, or logs.
   - At-rest node profiles on Windows are encrypted with user-scoped **DPAPI** (`vault.dpapi`), and ephemeral runtime configurations are zero-scrubbed on teardown.
3. **Dual-Channel Privilege Separation (双通道最小权限分离)**
   - Read-only telemetry (`\\.\pipe\netguard-read`) and privileged state mutations (`\\.\pipe\netguard-admin`) are strictly isolated via distinct SDDL / OS access control lists.
   - Proxy engine binaries are loaded exclusively from administrator/system-protected directories (`C:\ProgramData\NetGuard\engines` or installation `engines/`), never from unprivileged user-writable `%TEMP%` or `%APPDATA%` paths.
4. **Strict WebView CSP (严格前端内容安全策略)**
   - `default-src 'self'; script-src 'self'; style-src 'self'` — inline scripts and inline styles (`style={{...}}`) are prohibited.

---

## Reporting a Vulnerability / 报告安全漏洞

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as firewall bypasses, DNS/IPv6 leaks, privilege escalation across IPC boundaries, or credential exposure).

Instead, please report security issues privately via **[GitHub Private Vulnerability Reporting](https://github.com/liusu-tech/netguard/security/advisories/new)** on this repository.

When reporting, please include:
- Operating system version and NetGuard commit/version;
- Minimal reproduction steps with synthetic/redacted node configurations;
- Observed packet capture, route table, or ACL evidence.

We aim to acknowledge security reports within 72 hours and coordinate a fix before public disclosure.
