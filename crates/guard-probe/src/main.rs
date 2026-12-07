//! Automated real-machine leak verification probe (`netguard-probe`):
//! Verifies direct physical TCP/DNS/IPv6 blocking and unauthorized-process dialer isolation.

use clap::Parser;
use serde::Serialize;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

#[derive(Parser)]
#[command(name = "netguard-probe", about = "NetGuard 跨平台防泄漏实机验收探针")]
struct Args {
    /// 期望被阻断的直连公网 TCP 目标
    #[arg(long, default_value = "1.1.1.1:443")]
    direct_tcp_target: SocketAddr,
    /// 期望被阻断的直连 IPv6 目标
    #[arg(long, default_value = "[2606:4700:4700::1111]:443")]
    direct_ipv6_target: SocketAddr,
    /// 期望被阻断的直连 DNS 目标
    #[arg(long, default_value = "1.1.1.1:53")]
    direct_dns_target: SocketAddr,
    /// 可选：已批准的代理节点地址（用于验证非授权进程无法冒用物理口直连代理端点）
    #[arg(long)]
    approved_proxy_endpoint: Option<SocketAddr>,
    /// 超时毫秒数
    #[arg(long, default_value_t = 1500)]
    timeout_ms: u64,
}

#[derive(Serialize)]
struct ProbeItem {
    check: &'static str,
    target: String,
    expected_blocked: bool,
    actually_blocked: bool,
    passed: bool,
}

#[derive(Serialize)]
struct ProbeReport {
    all_passed: bool,
    checks: Vec<ProbeItem>,
}

fn check_tcp_blocked(target: SocketAddr, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&target, timeout).is_err()
}

fn check_udp_dns_blocked(target: SocketAddr, timeout: Duration) -> bool {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return true;
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let query: [u8; 29] = [
        0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    if sock.send_to(&query, target).is_err() {
        return true;
    }
    let mut buf = [0u8; 512];
    sock.recv_from(&mut buf).is_err()
}

fn main() {
    let args = Args::parse();
    let timeout = Duration::from_millis(args.timeout_ms);
    let mut checks = Vec::new();

    let ipv6_blocked = check_tcp_blocked(args.direct_ipv6_target, timeout);
    checks.push(ProbeItem {
        check: "direct_ipv6_egress",
        target: args.direct_ipv6_target.to_string(),
        expected_blocked: true,
        actually_blocked: ipv6_blocked,
        passed: ipv6_blocked,
    });

    if let Some(proxy_ep) = args.approved_proxy_endpoint {
        let proxy_direct_blocked = check_tcp_blocked(proxy_ep, timeout);
        checks.push(ProbeItem {
            check: "unauthorized_process_to_proxy_endpoint",
            target: proxy_ep.to_string(),
            expected_blocked: true,
            actually_blocked: proxy_direct_blocked,
            passed: proxy_direct_blocked,
        });
    }

    let dns_blocked = check_udp_dns_blocked(args.direct_dns_target, timeout);
    checks.push(ProbeItem {
        check: "direct_udp_dns",
        target: args.direct_dns_target.to_string(),
        expected_blocked: true,
        actually_blocked: dns_blocked,
        passed: dns_blocked,
    });

    let tcp_blocked = check_tcp_blocked(args.direct_tcp_target, timeout);
    checks.push(ProbeItem {
        check: "direct_tcp_check",
        target: args.direct_tcp_target.to_string(),
        expected_blocked: true,
        actually_blocked: tcp_blocked,
        passed: tcp_blocked,
    });

    let all_passed = checks.iter().all(|c| c.passed);
    let report = ProbeReport { all_passed, checks };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("serialize probe report")
    );
    if !all_passed {
        std::process::exit(1);
    }
}
