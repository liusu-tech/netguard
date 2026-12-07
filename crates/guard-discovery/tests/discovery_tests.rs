use guard_discovery::controller::{
    parse_loopback_controller, query_clash_controller, set_clash_tun_enabled,
};
use guard_discovery::inspect_clash_file;
use guard_protocol::ExternalClientKind;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn discovers_clash_verge_active_node_and_performs_loopback_tun_handover() {
    let tun_flag = Arc::new(AtomicBool::new(true));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Minimal loopback mock Clash controller strictly on 127.0.0.1
    let flag_srv = Arc::clone(&tun_flag);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let flag = Arc::clone(&flag_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /configs ") {
                    let enabled = flag.load(Ordering::SeqCst);
                    let body = format!(r#"{{"tun":{{"enable":{enabled}}}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /proxies ") {
                    let body = r#"{"proxies":{"GLOBAL":{"type":"Selector","now":"US-LAX-Residential-01"},"US-LAX-Residential-01":{"type":"VLESS","history":[{"delay":175}]}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req.starts_with("PATCH /configs ") {
                    if req.contains("\"enable\":false") {
                        flag.store(false, Ordering::SeqCst);
                    } else if req.contains("\"enable\":true") {
                        flag.store(true, Ordering::SeqCst);
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });

    // Reject non-loopback controllers!
    assert!(parse_loopback_controller("192.168.1.10:9090").is_err());
    assert!(parse_loopback_controller("8.8.8.8:9090").is_err());

    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("clash-verge.yaml");
    let yaml = format!(
        r#"
mixed-port: 7897
external-controller: {addr}
secret: "local-secret"
tun:
  enable: true
proxies:
  - name: "transit-hk"
    type: vless
    server: 9.9.9.9
    port: 443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: hk.example.com
  - name: "US-LAX-Residential-01"
    type: vless
    server: 8.8.4.4
    port: 8443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: us-res.example.com
    dialer-proxy: "transit-hk"
"#
    );
    std::fs::write(&yaml_path, yaml).unwrap();

    let client = inspect_clash_file(ExternalClientKind::ClashVergeRev, &yaml_path)
        .await
        .unwrap();
    assert_eq!(client.local_socks_port, Some(7897));
    assert!(client.tun_currently_enabled);
    assert!(client.can_auto_handover);
    assert_eq!(
        client.active_node_name.as_deref(),
        Some("US-LAX-Residential-01")
    );
    // Active 2-hop residential ISP node is sorted first with latency 175ms!
    assert_eq!(client.nodes[0].name, "US-LAX-Residential-01");
    assert!(client.nodes[0].is_active);
    assert_eq!(client.nodes[0].latency_ms, Some(175));
    assert_eq!(client.nodes[0].hop_count, 2);

    // Zero-leak handover disables external TUN via loopback PATCH, then restores it cleanly!
    set_clash_tun_enabled(addr, Some("local-secret"), false)
        .await
        .unwrap();
    assert!(!tun_flag.load(Ordering::SeqCst));
    let rt_after = query_clash_controller(addr, Some("local-secret"))
        .await
        .unwrap();
    assert!(!rt_after.tun_enabled);

    set_clash_tun_enabled(addr, Some("local-secret"), true)
        .await
        .unwrap();
    assert!(tun_flag.load(Ordering::SeqCst));
}

#[cfg(unix)]
#[tokio::test]
async fn discovers_clash_verge_unix_socket_controller_and_chunked_response() {
    use guard_discovery::controller::parse_controller_endpoint;
    use tokio::net::UnixListener;

    // Reject path traversal in Unix controller paths!
    assert!(parse_controller_endpoint("unix:///tmp/../etc/passwd").is_err());

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("verge-mihomo.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /configs ") {
                    let body = r#"{"tun":{"enable":true}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /proxies ") {
                    // Simulate Go net/http chunked transfer encoding!
                    let body = r#"{"proxies":{"GLOBAL":{"type":"Selector","now":"Proxy"},"Proxy":{"type":"Selector","now":"US-LAX-Residential-01"},"US-LAX-Residential-01":{"type":"VLESS","history":[{"delay":188}]}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let yaml_path = dir.path().join("clash-verge.yaml");
    let yaml = format!(
        r#"
mixed-port: 7897
external-controller: ''
external-controller-unix: {}
tun:
  enable: true
proxies:
  - name: "US-LAX-Residential-01"
    type: vless
    server: 9.9.9.9
    port: 443
    uuid: 85c56e70-657d-4a70-bbd4-32a0bd34f9b6
    tls: true
    servername: us-res.example.com
"#,
        sock_path.display()
    );
    std::fs::write(&yaml_path, yaml).unwrap();

    let client = inspect_clash_file(ExternalClientKind::ClashVergeRev, &yaml_path)
        .await
        .unwrap();
    assert!(client.can_auto_handover);
    assert!(client.tun_currently_enabled);
    assert_eq!(
        client.active_node_name.as_deref(),
        Some("US-LAX-Residential-01")
    );
    assert_eq!(client.nodes[0].latency_ms, Some(188));
}

#[cfg(windows)]
#[test]
fn validates_local_windows_named_pipe_controller_and_rejects_remote_unc() {
    use guard_discovery::controller::{parse_controller_endpoint, ControllerEndpoint};

    assert_eq!(
        parse_controller_endpoint(r"\\.\pipe\verge-mihomo").unwrap(),
        ControllerEndpoint::NamedPipe(r"\\.\pipe\verge-mihomo".into())
    );
    assert_eq!(
        parse_controller_endpoint("pipe://mihomo-party").unwrap(),
        ControllerEndpoint::NamedPipe(r"\\.\pipe\mihomo-party".into())
    );
    // Remote SMB UNC pipe or path traversal MUST be rejected!
    assert!(parse_controller_endpoint(r"\\192.168.1.50\pipe\verge-mihomo").is_err());
    assert!(parse_controller_endpoint(r"\\.\pipe\..\evil").is_err());
    assert!(parse_controller_endpoint(r"\\.\pipe\sub\nested").is_err());
}
