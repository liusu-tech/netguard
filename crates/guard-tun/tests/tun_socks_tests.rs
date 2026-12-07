use guard_tun::dns::{spawn_dns_proxy, DnsReverseMap};
use guard_tun::socks5::{connect, Socks5Config, Socks5Target};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::RwLock;

/// Minimal RFC 1928/1929 SOCKS5 server bound strictly to 127.0.0.1 for local unit tests.
async fn spawn_test_socks5(expected_user: &'static str, expected_pass: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x02]).await;

                let mut auth_hdr = [0u8; 2];
                if client.read_exact(&mut auth_hdr).await.is_err() {
                    return;
                }
                let mut ubuf = vec![0u8; usize::from(auth_hdr[1])];
                let _ = client.read_exact(&mut ubuf).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut pbuf = vec![0u8; usize::from(plen[0])];
                let _ = client.read_exact(&mut pbuf).await;
                if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[1] != 0x01 || req[3] != 0x01 {
                    return;
                }
                let mut ip_port = [0u8; 6];
                if client.read_exact(&mut ip_port).await.is_err() {
                    return;
                }
                let target_ip = Ipv4Addr::new(ip_port[0], ip_port[1], ip_port[2], ip_port[3]);
                let target_port = u16::from_be_bytes([ip_port[4], ip_port[5]]);
                let Ok(mut remote) = TcpStream::connect((target_ip, target_port)).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn authenticated_socks5_and_dns_proxy_roundtrip() {
    let socks_addr = spawn_test_socks5("ng_u", "ng_p").await;

    // Mock TCP echo server strictly on 127.0.0.1
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        }
    });

    // Wrong credentials must fail.
    let bad = Socks5Config {
        addr: socks_addr,
        auth: Some(("ng_u".into(), "wrong".into())),
    };
    assert!(
        connect(&bad, &Socks5Target::Ipv4(Ipv4Addr::LOCALHOST, echo_port))
            .await
            .is_err()
    );

    // Valid credentials succeed.
    let good = Socks5Config {
        addr: socks_addr,
        auth: Some(("ng_u".into(), "ng_p".into())),
    };
    let mut tunnel = connect(&good, &Socks5Target::Ipv4(Ipv4Addr::LOCALHOST, echo_port))
        .await
        .unwrap();
    tunnel.write_all(b"netguard").await.unwrap();
    let mut out = [0u8; 8];
    tunnel.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"netguard");

    // Mock TCP DNS server on 127.0.0.1 returning 93.184.216.34 for example.com
    let dns_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_up_port = dns_up.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = dns_up.accept().await {
            let mut lbuf = [0u8; 2];
            s.read_exact(&mut lbuf).await.unwrap();
            let qlen = usize::from(u16::from_be_bytes(lbuf));
            let mut q = vec![0u8; qlen];
            s.read_exact(&mut q).await.unwrap();

            // Construct minimal DNS response copying question + A record 93.184.216.34
            let mut resp = q.clone();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01; // 1 answer
            resp.extend_from_slice(&[
                0xc0, 0x0c, // name pointer to offset 12
                0x00, 0x01, // type A
                0x00, 0x01, // class IN
                0x00, 0x00, 0x00, 0x3c, // TTL 60
                0x00, 0x04, // RDLENGTH 4
                93, 184, 216, 34,
            ]);
            let rlen = (resp.len() as u16).to_be_bytes();
            s.write_all(&rlen).await.unwrap();
            s.write_all(&resp).await.unwrap();
        }
    });

    let rev = DnsReverseMap::new();
    let dns_handle = spawn_dns_proxy(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(RwLock::new(good)),
        vec![(Ipv4Addr::LOCALHOST, dns_up_port)],
        rev.clone(),
    )
    .await
    .unwrap();

    // Send UDP DNS query for example.com
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query: Vec<u8> = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // example.com
        0x00, 0x01, 0x00, 0x01, // A IN
    ];
    client.send_to(&query, dns_handle.local_addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (n, _) = client.recv_from(&mut rbuf).await.unwrap();
    assert!(n > query.len());
    assert_eq!(
        rev.lookup(Ipv4Addr::new(93, 184, 216, 34)).as_deref(),
        Some("example.com")
    );
    dns_handle.shutdown();
}

#[tokio::test]
async fn browser_fake_ip_sni_sniffing_and_concurrent_streams_over_tun_succeed() {
    use guard_tun::stack::{
        build_ipv4_udp_reply, parse_ipv4_udp, spawn_channel_tun_forwarder, QueueDevice,
    };
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
    use tokio::sync::mpsc;

    // 1. Mock SOCKS5 server that accepts ATYP=0x03 (Domain) ONLY and echoes back a 64 KiB payload
    //    prefixed with the exact domain name it received!
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                let _ = s.read_exact(&mut g).await;
                let _ = s.write_all(&[0x05, 0x00]).await; // no auth
                let mut req = [0u8; 4];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                if req[3] == 0x01 {
                    // IPv4 DNS upstream connection
                    let mut ip_port = [0u8; 6];
                    let _ = s.read_exact(&mut ip_port).await;
                    let ip = Ipv4Addr::new(ip_port[0], ip_port[1], ip_port[2], ip_port[3]);
                    let port = u16::from_be_bytes([ip_port[4], ip_port[5]]);
                    if let Ok(mut up) = TcpStream::connect((ip, port)).await {
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    }
                    return;
                }
                assert_eq!(
                    req[3], 0x03,
                    "Fake-IP connection MUST be rewritten to ATYP=Domain via SNI sniffing!"
                );
                let mut dlen = [0u8; 1];
                s.read_exact(&mut dlen).await.unwrap();
                let mut domain_port = vec![0u8; usize::from(dlen[0]) + 2];
                s.read_exact(&mut domain_port).await.unwrap();
                let domain =
                    String::from_utf8(domain_port[..usize::from(dlen[0])].to_vec()).unwrap();
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let mut ch_buf = [0u8; 512];
                let _ = s.read(&mut ch_buf).await.unwrap();
                let mut payload = format!("SNI_OK:{domain}:").into_bytes();
                payload.resize(65536, b'X');
                let _ = s.write_all(&payload).await;
                let _ = s.shutdown().await;
            });
        }
    });

    // 2. Mock upstream TCP DNS for intercepted FlClash DNS (198.18.0.2:53)
    let dns_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_up_port = dns_up.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = dns_up.accept().await {
            let mut lbuf = [0u8; 2];
            if s.read_exact(&mut lbuf).await.is_err() {
                continue;
            }
            let qlen = usize::from(u16::from_be_bytes(lbuf));
            let mut q = vec![0u8; qlen];
            s.read_exact(&mut q).await.unwrap();
            let mut resp = q.clone();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01;
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 104, 18, 1, 2,
            ]);
            let rlen = (resp.len() as u16).to_be_bytes();
            let _ = s.write_all(&rlen).await;
            let _ = s.write_all(&resp).await;
        }
    });

    let (tx_to_tun, rx_from_os) = mpsc::channel::<Vec<u8>>(4096);
    let (tx_to_os, mut rx_from_tun) = mpsc::channel::<Vec<u8>>(4096);
    let rev = DnsReverseMap::new();
    let handle = spawn_channel_tun_forwarder(
        "ng0",
        rx_from_os,
        tx_to_os,
        Arc::new(RwLock::new(Socks5Config {
            addr: socks_addr,
            auth: None,
        })),
        vec![(Ipv4Addr::LOCALHOST, dns_up_port)],
        rev.clone(),
    );

    // 3. Test A: Chrome sends UDP DNS query to FlClash's 198.18.0.2:53 -> intercepted by ng0!
    let dns_q: Vec<u8> = vec![
        0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 6, b'c', b'l', b'a', b'u', b'd',
        b'e', 2, b'a', b'i', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    let raw_udp = build_ipv4_udp_reply(
        Ipv4Addr::new(198, 19, 247, 1),
        53000,
        Ipv4Addr::new(198, 18, 0, 2),
        53,
        &dns_q,
    );
    tx_to_tun.send(raw_udp).await.unwrap();
    let dns_wire = tokio::time::timeout(std::time::Duration::from_secs(3), rx_from_tun.recv())
        .await
        .unwrap()
        .unwrap();
    let (src_ip, src_port, _, _, _) = parse_ipv4_udp(&dns_wire).unwrap();
    assert_eq!(src_ip, Ipv4Addr::new(198, 18, 0, 2));
    assert_eq!(src_port, 53);
    assert_eq!(
        rev.lookup(Ipv4Addr::new(104, 18, 1, 2)).as_deref(),
        Some("claude.ai")
    );

    // 4. Test B: 4 concurrent Chrome connections to cached FlClash Fake-IP 198.18.0.10:443
    //    sending HTTP requests with different Host headers simultaneously!
    let mut client_dev = QueueDevice::new();
    let mut client_iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut client_dev,
        SmolInstant::from_millis(0),
    );
    client_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(198, 19, 247, 1)),
            30,
        ));
    });
    let _ = client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 19, 247, 2));

    let mut client_sockets = SocketSet::new(vec![]);
    let mut handles = Vec::new();
    for idx in 0..4u16 {
        let mut s = TcpSocket::new(
            SocketBuffer::new(vec![0u8; 131072]),
            SocketBuffer::new(vec![0u8; 131072]),
        );
        let cx = client_iface.context();
        s.connect(
            cx,
            (IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 10)), 443),
            41000 + idx,
        )
        .unwrap();
        handles.push((idx, client_sockets.add(s), false, Vec::<u8>::new()));
    }

    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(5) {
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);
        while let Some(p) = client_dev.tx.pop_front() {
            tx_to_tun.send(p).await.unwrap();
        }
        while let Ok(p) = rx_from_tun.try_recv() {
            client_dev.rx.push_back(p);
        }
        client_iface.poll(now, &mut client_dev, &mut client_sockets);

        for (idx, h, sent, received) in &mut handles {
            let sock = client_sockets.get_mut::<TcpSocket>(*h);
            if !*sent && sock.may_send() {
                let req = format!(
                    "GET / HTTP/1.1\r\nHost: app{idx}.example.com\r\nConnection: close\r\n\r\n"
                );
                sock.send_slice(req.as_bytes()).unwrap();
                *sent = true;
            }
            while sock.can_recv() {
                let mut tmp = [0u8; 16384];
                let n = sock.recv_slice(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
            }
        }
        if handles.iter().all(|(_, _, _, r)| r.len() == 65536) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    for (idx, _, _, received) in &handles {
        assert_eq!(
            received.len(),
            65536,
            "stream {idx} must receive full 64 KiB without truncation"
        );
        let prefix = format!("SNI_OK:app{idx}.example.com:");
        assert!(
            received.starts_with(prefix.as_bytes()),
            "stream {idx} must not cross-contaminate with concurrent streams!"
        );
    }

    handle.shutdown();
}
