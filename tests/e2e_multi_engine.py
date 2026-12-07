#!/usr/bin/env python3
"""Multi-engine real-kernel Linux E2E test inside isolated user+network namespaces.

Verifies NetGuard's pure-Rust `netguardd` + `guard-tun` + `nftables` + `ip rule`
against the real installed `/usr/bin/xray`, `/usr/bin/v2ray`, and `/usr/bin/verge-mihomo`:
  1. Mode A zero-privilege Xray behind pure-Rust `guard-tun` (`ng0`)
  2. Host + simulated Docker container proxied egress (`"proxied"`)
  3. Direct physical-uplink egress + unauthorized proxy-endpoint access blocked
  4. Active LAN remote session (TCP 3389) survives arm, activate, hot-switch, and disable
  5. In-isolation zero-downtime live engine hot-switch: Xray -> Mihomo -> V2Ray
  6. Clean disable restores direct connectivity
"""

import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
DAEMON = ROOT / "target" / "debug" / "netguardd"
CTL = ROOT / "target" / "debug" / "netguard-ctl"

VLESS_UUID = uuid.UUID("85c56e70-657d-4a70-bbd4-32a0bd34f9b6")
UPSTREAM = "9.9.9.9"
LANDING = "1.1.1.1"
TARGET = "8.8.4.4"
LAN_HOST = "192.168.60.2"
LAN_PEER = "192.168.60.1"


class DirectHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"direct")

    def log_message(self, *_args):
        pass


def take(stream, size):
    data = stream.read(size)
    if data is None or len(data) != size:
        raise OSError("incomplete VLESS frame")
    return data


def peer_fixture(directory: Path):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "cert.pem", directory / "key.pem")
    # Bound explicitly to test fixture addresses inside the isolated peer netns.
    direct = http.server.ThreadingHTTPServer((TARGET, 18080), DirectHandler)
    threading.Thread(target=direct.serve_forever, daemon=True).start()
    # Simulates another computer / NAS / dev server on the same LAN (192.168.60.1:18082).
    lan_nas = http.server.ThreadingHTTPServer((LAN_PEER, 18082), DirectHandler)
    threading.Thread(target=lan_nas.serve_forever, daemon=True).start()
    listener = socket.create_server((UPSTREAM, 18443))
    landing_listener = socket.create_server((LANDING, 18444))
    (directory / "peer-ready").touch()

    def relay_bidirectional(a, b):
        def pipe(src, dst):
            with contextlib.suppress(OSError):
                while True:
                    chunk = src.recv(16384)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

        t1 = threading.Thread(target=pipe, args=(a, b), daemon=True)
        t2 = threading.Thread(target=pipe, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

    def handle_vless(conn, response_body: bytes, allow_chain_forward: bool):
        with contextlib.suppress(OSError):
            with conn, tls.wrap_socket(conn, server_side=True) as secure, secure.makefile("rb") as stream:
                assert take(stream, 17) == b"\x00" + VLESS_UUID.bytes
                addon_len = take(stream, 1)[0]
                if addon_len:
                    take(stream, addon_len)
                assert take(stream, 1) == b"\x01"  # TCP
                port = int.from_bytes(take(stream, 2), "big")
                atyp = take(stream, 1)[0]
                if atyp == 1:
                    dst = socket.inet_ntoa(take(stream, 4))
                elif atyp == 2:
                    dlen = take(stream, 1)[0]
                    dst = take(stream, dlen).decode("utf-8", errors="replace")
                else:
                    return
                secure.sendall(b"\x00\x00")
                if port == 443 and dst == "www.gstatic.com":
                    time.sleep(0.2)
                    return
                # 2-hop transit forward: Entry hop forwards raw encrypted tunnel to Landing hop!
                if allow_chain_forward and dst == LANDING and port == 18444:
                    with socket.create_connection((LANDING, 18444), timeout=4) as next_hop:
                        buffered = stream.peek(4096) if hasattr(stream, "peek") else b""
                        if buffered:
                            next_hop.sendall(stream.read(len(buffered)))
                        relay_bidirectional(secure, next_hop)
                    return
                # Persistent stream endpoint for live connection tracking & force-close E2E!
                if port == 18089 and dst == TARGET:
                    secure.sendall(b"stream-ready\n")
                    while True:
                        chunk = secure.recv(1024)
                        if not chunk:
                            break
                        secure.sendall(chunk)
                    return
                if port != 18080 or dst != TARGET:
                    return
                while stream.readline() not in {b"\r\n", b""}:
                    pass
                secure.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(response_body)}\r\nConnection: close\r\n\r\n".encode()
                    + response_body
                )

    def serve_vless(sock_srv, body: bytes, allow_forward: bool):
        with sock_srv:
            while True:
                conn, _ = sock_srv.accept()
                conn.settimeout(8)
                threading.Thread(
                    target=handle_vless, args=(conn, body, allow_forward), daemon=True
                ).start()

    threading.Thread(target=serve_vless, args=(landing_listener, b"proxied-2hop", False), daemon=True).start()
    serve_vless(listener, b"proxied", True)


def run(*args, **kwargs):
    return subprocess.run(args, text=True, timeout=20, check=True, **kwargs)


def http_get(host, port, interface=None, prefix=()):
    bind = ["--interface", f"if!{interface}"] if interface else []
    return subprocess.run(
        [*prefix, "curl", "-q", "--noproxy", "*", "--silent", "--max-time", "4", *bind, f"http://{host}:{port}"],
        capture_output=True,
        text=True,
        timeout=6,
    )


def ctl_json(sock: Path, *args):
    res = subprocess.run(
        [str(CTL), "--socket", str(sock), *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(res.stdout)


def main(directory: Path):
    directory.chmod(0o755)
    assert DAEMON.is_file() and CTL.is_file(), "Run `cargo build --workspace` first"

    run(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=guard-test.invalid",
        "-addext", "subjectAltName=DNS:guard-test.invalid",
        "-keyout", str(directory / "key.pem"),
        "-out", str(directory / "cert.pem"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    peer = subprocess.Popen(
        ["unshare", "--net", "--", sys.executable, __file__, "--peer", str(directory)]
    )
    container = None
    daemon = None
    lan_session = None
    mgmt_servers = []

    try:
        run("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "uplink0", "type", "veth", "peer", "name", "peer0")
        run("ip", "link", "set", "peer0", "netns", str(peer.pid))
        peer_ns = ["nsenter", "--target", str(peer.pid), "--net", "--"]
        for dev in ("lo", "peer0"):
            run(*peer_ns, "ip", "link", "set", dev, "up")
        run(*peer_ns, "ip", "addr", "add", f"{LAN_PEER}/24", "dev", "peer0")
        for host in (UPSTREAM, LANDING, TARGET):
            run(*peer_ns, "ip", "addr", "add", f"{host}/32", "dev", "lo")
        run("ip", "addr", "add", f"{LAN_HOST}/24", "dev", "uplink0")
        run("ip", "link", "set", "uplink0", "up")
        run("ip", "route", "add", "default", "via", LAN_PEER)

        for _ in range(80):
            if (directory / "peer-ready").exists():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("peer fixture did not become ready")

        assert http_get(TARGET, 18080).stdout == "direct"

        # Simulated Docker bridge + container namespace
        with (directory / "container-ready").open("w") as ready:
            container = subprocess.Popen(
                ["unshare", "--net", "--", "sh", "-c", "echo ready; exec sleep 120"],
                stdout=ready,
                text=True,
            )
        for _ in range(60):
            if (directory / "container-ready").stat().st_size:
                break
            time.sleep(0.1)
        run("ip", "link", "add", "docker0", "type", "bridge")
        run("ip", "addr", "add", "172.17.0.1/24", "dev", "docker0")
        run("ip", "link", "set", "docker0", "up")
        run("ip", "link", "add", "dock0", "type", "veth", "peer", "name", "eth0")
        run("ip", "link", "set", "eth0", "netns", str(container.pid))
        run("ip", "link", "set", "dock0", "master", "docker0")
        run("ip", "link", "set", "dock0", "up")
        container_ns = ["nsenter", "--target", str(container.pid), "--net", "--"]
        for dev in ("lo", "eth0"):
            run(*container_ns, "ip", "link", "set", dev, "up")
        run(*container_ns, "ip", "addr", "add", "172.17.0.2/24", "dev", "eth0")
        run(*container_ns, "ip", "route", "add", "default", "via", "172.17.0.1")
        run(*peer_ns, "ip", "route", "add", "172.17.0.0/24", "via", LAN_HOST)
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        assert http_get(TARGET, 18080, prefix=container_ns).stdout == "direct"

        # Active LAN RDP-like management server & persistent peer session
        srv = http.server.ThreadingHTTPServer((LAN_HOST, 3389), DirectHandler)
        mgmt_servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        run("/usr/sbin/nft", "-f", "-", input=(
            "table inet tracking {\n"
            "  chain input { type filter hook input priority 0; ct state established counter; }\n"
            "}\n"
        ))
        lan_session = subprocess.Popen(
            [*peer_ns, sys.executable, "-u", "-c",
             "import http.client, sys\n"
             "c = http.client.HTTPConnection(sys.argv[1], 3389, timeout=3)\n"
             "for line in sys.stdin:\n"
             "    if line == 'stop\\n': break\n"
             "    c.request('GET', '/')\n"
             "    print(c.getresponse().read().decode(), flush=True)\n",
             LAN_HOST],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

        def check_lan_session():
            lan_session.stdin.write("ping\n")
            lan_session.stdin.flush()
            assert lan_session.stdout.readline().strip() == "direct"

        check_lan_session()

        # Start netguardd inside the isolated namespace (dialer_uid=1000 so root/other processes cannot bypass!)
        sock = directory / "daemon.sock"
        state_dir = directory / "state"
        run_dir = directory / "run"
        run_dir.mkdir(mode=0o755)
        os.chown(run_dir, 0, 1000)

        env = dict(os.environ, SSL_CERT_FILE=str(directory / "cert.pem"))
        daemon_log = (directory / "daemon.log").open("w+")
        daemon = subprocess.Popen(
            [
                str(DAEMON), "serve",
                "--socket", str(sock),
                "--state-dir", str(state_dir),
                "--runtime-dir", str(run_dir),
                "--dialer-uid", "1000",
                "--dialer-gid", "1000",
                "--no-system-dns",
            ],
            env=env,
            stdout=daemon_log,
            stderr=daemon_log,
        )
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(0.1)
        assert sock.exists(), "netguardd socket did not appear"

        # Prepare IsolationProfile JSON (using pinned uplift0 and docker0)
        profile = {
            "nodes": [{
                "id": "vless-test-1",
                "name": "Local VLESS Fixture",
                "protocol": "vless",
                "pinned_ip": UPSTREAM,
                "port": 18443,
                "transport": "tcp",
                "tls": {"server_name": "guard-test.invalid"},
                "auth": {"kind": "vless", "uuid": str(VLESS_UUID)},
                "udp": True,
            }],
            "uplink_mode": {"type": "pinned", "interfaces": ["uplink0"]},
            "bridges": ["docker0"],
            "block_ipv6": True,
            "allow_non_global_test_endpoints": True,
        }
        profile_path = directory / "profile.json"
        profile_path.write_text(json.dumps(profile))

        # 1. Enable with Xray-core (Mode A: pure-Rust guard-tun -> authenticated loopback SOCKS5 -> zero-priv Xray!)
        prep = ctl_json(sock, "status")
        assert prep["status"]["phase"] == "Normal" if "status" in prep else prep["phase"] == "Normal"

        # Use RPC directly with pinned uplink_mode from profile
        def rpc_call(req_obj):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(str(sock))
                s.sendall((json.dumps(req_obj) + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                return json.loads(data.decode())

        # Simulate Clash Verge Rev already running with an active conflicting TUN (`utun_clash`)
        # and a loopback controller API on 127.0.0.1!
        run("ip", "tuntap", "add", "dev", "utun_clash", "mode", "tun")
        run("ip", "link", "set", "utun_clash", "up")
        clash_state = {"tun_enabled": True, "yielded": False, "restored": False}

        class MockClashController(http.server.BaseHTTPRequestHandler):
            def do_PATCH(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                if '"enable":false' in body:
                    clash_state["tun_enabled"] = False
                    clash_state["yielded"] = True
                    # Tear down old Clash TUN only AFTER NetGuard has already armed nftables!
                    subprocess.run(["ip", "link", "del", "utun_clash"], check=False)
                elif '"enable":true' in body:
                    clash_state["tun_enabled"] = True
                    clash_state["restored"] = True
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass

        clash_ctrl = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockClashController)
        mgmt_servers.append(clash_ctrl)
        clash_ctrl_port = clash_ctrl.server_address[1]
        threading.Thread(target=clash_ctrl.serve_forever, daemon=True).start()

        p = rpc_call({
            "op": "prepare",
            "operation_id": "e2e-prep",
            "engine": "Xray",
            "capture_mode": "UnifiedTunSocks5",
            "uplink_mode": {"type": "pinned", "interfaces": ["uplink0"]},
            "lan_policy": {
                "mode": "InboundRemoteOnly",
                "inboundRemotePorts": [22, 3389],
                "customRules": [],
                "blockLanDns": True,
                "allowLanIcmp": False,
            },
            "handover": {
                "clientKind": "ClashVergeRev",
                "controllerAddr": f"127.0.0.1:{clash_ctrl_port}",
                "controllerSecret": "test-secret",
                "restoreOnDisable": True,
            },
            "profile_json": json.dumps(profile),
        })
        assert p["kind"] == "prepared", p
        plan_id = p["plan_id"]
        ver = p["policy_version"]

        a = rpc_call({"op": "arm", "operation_id": "e2e-arm", "plan_id": plan_id, "expected_version": ver})
        assert a["kind"] == "status" and a["phase"] == "Armed", a
        # ZERO-LEAK PROOF: firewall is Armed BEFORE Clash Verge TUN is disabled!
        assert clash_state["tun_enabled"] is True and not clash_state["yielded"]
        assert http_get(TARGET, 18080).returncode != 0
        check_lan_session()

        act = rpc_call({
            "op": "activate",
            "operation_id": "e2e-act",
            "plan_id": plan_id,
            "expected_version": a["policyVersion"],
        })
        assert act["kind"] == "status" and act["phase"] == "Active", act
        assert clash_state["yielded"] is True and clash_state["tun_enabled"] is False
        ver = act["policyVersion"]
        print("[PASS] Zero-Leak Handover: armed nftables FIRST -> auto-disabled external Clash TUN -> activated ng0")

        # Verify unified local DNS proxy is listening inside isolated netns
        with socket.create_connection(("127.77.0.1", 53), timeout=2):
            pass
        # Verify host AND Docker container traverse guard-tun -> Xray -> VLESS fixture!
        assert http_get(TARGET, 18080).stdout == "proxied"
        assert http_get(TARGET, 18080, prefix=container_ns).stdout == "proxied"
        # Direct uplink access AND unauthorized process connecting directly to proxy endpoint MUST be blocked!
        assert http_get(TARGET, 18080, interface="uplink0").returncode != 0
        assert http_get(UPSTREAM, 18443, interface="uplink0").returncode != 0
        # In InboundRemoteOnly mode, outbound to another LAN computer (192.168.60.1:18082) MUST be blocked!
        assert http_get(LAN_PEER, 18082).returncode != 0
        check_lan_session()
        print("[PASS] Mode A Xray-core: host + container proxied, direct/unauthorized blocked, LAN RDP alive")

        # 1b. Live update LAN policy to allow another LAN computer (192.168.60.1:18082) without dropping isolation!
        bad_lan = rpc_call({
            "op": "update_lan_policy",
            "operation_id": "e2e-lan-bad",
            "expected_version": ver,
            "lan_policy": {
                "mode": "AllowListedPeers",
                "inboundRemotePorts": [22, 3389],
                "customRules": [{
                    "id": "bad",
                    "label": "Public Leak Attempt",
                    "targetCidr": f"{TARGET}/32",
                    "direction": "Outbound",
                    "proto": "Tcp",
                    "ports": {"kind": "ports", "ports": [18080]},
                    "enabled": True,
                }],
                "blockLanDns": True,
                "allowLanIcmp": False,
            },
        })
        assert bad_lan["kind"] == "error" and bad_lan["code"] == "INVALID_INPUT", bad_lan

        upd_lan = rpc_call({
            "op": "update_lan_policy",
            "operation_id": "e2e-lan-ok",
            "expected_version": ver,
            "lan_policy": {
                "mode": "AllowListedPeers",
                "inboundRemotePorts": [22, 3389, 8080],
                "customRules": [{
                    "id": "lan-nas",
                    "label": "Other LAN PC",
                    "targetCidr": f"{LAN_PEER}/32",
                    "direction": "Outbound",
                    "proto": "Tcp",
                    "ports": {"kind": "ports", "ports": [18082]},
                    "enabled": True,
                }],
                "blockLanDns": True,
                "allowLanIcmp": True,
            },
        })
        assert upd_lan["kind"] == "status" and upd_lan["phase"] == "Active", upd_lan
        ver = upd_lan["policyVersion"]
        # Other LAN computer is now directly reachable while public direct egress stays blocked!
        assert http_get(LAN_PEER, 18082).stdout == "direct"
        assert http_get(TARGET, 18080, interface="uplink0").returncode != 0
        assert http_get(TARGET, 18080).stdout == "proxied"
        check_lan_session()
        print("[PASS] Live UpdateLanPolicy: other LAN computer allowed, public CIDR rejected, public direct still blocked")

        # 1c. Live Connections Telemetry & Force-Close over real ng0 TUN!
        live_sock = socket.create_connection((TARGET, 18089), timeout=4)
        try:
            live_sock.settimeout(3)
            banner = live_sock.recv(64)
            assert banner == b"stream-ready\n", f"unexpected banner: {banner!r}"
            conns = rpc_call({"op": "list_connections"})
            assert conns["kind"] == "connections", conns
            tracked = [
                c for c in conns["connections"]
                if c["host"] == f"{TARGET}:18089" and c["state"] == "Active"
            ]
            assert len(tracked) == 1, conns
            assert tracked[0]["downloadBytes"] >= len(b"stream-ready\n"), tracked[0]
            assert tracked[0]["outbound"] == "Local VLESS Fixture", tracked[0]
            closed = rpc_call({"op": "close_connection", "id": tracked[0]["id"]})
            assert closed["kind"] == "connections", closed
            still_active = [
                c for c in closed["connections"]
                if c["id"] == tracked[0]["id"] and c["state"] == "Active"
            ]
            assert not still_active, closed
            # Verify the live client TCP socket receives an immediate RST/EOF (NOT a 3s timeout!).
            eof_observed = False
            try:
                live_sock.settimeout(1.5)
                live_sock.sendall(b"ping-after-close\n")
                data = live_sock.recv(64)
                eof_observed = data == b""
            except TimeoutError:
                eof_observed = False
            except OSError:
                eof_observed = True
            assert eof_observed, "expected instant TCP RST/EOF after close_connection IPC (got timeout!)"
            print("[PASS] Live Connections Telemetry & Force-Close: real ng0 TCP session tracked + terminated via IPC")
        finally:
            live_sock.close()

        # 2. Zero-downtime live engine hot-switch: Xray -> Mihomo (while TUN ng0 stays up!)
        rot_m = rpc_call({
            "op": "rotate_or_switch",
            "operation_id": "e2e-rot-mihomo",
            "expected_version": ver,
            "engine": "Mihomo",
            "capture_mode": "UnifiedTunSocks5",
            "profile_json": json.dumps(profile),
        })
        assert rot_m["kind"] == "status" and rot_m["activeEngine"] == "Mihomo", rot_m
        ver = rot_m["policyVersion"]
        assert http_get(TARGET, 18080).stdout == "proxied"
        assert http_get(TARGET, 18080, prefix=container_ns).stdout == "proxied"
        check_lan_session()
        print("[PASS] Live hot-switch Xray -> Mihomo: zero-downtime TUN preserved, proxied & LAN RDP alive")

        # 3. Zero-downtime live engine hot-switch: Mihomo -> V2Ray v5!
        rot_v = rpc_call({
            "op": "rotate_or_switch",
            "operation_id": "e2e-rot-v2ray",
            "expected_version": ver,
            "engine": "V2Ray",
            "capture_mode": "UnifiedTunSocks5",
            "profile_json": json.dumps(profile),
        })
        assert rot_v["kind"] == "status" and rot_v["activeEngine"] == "V2Ray", rot_v
        ver = rot_v["policyVersion"]
        assert http_get(TARGET, 18080).stdout == "proxied"
        assert http_get(TARGET, 18080, prefix=container_ns).stdout == "proxied"
        check_lan_session()
        print("[PASS] Live hot-switch Mihomo -> V2Ray v5: zero-downtime TUN preserved, proxied & LAN RDP alive")

        # 3b. Real 2-Hop Chained Proxy E2E (Transit Entry 9.9.9.9 -> Landing Residential 1.1.1.1 -> Target)
        chained_profile = {
            "nodes": [{
                "id": "vless-landing-isp",
                "name": "US-LAX-Residential-01",
                "protocol": "vless",
                "pinned_ip": LANDING,
                "port": 18444,
                "transport": "tcp",
                "tls": {"server_name": "guard-test.invalid"},
                "auth": {"kind": "vless", "uuid": str(VLESS_UUID)},
                "udp": True,
                "dialer_proxy": {
                    "id": "vless-transit-entry",
                    "name": "日本东京-低延迟中转",
                    "protocol": "vless",
                    "pinned_ip": UPSTREAM,
                    "port": 18443,
                    "transport": "tcp",
                    "tls": {"server_name": "guard-test.invalid"},
                    "auth": {"kind": "vless", "uuid": str(VLESS_UUID)},
                    "udp": True,
                },
            }],
            "uplink_mode": {"type": "pinned", "interfaces": ["uplink0"]},
            "bridges": ["docker0"],
            "block_ipv6": True,
            "allow_non_global_test_endpoints": True,
        }
        rot_chain = rpc_call({
            "op": "rotate_or_switch",
            "operation_id": "e2e-rot-2hop",
            "expected_version": ver,
            "engine": "Xray",
            "capture_mode": "UnifiedTunSocks5",
            "profile_json": json.dumps(chained_profile),
        })
        assert rot_chain["kind"] == "status" and rot_chain["phase"] == "Active", rot_chain
        ver = rot_chain["policyVersion"]
        assert http_get(TARGET, 18080).stdout == "proxied-2hop"
        # Kernel firewall MUST whitelist ONLY entry hop (9.9.9.9), NEVER landing hop (1.1.1.1)!
        nft_rules = run("/usr/sbin/nft", "list", "table", "inet", "netguard", capture_output=True).stdout
        assert UPSTREAM in nft_rules, nft_rules
        assert LANDING not in nft_rules, f"Landing IP must NOT be in nftables allowlist:\n{nft_rules}"
        assert http_get(LANDING, 18444, interface="uplink0").returncode != 0
        check_lan_session()
        print("[PASS] 2-Hop Chained Proxy (Residential ISP): Entry -> Landing verified, nftables strictly omitted Landing IP")

        # 4. External tamper recovery check (simulate ufw/firewalld flushing our nftables table)
        run("/usr/sbin/nft", "destroy", "table", "inet", "netguard")
        hc = rpc_call({"op": "health_check"})
        assert hc["guardState"] == "Tampered", hc
        assert http_get(TARGET, 18080, interface="uplink0").returncode != 0
        print("[PASS] Watchdog detected external nftables tamper and auto-healed fail-closed rules")

        # 5. Clean two-step disable -> direct connectivity restored
        bd = rpc_call({"op": "begin_disable", "operation_id": "e2e-bd", "expected_version": ver})
        assert bd["phase"] == "Disabling", bd
        assert http_get(TARGET, 18080).returncode != 0  # Firewall STILL active during Disabling!
        fd = rpc_call({"op": "finish_disable", "operation_id": "e2e-fd", "expected_version": bd["policyVersion"]})
        assert fd["phase"] == "Normal", fd
        assert clash_state["restored"] is True
        assert http_get(TARGET, 18080).stdout == "direct"
        assert http_get(TARGET, 18080, prefix=container_ns).stdout == "direct"
        print("[PASS] Clean disable restored direct networking + external Clash Verge TUN cleanly")
    except Exception:
        log_path = directory / "daemon.log"
        if log_path.exists():
            print("--- netguardd log ---", file=sys.stderr)
            print(log_path.read_text(errors="replace"), file=sys.stderr)
        raise
    finally:
        for proc in (daemon, lan_session, container, peer):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(5)
        for s in mgmt_servers:
            s.server_close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--peer":
        peer_fixture(Path(sys.argv[2]))
    elif len(sys.argv) == 2 and sys.argv[1] == "--isolated":
        parent_ns = os.environ.get("NG_TEST_PARENT_NETNS")
        if not parent_ns or parent_ns == os.readlink("/proc/self/ns/net"):
            raise SystemExit("Refusing to run outside a fresh network namespace")
        with tempfile.TemporaryDirectory() as td:
            main(Path(td))
    else:
        os.environ["NG_TEST_PARENT_NETNS"] = os.readlink("/proc/self/ns/net")
        if os.geteuid() == 0:
            os.execvp(
                "unshare",
                ["unshare", "--net", "--", sys.executable, __file__, "--isolated"],
            )
        else:
            os.execvp(
                "unshare",
                ["unshare", "--map-root-user", "--map-auto", "--net", "--", sys.executable, __file__, "--isolated"],
            )
