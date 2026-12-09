#!/usr/bin/env python3
"""Linux network-namespace end-to-end TUN integration test for MeshGuard.

Creates two isolated Linux network namespaces connected by a veth pair and
exercises a real 2-node userspace WireGuard TUN mesh end-to-end:
  1. Keygen & strict mutual Ed25519 trust via `authorized_keys/` (NO --open),
     plus a negative check verifying an untrusted third node is rejected.
  2. IPv4 TUN-to-TUN data plane: `mg0` configuration (`10.99.0.0/16`),
     WireGuard handshake, bidirectional ICMPv4 ping, bidirectional 16 KiB TCP
     stream echo (multi-MTU segmentation), and UDP datagram echo.
  3. IPv6 TUN-to-TUN data plane (P0-3 regression guard): `fd99:6d67::/64`
     address assignment on `mg0`, bidirectional ICMPv6 ping, bidirectional
     16 KiB TCPv6 stream echo, and UDPv6 datagram echo.
  4. Control socket, `meshguard status` CLI, `SIGHUP` live trust reload with
     continued IPv4+IPv6 traffic, and clean `SIGTERM` shutdown (exit code 0 +
     control socket removal).

Requires Linux with root privileges (CAP_NET_ADMIN / CAP_SYS_ADMIN) and
`/dev/net/tun`. Designed for GitHub Actions `ubuntu-latest` (`sudo`) and
privileged Docker containers (`--privileged --device=/dev/net/tun`).
"""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

IPV4_NET = ipaddress.IPv4Network("10.99.0.0/16")
IPV6_NET = ipaddress.IPv6Network("fd99:6d67::/64")

UNDERLAY_IP_A = "10.200.0.1"
UNDERLAY_IP_B = "10.200.0.2"
GOSSIP_PORT = 51821
UNTRUSTED_PORT = 51822
TCP_PAYLOAD_BYTES = 16384
UDP_PAYLOAD_BYTES = 512

TCP_SERVER_CODE = r"""
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
addr, port, expected = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
with socket.socket(fam, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(10.0)
    s.bind((addr, port))
    s.listen(1)
    print("READY", flush=True)
    conn, _ = s.accept()
    with conn:
        conn.settimeout(10.0)
        buf = bytearray()
        while len(buf) < expected:
            chunk = conn.recv(expected - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        conn.sendall(buf)
"""

TCP_CLIENT_CODE = r"""
import hashlib, socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
addr, port, size = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
payload = bytes((i * 31 + 17) & 0xFF for i in range(size))
with socket.socket(fam, socket.SOCK_STREAM) as s:
    s.settimeout(10.0)
    s.connect((addr, port))
    s.sendall(payload)
    buf = bytearray()
    while len(buf) < size:
        chunk = s.recv(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
if bytes(buf) != payload:
    raise SystemExit(f"TCP echo mismatch: sent {len(payload)} bytes, got {len(buf)} bytes")
print(f"OK {len(buf)} sha256={hashlib.sha256(buf).hexdigest()[:12]}", flush=True)
"""

UDP_SERVER_CODE = r"""
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
addr, port = sys.argv[2], int(sys.argv[3])
with socket.socket(fam, socket.SOCK_DGRAM) as s:
    s.settimeout(10.0)
    s.bind((addr, port))
    print("READY", flush=True)
    while True:
        data, peer = s.recvfrom(4096)
        s.sendto(data, peer)
"""

UDP_CLIENT_CODE = r"""
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
addr, port, size = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
payload = bytes((i * 73 + 11) & 0xFF for i in range(size))
with socket.socket(fam, socket.SOCK_DGRAM) as s:
    s.settimeout(2.0)
    for attempt in range(3):
        s.sendto(payload, (addr, port))
        try:
            data, _ = s.recvfrom(4096)
            if data != payload:
                raise SystemExit(f"UDP echo mismatch: sent {len(payload)}, got {len(data)}")
            print(f"OK {len(data)}", flush=True)
            sys.exit(0)
        except socket.timeout:
            if attempt == 2:
                raise SystemExit("UDP echo timed out after 3 attempts")
"""


def run(cmd, env=None, check=True, timeout=15):
    return subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )


def clean_env(config_dir: Path, control_path: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MESHGUARD_")}
    env["MESHGUARD_CONFIG_DIR"] = str(config_dir)
    env["MESHGUARD_CONTROL_PATH"] = str(control_path)
    return env


def enable_ipv6_in_netns(ns: str) -> None:
    # Ensure IPv6 is enabled inside the isolated namespace without requiring `sysctl`.
    code = (
        "from pathlib import Path\n"
        "for p in ('/proc/sys/net/ipv6/conf/all/disable_ipv6', "
        "'/proc/sys/net/ipv6/conf/default/disable_ipv6'):\n"
        "    try:\n"
        "        Path(p).write_text('0\\n')\n"
        "    except OSError:\n"
        "        pass\n"
    )
    run(["ip", "netns", "exec", ns, sys.executable, "-c", code], check=False, timeout=5)


def setup_netns(ns_a: str, ns_b: str, veth_a: str, veth_b: str) -> None:
    cleanup_netns(ns_a, ns_b, veth_a)
    run(["ip", "netns", "add", ns_a])
    run(["ip", "netns", "add", ns_b])
    run(["ip", "link", "add", veth_a, "type", "veth", "peer", "name", veth_b])
    run(["ip", "link", "set", veth_a, "netns", ns_a])
    run(["ip", "link", "set", veth_b, "netns", ns_b])
    for ns, dev, cidr in (
        (ns_a, veth_a, f"{UNDERLAY_IP_A}/24"),
        (ns_b, veth_b, f"{UNDERLAY_IP_B}/24"),
    ):
        enable_ipv6_in_netns(ns)
        run(["ip", "-n", ns, "link", "set", "lo", "up"])
        run(["ip", "-n", ns, "addr", "add", cidr, "dev", dev])
        run(["ip", "-n", ns, "link", "set", dev, "up"])

    # Sanity-check underlay connectivity across the veth pair.
    chk = run(
        ["ip", "netns", "exec", ns_b, "ping", "-4", "-c", "1", "-W", "2", UNDERLAY_IP_A],
        check=False,
        timeout=5,
    )
    if chk.returncode != 0:
        raise RuntimeError(f"veth underlay ping failed: {chk.stdout} {chk.stderr}")


def cleanup_netns(ns_a: str, ns_b: str, veth_a: str) -> None:
    for ns in (ns_a, ns_b):
        subprocess.run(["ip", "netns", "del", ns], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "link", "del", veth_a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def get_mg_ipv4(ns: str):
    r = run(["ip", "-n", ns, "-4", "addr", "show", "dev", "mg0"], check=False, timeout=5)
    if r.returncode != 0:
        return None
    m = re.search(r"\binet\s+([0-9.]+)/\d+", r.stdout)
    return m.group(1) if m else None


def get_mg_ipv6(ns: str):
    r = run(
        ["ip", "-n", ns, "-6", "addr", "show", "dev", "mg0", "scope", "global"],
        check=False,
        timeout=5,
    )
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        if "inet6 " in line and "tentative" not in line:
            m = re.search(r"\binet6\s+([0-9a-fA-F:]+)/\d+", line)
            if m:
                addr = m.group(1)
                if ipaddress.IPv6Address(addr) in IPV6_NET:
                    return addr
    return None


def control_query(sock_path: Path, command: str = "STATUS") -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect(str(sock_path))
        s.sendall((command + "\n").encode("utf-8"))
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(8192)
            if not chunk:
                break
            data += chunk
    if not data:
        raise RuntimeError(f"empty control response from {sock_path}")
    return json.loads(data.decode("utf-8"))


def stop_proc(proc: subprocess.Popen, expect_zero: bool = False, name: str = "process") -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            rc = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            if expect_zero:
                raise AssertionError(f"{name} did not exit on SIGTERM within 5s (had to SIGKILL)")
            return
    else:
        rc = proc.returncode
    if expect_zero and rc != 0:
        raise AssertionError(f"{name} exited with code {rc} after SIGTERM (expected 0)")


def wait_ready_line(proc: subprocess.Popen, timeout: float, label: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"{label} exited early ({proc.returncode}): {err}")
        remaining = max(0.05, deadline - time.monotonic())
        rlist, _, _ = select.select([proc.stdout], [], [], min(0.2, remaining))
        if rlist:
            line = proc.stdout.readline()
            if line.strip() == "READY":
                return
            if not line:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"{label} closed stdout before READY: {err}")
    raise RuntimeError(f"timed out waiting for {label} READY")


def run_tcp_echo(ns_srv: str, ns_cli: str, family: str, target_ip: str, port: int, size: int) -> str:
    srv = subprocess.Popen(
        [
            "ip", "netns", "exec", ns_srv,
            sys.executable, "-u", "-c", TCP_SERVER_CODE,
            family, target_ip, str(port), str(size),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_ready_line(srv, 5.0, f"TCPv{family} server on {target_ip}:{port}")
        cli = run(
            [
                "ip", "netns", "exec", ns_cli,
                sys.executable, "-u", "-c", TCP_CLIENT_CODE,
                family, target_ip, str(port), str(size),
            ],
            check=False,
            timeout=15,
        )
        srv_out, srv_err = srv.communicate(timeout=5)
        if cli.returncode != 0:
            raise AssertionError(
                f"TCPv{family} client failed ({ns_cli} -> {target_ip}:{port}): "
                f"stdout={cli.stdout!r} stderr={cli.stderr!r} srv_err={srv_err!r}"
            )
        if srv.returncode != 0:
            raise AssertionError(
                f"TCPv{family} server exited {srv.returncode}: stdout={srv_out!r} stderr={srv_err!r}"
            )
        return cli.stdout.strip()
    finally:
        stop_proc(srv, expect_zero=False)


def run_udp_echo(ns_srv: str, ns_cli: str, family: str, target_ip: str, port: int, size: int) -> str:
    srv = subprocess.Popen(
        [
            "ip", "netns", "exec", ns_srv,
            sys.executable, "-u", "-c", UDP_SERVER_CODE,
            family, target_ip, str(port),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_ready_line(srv, 5.0, f"UDPv{family} server on {target_ip}:{port}")
        cli = run(
            [
                "ip", "netns", "exec", ns_cli,
                sys.executable, "-u", "-c", UDP_CLIENT_CODE,
                family, target_ip, str(port), str(size),
            ],
            check=False,
            timeout=15,
        )
        if cli.returncode != 0:
            srv.terminate()
            _, srv_err = srv.communicate(timeout=3)
            raise AssertionError(
                f"UDPv{family} client failed ({ns_cli} -> {target_ip}:{port}): "
                f"stdout={cli.stdout!r} stderr={cli.stderr!r} srv_err={srv_err!r}"
            )
        return cli.stdout.strip()
    finally:
        stop_proc(srv, expect_zero=False)


def assert_ping(ns: str, family: str, target_ip: str, count: int = 3) -> None:
    flag = "-6" if family == "6" else "-4"
    r = run(
        ["ip", "netns", "exec", ns, "ping", flag, "-c", str(count), "-i", "0.2", "-W", "2", target_ip],
        check=False,
        timeout=10,
    )
    if r.returncode != 0:
        raise AssertionError(
            f"ping {flag} from {ns} to {target_ip} failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}"
        )


def dump_logs(log_paths: dict) -> None:
    for name, path in log_paths.items():
        if path.exists():
            lines = path.read_text(errors="replace").splitlines()
            tail = "\n".join(lines[-40:])
            print(f"--- {name} log (last 40 lines) ---\n{tail}\n", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description="Linux netns IPv4+IPv6 TUN E2E test for MeshGuard")
    ap.add_argument("--binary", required=True, help="Path to meshguard binary")
    ap.add_argument("--timeout", type=float, default=30.0, help="Handshake/startup timeout in seconds")
    ap.add_argument(
        "--wait-rekey",
        action="store_true",
        help="Optional 130s soak verifying continuous IPv4+IPv6 TUN traffic across 120s rekey",
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="Print detailed progress")
    args = ap.parse_args()

    if not sys.platform.startswith("linux"):
        print("error: test-tun-e2e.py requires Linux", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("error: test-tun-e2e.py must run as root (e.g. via sudo or privileged container)", file=sys.stderr)
        return 2
    if not Path("/dev/net/tun").exists():
        print("error: /dev/net/tun is unavailable", file=sys.stderr)
        return 2

    binary = Path(args.binary).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"error: meshguard binary not executable: {binary}", file=sys.stderr)
        return 2
    for tool in ("ip", "ping"):
        if shutil.which(tool) is None:
            print(f"error: required tool not found in PATH: {tool}", file=sys.stderr)
            return 2

    t_start = time.monotonic()
    pid = os.getpid()
    ns_a = f"mg-e2e-a-{pid}"
    ns_b = f"mg-e2e-b-{pid}"
    veth_a = f"mga{pid % 100000}"
    veth_b = f"mgb{pid % 100000}"

    def log(msg: str) -> None:
        elapsed = time.monotonic() - t_start
        print(f"[{elapsed:5.2f}s] {msg}", flush=True)

    with tempfile.TemporaryDirectory(prefix="mg-tun-e2e-") as tmp:
        root = Path(tmp)
        dir_a = root / "node-a"
        dir_b = root / "node-b"
        dir_c = root / "node-c-untrusted"
        sock_a = root / "ctrl-a.sock"
        sock_b = root / "ctrl-b.sock"
        sock_c = root / "ctrl-c.sock"
        log_a_path = root / "node-a.log"
        log_b_path = root / "node-b.log"
        log_c_path = root / "node-c.log"

        env_a = clean_env(dir_a, sock_a)
        env_b = clean_env(dir_b, sock_b)
        env_c = clean_env(dir_c, sock_c)

        proc_a = None
        proc_b = None
        proc_c = None
        log_files = []

        try:
            log("Setting up isolated network namespaces + veth pair...")
            setup_netns(ns_a, ns_b, veth_a, veth_b)

            # ── 1. Keygen & strict mutual Ed25519 trust (NO --open) ──
            log("1/4 Keygen & mutual Ed25519 trust exchange (fail-closed, no --open)...")
            for label, env in (("node-a", env_a), ("node-b", env_b), ("node-c", env_c)):
                r = run([str(binary), "keygen"], env=env, check=False)
                if r.returncode != 0:
                    raise RuntimeError(f"keygen failed for {label}: {r.stdout} {r.stderr}")

            pub_a = dir_a / "identity.pub"
            pub_b = dir_b / "identity.pub"
            assert pub_a.is_file() and pub_b.is_file(), "identity.pub missing after keygen"

            run([str(binary), "trust", str(pub_b), "--name", "node-b"], env=env_a)
            run([str(binary), "trust", str(pub_a), "--name", "node-a"], env=env_b)
            # Untrusted Node C trusts Node A, but Node A does NOT trust Node C.
            run([str(binary), "trust", str(pub_a), "--name", "node-a"], env=env_c)

            assert (dir_a / "authorized_keys" / "node-b.pub").is_file()
            assert (dir_b / "authorized_keys" / "node-a.pub").is_file()

            # Start Node A and Node B without --open.
            fa = open(log_a_path, "w")
            fb = open(log_b_path, "w")
            log_files.extend((fa, fb))

            cmd_a = [
                "ip", "netns", "exec", ns_a,
                str(binary), "up",
                "--announce", UNDERLAY_IP_A,
                "--gossip-port", str(GOSSIP_PORT),
                "--control-path", str(sock_a),
            ]
            cmd_b = [
                "ip", "netns", "exec", ns_b,
                str(binary), "up",
                "--announce", UNDERLAY_IP_B,
                "--seed", f"{UNDERLAY_IP_A}:{GOSSIP_PORT}",
                "--gossip-port", str(GOSSIP_PORT),
                "--control-path", str(sock_b),
            ]

            proc_a = subprocess.Popen(cmd_a, env=env_a, stdout=fa, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + args.timeout
            while time.monotonic() < deadline:
                if proc_a.poll() is not None:
                    raise RuntimeError(f"node-a exited early with code {proc_a.returncode}")
                if sock_a.exists() and get_mg_ipv4(ns_a) and get_mg_ipv6(ns_a):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("timed out waiting for node-a mg0 + control socket")

            proc_b = subprocess.Popen(cmd_b, env=env_b, stdout=fb, stderr=subprocess.STDOUT)

            ip4_a = ip4_b = ip6_a = ip6_b = None
            while time.monotonic() < deadline:
                if proc_a.poll() is not None:
                    raise RuntimeError(f"node-a exited early with code {proc_a.returncode}")
                if proc_b.poll() is not None:
                    raise RuntimeError(f"node-b exited early with code {proc_b.returncode}")

                ip4_a = get_mg_ipv4(ns_a)
                ip4_b = get_mg_ipv4(ns_b)
                ip6_a = get_mg_ipv6(ns_a)
                ip6_b = get_mg_ipv6(ns_b)
                if ip4_a and ip4_b and ip6_a and ip6_b and sock_a.exists() and sock_b.exists():
                    try:
                        st_a = control_query(sock_a, "STATUS")
                        st_b = control_query(sock_b, "STATUS")
                    except OSError:
                        st_a = st_b = None
                    if (
                        st_a and st_b
                        and st_a.get("peers", {}).get("alive") == 1
                        and st_b.get("peers", {}).get("alive") == 1
                    ):
                        probe = run(
                            ["ip", "netns", "exec", ns_b, "ping", "-4", "-c", "1", "-W", "1", ip4_a],
                            check=False,
                            timeout=5,
                        )
                        if probe.returncode == 0:
                            break
                time.sleep(0.15)
            else:
                raise RuntimeError(
                    f"timed out waiting for TUN handshake "
                    f"(ip4_a={ip4_a}, ip4_b={ip4_b}, ip6_a={ip6_a}, ip6_b={ip6_b})"
                )

            assert ipaddress.IPv4Address(ip4_a) in IPV4_NET
            assert ipaddress.IPv4Address(ip4_b) in IPV4_NET
            assert ip4_a != ip4_b, f"mesh IPv4 collision: {ip4_a}"
            assert ipaddress.IPv6Address(ip6_a) in IPV6_NET
            assert ipaddress.IPv6Address(ip6_b) in IPV6_NET
            assert ip6_a != ip6_b, f"mesh IPv6 collision: {ip6_a}"

            log_a_txt = log_a_path.read_text(errors="replace")
            log_b_txt = log_b_path.read_text(errors="replace")
            assert "trust: 1 authorized peer(s)" in log_a_txt, "node-a did not enable authorized_keys trust"
            assert "trust: 1 authorized peer(s)" in log_b_txt, "node-b did not enable authorized_keys trust"
            assert "trust: OPEN" not in log_a_txt and "trust: OPEN" not in log_b_txt

            log(f"  TUN up & mutual trust verified: A=({ip4_a}, {ip6_a}) <-> B=({ip4_b}, {ip6_b})")

            # Negative trust test: untrusted Node C tries to join Node A and must be rejected.
            fc = open(log_c_path, "w")
            log_files.append(fc)
            proc_c = subprocess.Popen(
                [
                    "ip", "netns", "exec", ns_b,
                    str(binary), "up", "--no-tun",
                    "--announce", UNDERLAY_IP_B,
                    "--seed", f"{UNDERLAY_IP_A}:{GOSSIP_PORT}",
                    "--gossip-port", str(UNTRUSTED_PORT),
                    "--control-path", str(sock_c),
                ],
                env=env_c,
                stdout=fc,
                stderr=subprocess.STDOUT,
            )
            c_deadline = time.monotonic() + 5.0
            while time.monotonic() < c_deadline and not sock_c.exists():
                if proc_c.poll() is not None:
                    raise RuntimeError(f"untrusted node-c exited early with code {proc_c.returncode}")
                time.sleep(0.05)
            assert sock_c.exists(), "untrusted node-c control socket did not come up"
            time.sleep(1.5)
            st_a_after_c = control_query(sock_a, "STATUS")
            st_c = control_query(sock_c, "STATUS")
            assert st_a_after_c["peers"]["alive"] == 1, f"node-a admitted untrusted peer: {st_a_after_c}"
            assert st_c["peers"]["alive"] == 0, f"untrusted node-c unexpectedly joined mesh: {st_c}"
            stop_proc(proc_c, expect_zero=True, name="node-c")
            proc_c = None
            assert not sock_c.exists(), "node-c control socket not cleaned up after SIGTERM"
            log("  Untrusted peer rejection verified (node-c refused by node-a)")

            # ── 2. IPv4 TUN-to-TUN connectivity ──
            log("2/4 Verifying IPv4 TUN-to-TUN (bidirectional ping + 16 KiB TCP + UDP)...")
            assert_ping(ns_b, "4", ip4_a, count=3)
            assert_ping(ns_a, "4", ip4_b, count=3)
            tcp4_fwd = run_tcp_echo(ns_a, ns_b, "4", ip4_a, 19401, TCP_PAYLOAD_BYTES)
            tcp4_rev = run_tcp_echo(ns_b, ns_a, "4", ip4_b, 19402, TCP_PAYLOAD_BYTES)
            udp4 = run_udp_echo(ns_a, ns_b, "4", ip4_a, 19403, UDP_PAYLOAD_BYTES)
            if args.verbose:
                log(f"  IPv4 TCP B->A: {tcp4_fwd}; A->B: {tcp4_rev}; UDP B->A: {udp4}")
            log("  IPv4 TUN-to-TUN passed (ICMPv4 + bidirectional TCP + UDP)")

            # ── 3. IPv6 TUN-to-TUN connectivity (P0-3 regression guard) ──
            log("3/4 Verifying IPv6 TUN-to-TUN (bidirectional ping6 + 16 KiB TCPv6 + UDPv6)...")
            assert_ping(ns_b, "6", ip6_a, count=3)
            assert_ping(ns_a, "6", ip6_b, count=3)
            tcp6_fwd = run_tcp_echo(ns_a, ns_b, "6", ip6_a, 19601, TCP_PAYLOAD_BYTES)
            tcp6_rev = run_tcp_echo(ns_b, ns_a, "6", ip6_b, 19602, TCP_PAYLOAD_BYTES)
            udp6 = run_udp_echo(ns_a, ns_b, "6", ip6_a, 19603, UDP_PAYLOAD_BYTES)
            if args.verbose:
                log(f"  IPv6 TCP B->A: {tcp6_fwd}; A->B: {tcp6_rev}; UDP B->A: {udp6}")
            log("  IPv6 TUN-to-TUN passed (ICMPv6 + bidirectional TCPv6 + UDPv6)")

            # ── 4. Control socket, `meshguard status`, SIGHUP reload & clean SIGTERM ──
            log("4/4 Verifying `meshguard status`, SIGHUP trust reload & clean SIGTERM shutdown...")
            for label, ns, env, expected_ip4, sock_path in (
                ("node-a", ns_a, env_a, ip4_a, sock_a),
                ("node-b", ns_b, env_b, ip4_b, sock_b),
            ):
                st_cli = run(["ip", "netns", "exec", ns, str(binary), "status"], env=env, check=False)
                if st_cli.returncode != 0:
                    raise AssertionError(f"`meshguard status` failed for {label}: {st_cli.stdout} {st_cli.stderr}")
                assert "meshguard is running." in st_cli.stdout, f"unexpected status stdout for {label}: {st_cli.stdout}"
                assert f"mesh IP: {expected_ip4}" in st_cli.stdout, f"missing mesh IP in status for {label}: {st_cli.stdout}"
                assert "peers: 1 alive" in st_cli.stdout, f"missing alive peer in status for {label}: {st_cli.stdout}"

                st_json = control_query(sock_path, "STATUS")
                assert st_json.get("running") is True, f"bad STATUS JSON for {label}: {st_json}"
                assert st_json.get("mesh_ip") == expected_ip4, f"mesh_ip mismatch for {label}: {st_json}"
                assert st_json.get("peers", {}).get("alive") == 1, f"peers.alive != 1 for {label}: {st_json}"

            # SIGHUP live trust reload on Node A
            prior_len = len(log_a_path.read_text(errors="replace"))
            proc_a.send_signal(signal.SIGHUP)
            reload_deadline = time.monotonic() + 5.0
            reloaded = False
            while time.monotonic() < reload_deadline:
                if proc_a.poll() is not None:
                    raise AssertionError(f"node-a crashed on SIGHUP (rc={proc_a.returncode})")
                new_log = log_a_path.read_text(errors="replace")[prior_len:]
                if "trust reloaded:" in new_log:
                    reloaded = True
                    break
                time.sleep(0.05)
            assert reloaded, "node-a did not log `trust reloaded:` within 5s after SIGHUP"

            # Confirm both IPv4 and IPv6 tunnels remain healthy after SIGHUP reload.
            assert_ping(ns_b, "4", ip4_a, count=2)
            assert_ping(ns_b, "6", ip6_a, count=2)
            log("  `meshguard status` and SIGHUP live trust reload verified")

            if args.wait_rekey:
                log("Optional --wait-rekey soak: verifying IPv4+IPv6 across 120s tunnel rekey...")
                rekey_end = time.monotonic() + 130.0
                while time.monotonic() < rekey_end:
                    assert_ping(ns_b, "4", ip4_a, count=1)
                    assert_ping(ns_b, "6", ip6_a, count=1)
                    time.sleep(5.0)
                log("  130s live rekey soak passed")

            # Clean SIGTERM shutdown & socket cleanup
            stop_proc(proc_a, expect_zero=True, name="node-a")
            proc_a = None
            stop_proc(proc_b, expect_zero=True, name="node-b")
            proc_b = None

            assert not sock_a.exists(), f"node-a control socket left behind: {sock_a}"
            assert not sock_b.exists(), f"node-b control socket left behind: {sock_b}"
            log("  Clean SIGTERM shutdown (rc=0) & control socket cleanup verified")
            log("ALL Linux netns TUN E2E checks PASSED!")
            return 0

        except Exception:
            for f in log_files:
                try:
                    f.flush()
                except Exception:
                    pass
            dump_logs({"node-a": log_a_path, "node-b": log_b_path, "node-c": log_c_path})
            raise
        finally:
            for p in (proc_c, proc_b, proc_a):
                stop_proc(p, expect_zero=False)
            for f in log_files:
                try:
                    f.close()
                except Exception:
                    pass
            cleanup_netns(ns_a, ns_b, veth_a)


if __name__ == "__main__":
    sys.exit(main())
