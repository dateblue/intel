"""Prove that the real OUTPUT rule recovers host replies without moving original flows.

Run in its own empty namespace. The peer owns two off-subnet addresses per
family. There is no host route to any of them, only the main default via
the veth peer and the higher-priority TUN default installed by sb-rust.
"""
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time

from linux_lan_dns import run, stop, tables

SCRIPT = Path(__file__).resolve()
HOSTS = ("192.168.10.2", "2001:db8:10::2")
PEERS = (("198.51.100.9", "198.51.100.19"), ("2001:db8:20::9", "2001:db8:20::19"))
MESSAGE = b"return-path-test"
PAYLOAD = bytes(range(256)) * 80


def remote(proto, src, host, port):
    tcp = proto == "tcp"
    af = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(af, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.bind((src, 0))
        s.connect((host, int(port)))
        s.sendall(MESSAGE)
        if tcp:
            s.shutdown(socket.SHUT_WR)
            with s.makefile("rb") as f:
                assert f.read() == PAYLOAD
        else:
            assert s.recv(1024) == MESSAGE


def echo(into, h, src, proto, port):
    af = socket.AF_INET6 if ":" in h else socket.AF_INET
    tcp = proto == "tcp"
    with socket.socket(af, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.settimeout(6)
        # TCP deliberately has no address or SO_BINDTODEVICE constraint.
        # UDP binds the service IP to keep the conntrack tuple stable.
        server.bind((("::" if af == socket.AF_INET6 else "0.0.0.0") if tcp else h, port))
        if tcp:
            server.listen()
        with sp.Popen([*into, sys.executable, "-B", str(SCRIPT), "client",
                       proto, src, h, str(port)]) as p:
            try:
                if tcp:
                    conn, addr = server.accept()
                    with conn:
                        conn.settimeout(4)
                        assert addr[0] == src
                        with conn.makefile("rb") as f:
                            assert f.read() == MESSAGE
                        conn.sendall(PAYLOAD)
                else:
                    data, addr = server.recvfrom(1024)
                    assert data == MESSAGE and addr[0] == src
                    server.sendto(data, addr)
                assert p.wait(timeout=6) == 0
            finally:
                if p.poll() is None:
                    p.kill()


def names():
    return [line.split()[-1] for line in run("nft", "list", "tables").splitlines()
            if line.startswith("table inet sb_rust_reply_")]


def counter(chain="local_reply"):
    table, = names()
    rules = run("nft", "list", "chain", "inet", table, chain)
    hit = re.search(r"counter packets (\d+)", rules)
    assert hit, rules
    return int(hit[1])


def check(into, index):
    for family, (h, remotes) in enumerate(zip(HOSTS, PEERS)):
        flag = ("-4", "-6")[family]
        src = remotes[index]
        # 'ip route get' never passes OUTPUT. The policy itself must be
        # unchanged; only a real tracked reply may be routed around the TUN.
        args = ("ip", flag, "route", "get", src, "from", h)
        assert "dev sb-test" in run(*args, "ipproto", "tcp", "sport", "443", "dport", "41234")
        assert "dev br-lan" in run(*args, "mark", "2468")
        for proto, port in [("tcp", 443), ("tcp", 19983), ("udp", 38055)]:
            before = counter()
            echo(into, h, src, proto, port)
            assert counter() > before, (src, proto, port, "missing OUTPUT counter")
            print("PASS", src, proto, port, "wildcard TCP / bound UDP reply", flush=True)
        # A host-originated UDP request must not get the bypass mark.
        before = counter()
        af = socket.AF_INET6 if family else socket.AF_INET
        with socket.socket(af, socket.SOCK_DGRAM) as s:
            s.bind((h, 0))
            s.sendto(b"original", (src, 42055))
        assert counter() == before, "host-originated packet marked as a reply"


def forward_peer():
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.settimeout(8)
        server.bind(("192.168.10.1", 38881))
        server.listen()
        print("ready", flush=True)
        conn, addr = server.accept()
        with conn:
            conn.settimeout(5)
            assert addr[0] == "192.0.2.22"
            with conn.makefile("rb") as f:
                assert f.read() == MESSAGE
            conn.sendall(PAYLOAD)


def check_forward(lan):
    # Third isolated namespace as the external initiator. Only the TCP
    # reply from the actual DNAT backend may hit the new counter.
    wan = sp.Popen(["unshare", "--net", "sleep", "45"])
    try:
        pid = str(wan.pid)
        for _ in range(150):
            if os.stat("/proc/"+pid+"/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("missing external namespace")
        into = ("nsenter", "-t", pid, "-n", "--")
        run("ip", "link", "add", "wan-test", "type", "veth", "peer", "name", "outside")
        run("ip", "link", "set", "outside", "netns", pid)
        for ns, dev, addr in [((), "wan-test", "192.0.2.21/30"), (into, "outside", "192.0.2.22/30")]:
            run(*ns, "ip", "link", "set", dev, "up")
            run(*ns, "ip", "addr", "add", addr, "dev", dev)
        run(*lan, "ip", "route", "add", "192.0.2.20/30", "via", HOSTS[0])
        run("nft", "add", "table", "ip", "test_fwd")
        run("nft", "add", "chain", "ip", "test_fwd", "pre",
            "{ type nat hook prerouting priority -100; policy accept; }")
        run("nft", "add", "rule", "ip", "test_fwd", "pre", "iifname", '"wan-test"',
            "tcp", "dport", "38881", "dnat", "to", "192.168.10.1")
        before = counter("lan_reply")
        with sp.Popen([*lan, sys.executable, "-B", str(SCRIPT), "backend"],
                      stdout=sp.PIPE, text=True) as backend:
            assert backend.stdout.readline().strip() == "ready"
            run(*into, sys.executable, "-B", SCRIPT, "client", "tcp",
                "192.0.2.22", "192.0.2.21", "38881")
            assert backend.wait(timeout=9) == 0
        assert counter("lan_reply") > before, "forwarded TCP reply did not match"
        run("nft", "delete", "table", "ip", "test_fwd")
        run(*lan, "ip", "route", "del", "192.0.2.20/30")
        print("PASS tracked TCP port-forward reply from the configured LAN")
    finally:
        stop(wan)


def test(exe, work):
    if (os.geteuid() or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
            or [n for _, n in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Requires a fresh isolated netns, never run on a router")
    cfg = json.loads((SCRIPT.parents[1] / "examples/linux-lan-dns-test.json").read_text())
    cfg["dns"]["servers"][2]["inet6_range"] = "2001:db8:ffff::/48"
    f = work / "router.json"
    f.write_text(json.dumps(cfg))
    run(exe, "check", "-c", f)
    assert not names() and not tables()
    peer = sp.Popen(["unshare", "--net", "sleep", "240"])
    try:
        pid = str(peer.pid)
        for _ in range(150):
            if os.stat("/proc/"+pid+"/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("missing client namespace")
        into = ("nsenter", "-t", pid, "-n", "--")
        run("ip", "link", "add", "br-lan", "type", "veth", "peer", "name", "client0")
        run("ip", "link", "set", "client0", "netns", pid)
        for ns, dev, v4, v6 in [((), "br-lan", *HOSTS), (into, "client0", "192.168.10.1", "2001:db8:10::1")]:
            run(*ns, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=0",
                "net.ipv6.conf.default.disable_ipv6=0", "net.ipv6.conf."+dev+".disable_ipv6=0")
            run(*ns, "ip", "link", "set", "lo", "up")
            run(*ns, "ip", "link", "set", dev, "up")
            run(*ns, "ip", "addr", "add", v4+"/24", "dev", dev)
            run(*ns, "ip", "-6", "addr", "add", v6+"/64", "dev", dev, "nodad")
        for addr in PEERS[0]:
            run(*into, "ip", "addr", "add", addr+"/32", "dev", "lo")
        for addr in PEERS[1]:
            run(*into, "ip", "-6", "addr", "add", addr+"/128", "dev", "lo", "nodad")
        run("ip", "route", "add", "default", "via", "192.168.10.1", "dev", "br-lan")
        run("ip", "-6", "route", "add", "default", "via", "2001:db8:10::1", "dev", "br-lan")
        run("sysctl", "-q", "-w", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.br-lan.rp_filter=0")
        # Baseline: no TUN. Make sure the peer and the listeners work.
        for h, remotes in zip(HOSTS, PEERS):
            echo(into, h, remotes[0], "tcp", 443)
        core = sp.Popen([exe, "run", "-c", f], cwd=work)
        try:
            for _ in range(240):
                assert core.poll() is None, "core exited before reply policy installation"
                if names() and tables():
                    break
                time.sleep(.05)
            assert len(names()) == len(tables()) == 1
            check(into, 0)
            assert counter("lan_reply") == 0
            check_forward(into)
            # Remove only this program's return table. DNS must survive,
            # and the lease must restore the missing table by itself.
            original = names()
            dns = tables()
            run("nft", "delete", "table", "inet", original[0])
            for _ in range(65):
                assert core.poll() is None
                if names():
                    break
                time.sleep(1)
            assert names() == original and tables() == dns, "independent table recovery"
            check(into, 1)
        finally:
            stop(core)
        assert core.returncode == 0 and not tables() and not names()
        for flag in ("-4", "-6"):
            assert "lookup 2468" not in run("ip", flag, "rule", "show")
        print("PASS dual-stack local return, new peer, reload, cleanup")
    finally:
        stop(peer)


if __name__ == "__main__":
    if sys.argv[1] == "client":
        remote(*sys.argv[2:])
    elif sys.argv[1] == "backend":
        forward_peer()
    else:
        with tempfile.TemporaryDirectory() as tmp:
            test(Path(sys.argv[1]).resolve(), Path(tmp))
