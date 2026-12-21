"""Opt-in Linux NAT regression. Run only in a fresh network namespace."""
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

import loopback as lb
from hy2_hop import configs, await_proxy, exchange
from linux_lan_dns import run, stop

SCRIPT = Path(__file__).resolve()


def tables():
    return [line.split()[-1] for line in run("nft", "list", "tables").splitlines()
            if line.startswith("table inet sb_rust_hy2_")]


def client(exe, address, echo):
    cfg = json.loads(Path("peer.json").read_text())
    cfg["outbounds"][0].update(server=address, server_ports=["30000:40000"])
    local = lb.port()
    cfg["inbounds"][0]["listen_port"] = local
    with ExitStack() as stack:
        p = lb.start(stack, exe, cfg, "actual-client.json")
        await_proxy(local, p)
        with lb.proxy(local) as s:
            lb.request(s, 1, int(echo))
            exchange(s)
            if address == "192.0.2.1":
                # Same TCP stream across an actual UDP NAT mapping change.
                for _ in range(31):
                    time.sleep(.2)
                    exchange(s)


def test(exe):
    if (os.geteuid() != 0 or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
            or [name for _, name in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use sudo unshare --net on a dedicated Linux runner")
    with ExitStack() as stack:
        peer = sp.Popen(["unshare", "--net", "sleep", "120"])
        stack.callback(stop, peer)
        pid = str(peer.pid)
        for _ in range(125):
            if os.stat("/proc/" + pid + "/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("second network namespace not created")
        into = ("nsenter", "-t", pid, "-n", "--")
        run("ip", "link", "add", "srv0", "type", "veth", "peer", "name", "client0")
        run("ip", "link", "set", "client0", "netns", pid)
        for prefix, dev, number in [((), "srv0", "1"), (into, "client0", "2")]:
            run(*prefix, "ip", "link", "set", "lo", "up")
            run(*prefix, "ip", "link", "set", dev, "up")
            run(*prefix, "ip", "addr", "add", f"192.0.2.{number}/24", "dev", dev)
            run(*prefix, "ip", "-6", "addr", "add", f"fd00:2468::{number}/64", "dev", dev, "nodad")
        lb.certs()
        echo = lb.serve(stack, lb.Echo)
        server, cli = configs("::", 2087, [30000, 40000], 10808, gecko_key=secrets.token_hex(16))
        server["inbounds"][0]["listen_ports"] = ["30000:40000"]
        lb.save("nat-server.json", server)
        lb.save("peer.json", cli)
        run(exe, "check", "-c", "nat-server.json")
        assert not tables(), "check mode modified nftables"
        # Leave an unrelated table present throughout creation and removal.
        run("nft", "add", "table", "inet", "untouched")
        p = sp.Popen([exe, "run", "-c", "nat-server.json"])
        try:
            for _ in range(120):
                if p.poll() is not None:
                    raise RuntimeError("HY2 server exited")
                if tables():
                    break
                time.sleep(.05)
            (name,) = tables()
            time.sleep(.5)
            before = 0
            for addr in ["192.0.2.1", "fd00:2468::1"]:
                sp.run([*into, sys.executable, "-B", SCRIPT, "client", exe, addr, str(echo)],
                       timeout=35, check=True)
                output = run("nft", "list", "table", "inet", name)
                count = int(re.search(r"counter packets (\d+)", output).group(1))
                assert count > before, (addr, count, before)
                before = count
        finally:
            stop(p)
        assert not tables(), "redirect table left behind"
        assert "table inet untouched" in run("nft", "list", "tables")
        print("PASS HY2 dual-stack UDP redirect, check isolation and cleanup")


if __name__ == "__main__":
    if sys.argv[1] == "client":
        client(*sys.argv[2:])
    else:
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            try:
                test(str(Path(sys.argv[1]).resolve()) if os.path.isabs(sys.argv[1])
                     else str((SCRIPT.parents[1] / sys.argv[1]).resolve()))
            except Exception:
                for f in Path(".").glob("*.log"):
                    print(f.name, f.read_text(errors="replace")[-1800:])
                raise
