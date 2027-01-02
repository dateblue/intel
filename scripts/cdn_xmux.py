"""Real local CDN clients and origin. Optional --h3 needs aioquic and httpx[http2]."""
import argparse
import contextlib
import http.client
import json
from pathlib import Path
import os
import secrets
import statistics
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor

import loopback as lb
import mux_loopback as mux


def edge_pair(exe, origin, link_port, socks, enabled, mode):
    label = mode + ("-pool" if enabled else "-per-session")
    out = Path("pair-" + label)
    subprocess.run([sys.executable, "-B", str(lb.ROOT/"docs/cdn/new_pair.py"), "--exe",exe,
                    "--domain","edge.example.test","--port",str(origin),"--cert","leaf.pem",
                    "--key","leaf.key","--out",str(out)] + (["--ws"] if mode == "ws" else []),
                   check=True,timeout=40)
    node = json.loads((out/"client-outbound.json").read_text())
    listener = json.loads((out/"kr-inbound.json").read_text())
    listener["listen"] = lb.H
    node.update(server=lb.H, server_port=link_port, tag="edge")
    node["tls"].update(server_name="localhost",certificate_path="ca.pem")
    if mode == "ws":
        assert listener["tls"]["alpn"] == ["h2", "http/1.1"]
        assert node["transport"]["cdn_protocol"] == "ws"
    node["transport"].update(xmux=enabled,cdn_protocol=mode)
    listener["transport"]["xmux"] = enabled
    server = dict(inbounds=[listener],outbounds=[dict(type="direct",tag="local")])
    client = dict(inbounds=[dict(type="socks",listen=lb.H,listen_port=socks)],
                  outbounds=[node],route=dict(final="edge"))
    return server, client


def run(exe, mode, enabled, timing=False, older=None, reverse=False, peer_repair=False, bulk=False):
    label = mode + ("-pool" if enabled else "-per-session")
    with contextlib.ExitStack() as st:
        target = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        origin = lb.port()
        if timing:
            from window_rtt import Link
            link = mux.Listener(st, Link, remote=origin, rtt=60, step=None)
        elif mode == "h3":
            from test_h3_edge import edge
            link = st.enter_context(edge(origin))
        else:
            link = mux.Listener(st, mux.Link, origin=origin, join_timeout=4)
        ctl, socks = lb.port(), lb.port()
        while len({origin, link.port, ctl, socks}) != 4:
            ctl, socks = lb.port(), lb.port()
            if origin == link.port:
                raise RuntimeError("port collision")
        token = secrets.token_hex(16)
        server, client = edge_pair(exe, origin, link.port, socks, enabled, mode)
        client['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        cli,service = (older,exe) if older and reverse else (exe,older or exe)
        jobs = [lb.start(st,service,server,"origin.json"),lb.start(st,cli,client,"client.json")]
        for port in (origin,socks,ctl):
            for _ in range(180):
                assert all(p.poll() is None for p in jobs)
                try:
                    with socket.create_connection((lb.H,port),.1):
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise TimeoutError(port)
        def stats(field="cdn_xmux"):
            with contextlib.closing(http.client.HTTPConnection(lb.H,ctl,timeout=5)) as c:
                c.request("GET","/sb/transport",headers={"Authorization":"Bearer "+token})
                r = c.getresponse()
                assert r.status == 200
                return json.loads(r.read())[field]
        if bulk:
            # A single long session traverses the real origin and (in H3
            # mode) the loopback QUIC edge. Require size, digest and EOF.
            size = 40 * 1024 * 1024
            endpoint = mux.Listener(st, mux.HalfCloseTarget, target_first=False, finished=Future(),
                                    upload=os.urandom(size + 37), download=os.urandom(size + 91))
            with lb.proxy(socks) as raw:
                raw.settimeout(60)
                lb.request(raw, 1, endpoint.port)
                mux.half_close(raw, endpoint)
            for side in ("client", "origin"):
                trace = Path(side + ".json.log").read_text(errors="replace").splitlines()
                levels = [int(line.split()[-1]) for line in trace if "SB-CDN " in line and " window " in line]
                assert levels in ([], [8 << 20], [8 << 20, 16 << 20]), levels
                print(f"PASS {label} {side} aggregate or stream window bytes {[4 << 20] + levels}", flush=True)
            return
        if timing:
            # Real TLS, H2 and application authentication. Exclude only the
            # explicit wait for a previous session to finish between probes.
            samples = []
            for _ in range(10):
                start = time.monotonic()
                with mux.connect(socks, target, None):
                    samples.append(1000 * (time.monotonic() - start))
                end = time.monotonic() + 5
                while stats()["active"] and time.monotonic() < end:
                    time.sleep(.01)
                assert stats()["active"] == 0
            assert len(target.accepted) == 10
            assert len(link.accepted) == (1 if enabled else 10)
            print(f"BENCH {label} RTT=60ms outer={len(link.accepted)} "
                  f"first={samples[0]:.1f}ms next9_median={statistics.median(samples[1:]):.1f}ms "
                  f"echo=16385B OK", flush=True)
            return
        pool = st.enter_context(ThreadPoolExecutor(8))
        jobs = [pool.submit(mux.connect, socks, target, None) for _ in range(8)]
        live = [st.enter_context(f.result(25)) for f in jobs]
        expected = 4 if enabled else 8
        assert len(link.accepted) == expected, (label, len(link.accepted), stats())
        mux.cancel(live.pop(0))
        for f in [pool.submit(mux.roundtrip, s, 98377) for s in live]:
            f.result(20)
        for s in live:
            s.close()
        end=time.monotonic()+6
        while stats()["active"] and time.monotonic()<end:
            time.sleep(.05)
        assert stats()["active"] == 0, stats()
        with mux.connect(socks,target,None) as s:
            mux.roundtrip(s, 393263)
        assert len(link.accepted) == expected + int(not enabled), (label,len(link.accepted))
        m = stats()
        if enabled:
            assert m["sessions"]==9 and m["reused"]==5 and m[mode+"_opened"]==4, m
            assert m["tx"]>393263 and m["rx"]>393263, m
            paths = stats("delivery")
            assert len(paths) == 1 and paths[0]["edge"] and paths[0]["counters"]["flows"] == 9, paths
            assert paths[0]["transport"] == "CDN "+mode.upper(), paths
            assert paths[0]["counters"]["early"] == 0, paths
            capable = mode in ("h2","ws") and (not older or peer_repair) and os.getenv('SB_XMUX_REPAIR') not in ('off','false','0')
            assert paths[0]['counters'].get('repair_sessions',0)==(9 if capable else 0),paths
        else:
            assert not any(m.values()), m
        assert len(target.accepted)==9, len(target.accepted)
        for first in (False, True):
            endpoint = mux.Listener(st, mux.HalfCloseTarget, target_first=first, finished=Future(),
                                    upload=os.urandom(1048576 + 37), download=os.urandom(1048576 + 91))
            with lb.proxy(socks) as raw:
                raw.settimeout(30)
                lb.request(raw, 1, endpoint.port)
                mux.half_close(raw, endpoint)
        print(f"PASS {label}, eight active sessions on {expected} transports, cancellation, idle reuse and data",flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("exe",type=Path)
    version = ap.add_mutually_exclusive_group()
    version.add_argument("--previous", type=Path, help="test 2.7.8 in both roles without repair")
    version.add_argument("--peer", type=Path, help="test another 2.7.9 build in both roles with repair")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--ws",action="store_true")
    mode.add_argument("--h3",action="store_true")
    mode.add_argument("--bench-h2",action="store_true")
    ap.add_argument("--bulk", action="store_true", help="40 MiB each way with adaptive window trace")
    opts = ap.parse_args()
    if opts.bulk:
        if opts.previous or opts.peer or opts.bench_h2:
            ap.error("--bulk supports standalone H2 or --h3")
        os.environ["SB_TEST_TRACE"] = "1"
    other = opts.peer or opts.previous
    previous = str(other.resolve()) if other else None
    binary = str(opts.exe.resolve())
    with tempfile.TemporaryDirectory(prefix="sb-cdn-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            if opts.bulk:
                run(binary, "h3" if opts.h3 else "ws" if opts.ws else "h2", True, bulk=True)
            elif previous:
                for reverse in (False,True):
                    with tempfile.TemporaryDirectory(dir=tmp) as child, contextlib.chdir(child):
                        lb.certs()
                        run(binary,"h2",True,older=previous, reverse=reverse, peer_repair=bool(opts.peer))
            elif opts.bench_h2:
                run(binary,"h2",False,True)
                run(binary,"h2",True,True)
            elif opts.ws:
                run(binary, "ws", False)
                run(binary, "ws", True)
            elif opts.h3:
                run(binary,"h3",True)
            else:
                run(binary,"h2",False)
                run(binary,"h2",True)
        except Exception:
            for path in Path().glob("*.log"):
                print(path.name,path.read_text(errors="replace")[-1500:],file=sys.stderr)
            raise
