"""Authenticated single-stream CDN loopback with separately rate-limited edge IPs."""
import argparse
import contextlib
from concurrent.futures import Future
import http.client
import json
import os
from pathlib import Path
import secrets
import statistics
import socket
import socketserver
import tempfile
import threading
import time

from cdn_xmux import edge_pair
import loopback as lb
import mux_loopback as mux

M = 1 << 20


class Budget:
    """A single serialized downstream budget, optionally shared by all IPs."""
    def __init__(self, rate):
        self.rate = rate
        self.lock = threading.Lock()
        self.deadline = 0

    def pause(self, count):
        with self.lock:
            self.deadline = max(time.monotonic() - .002, self.deadline) + count / self.rate
            until = self.deadline
        time.sleep(max(0, until - time.monotonic()))


class Edge(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.server
        with socket.create_connection((lb.H, s.origin), 15) as upstream:
            for conn in (upstream, self.request):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=mux.forward, args=(self.request, upstream), daemon=True).start()
            try:
                while data := upstream.recv(32768):
                    s.budget.pause(len(data))
                    s.sent += len(data)
                    if s.cut and s.sent > s.cut:
                        self.request.shutdown(socket.SHUT_RDWR)
                        return
                    self.request.sendall(data)
            except OSError:
                pass


def run(exe, count, first=False, cut=False, previous=None, size=12, missing=False,
        shared=False, mode="h2", payload=None, rate=4*M, edge_rates=None):
    scenario = "asymmetric" if edge_rates else "shared" if shared else "separate"
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), contextlib.ExitStack() as st:
        lb.certs()
        ips = [f'127.0.0.{i+1}' for i in range(count)]
        port = 0
        edges = []
        budget = Budget(rate)
        origin = lb.port()
        for i, ip in enumerate(ips):
            if mode == "h3":
                from test_h3_edge import edge
                server = st.enter_context(edge(origin, ip, port, rate))
                port = server.port
                edges.append(server)
                continue
            if missing and i == 1:
                continue
            server = st.enter_context(socketserver.ThreadingTCPServer((ip, port), Edge))
            server.daemon_threads = True
            cap = edge_rates[i] * M if edge_rates else rate
            server.sent = 0
            server.budget = budget if shared else Budget(cap)
            server.cut = 800000 if i == 1 and cut else 0
            port = server.server_address[1]
            edges.append(server)
            threading.Thread(target=server.serve_forever, args=(.025,), daemon=True).start()
            st.callback(server.shutdown)
        assert port != origin
        ports = {port, origin}
        while len(ports) < 4:
            ports.add(lb.port())
        socks, ctl = sorted(ports - {port, origin})
        for server in edges:
            server.origin = origin
        token = secrets.token_hex(16)
        srv, cli = edge_pair(exe, origin, port, socks, True, mode)
        if count > 1:
            cli['outbounds'][0]['transport']['cdn_ips'] = ips
        cli['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))

        def stats():
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=5)) as c:
                c.request('GET', '/sb/transport', headers={'Authorization': 'Bearer ' + token})
                r = c.getresponse()
                assert r.status == 200
                return json.loads(r.read())['cdn_xmux']

        try:
            jobs = [lb.start(st, previous or exe, srv, 'origin.json'), lb.start(st, exe, cli, 'client.json')]
            for p in (origin, socks, ctl):
                for _ in range(180):
                    assert all(j.poll() is None for j in jobs)
                    try:
                        with socket.create_connection((lb.H, p), .1):
                            break
                    except OSError:
                        time.sleep(.04)
                else:
                    raise TimeoutError(p)
            small = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
            with mux.connect(socks, small, None):
                pass
            assert sum(e.sent for e in edges[1:]) == 0
            target = mux.Listener(st, mux.HalfCloseTarget, target_first=first, finished=Future(),
                                  upload=os.urandom(2*M+37), download=payload or os.urandom(size*M+91))
            start = time.monotonic()
            with lb.proxy(socks) as raw:
                raw.settimeout(40)
                lb.request(raw, 1, target.port)
                if first:
                    mux.verify_eof(raw, target.download, "download")
                    dt = time.monotonic() - start
                    mux.finish_writing(raw, target.upload)
                    target.finished.result(timeout=32)
                else:
                    mux.half_close(raw, target)
                    dt = time.monotonic() - start
            assert len(target.accepted) == 1
            if os.getenv("SB_BENCH_TRACE"):
                for side in ("client", "origin"):
                    for line in Path(side+".json.log").read_text(errors="replace").splitlines():
                        if "SB-CDN" in line:
                            print(side, line, flush=True)
            for _ in range(100):
                if stats()['active'] == 0:
                    break
                time.sleep(.05)
            m = stats()
            assert m['active'] == 0, m
            if payload is not None:
                print("MEASURE", scenario, count,
                      f"{dt:.5f}", f"{8*len(payload)/dt/1e6:.3f}", *[e.sent for e in edges], flush=True)
            print('RESULT', count, 'target_first', first, 'cut', cut, 'legacy', bool(previous),
                  'missing', missing, 'elapsed', round(dt, 3), 'edge_tx', [e.sent for e in edges],
                  {k: v for k, v in m.items() if k.startswith('stripe_')}, flush=True)
            if count == 1 or previous:
                assert m['stripe_dual'] == 0 and not any(e.sent for e in edges[1:])
            else:
                slot = 3 if missing else 2
                assert m['stripe_triple' if missing else 'stripe_dual'] and m[f'stripe_down_{slot}'] > 0, m
                assert all(e.sent > 0 for e in edges[:2])
                if cut or missing:
                    assert m['stripe_failed'] > 0, m
                if first and not cut and payload is None and mode=="h2":
                    assert m['stripe_up_2'] > 0, m
            return dt
        except BaseException:
            for f in Path('.').glob('*.json.log'):
                print(f, f.read_text(errors='replace')[-2300:])
            raise


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('exe', type=Path)
    ap.add_argument('--previous', type=Path)
    ap.add_argument('--bench', action='store_true')
    ap.add_argument('--h3', action='store_true')
    ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--size', type=int, default=24)
    ap.add_argument('--rate', type=float, default=4, help="per-edge or total MiB/s")
    ap.add_argument('--edge-rates', nargs=3, type=float, metavar=('A', 'B', 'C'),
                    help="bench unequal primary/second/third limits (MiB/s), skip shared case")
    opts = ap.parse_args()
    if min(opts.rounds, opts.size, opts.rate, *(opts.edge_rates or [])) <= 0:
        ap.error("rounds, size and rates must be positive")
    if opts.edge_rates and not opts.bench:
        ap.error("--edge-rates needs --bench")
    os.environ['SB_TEST_TRACE'] = '1'
    binary = str(opts.exe.resolve())
    if opts.previous:
        run(binary, 2, previous=str(opts.previous.resolve()), size=4)
    elif opts.h3:
        run(binary, 2, first=True, mode="h3", size=6)
    elif opts.bench:
        payload = os.urandom(opts.size*M)
        for shared in ([False] if opts.edge_rates else [False, True]):
            label = "asymmetric" if opts.edge_rates else "shared" if shared else "separate"
            rates = {n: [] for n in (1,2,3)}
            for trial in range(opts.rounds):
                for i in range(3):
                    n = 1+(i+trial)%3
                    t = run(binary, n, first=True, payload=payload, shared=shared,
                            rate=opts.rate*M, edge_rates=opts.edge_rates)
                    rates[n].append(8*len(payload)/t/1e6)
            print('MEDIAN Mbps', label,
                  {n:round(statistics.median(v),2) for n,v in rates.items()}, flush=True)
    else:
        run(binary, 2)
        run(binary, 3, first=True)
        run(binary, 2, cut=True, size=6)
        run(binary, 3, missing=True, size=6)
