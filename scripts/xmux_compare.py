"""Compare direct SB-XHTTP or a local H2 edge. Use one or more executable paths.
Two isolated models with a 40 ms RTT. Each downstream TCP has 32 Mbit/s, or
all downstream TCPs share 32 Mbit/s. Neither model predicts a public route.
"""
import argparse
import contextlib
import hashlib
import http.client
import json
import secrets
import os
from pathlib import Path
import queue
import socket
import socketserver
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import loopback as lb
import mux_loopback as mux
from window_rtt import delayed_pipe

DELAY = .020
MIB = 1 << 20


class Budget:
    def __init__(self, rate=4_000_000, delay=DELAY):
        self.rate, self.delay = rate, delay
        self.lock = threading.Lock()
        self.end = 0

    def reserve(self, n):
        with self.lock:
            self.end = max(self.end, time.monotonic() + self.delay) + n / self.rate
            return self.end


class Pipe(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.opened.append(time.monotonic())
        # Repeatable head-of-line delay on only the first outer connection.
        stall = self.server.stall_ms / 1000 if self.server.accepted[self.client_address] == 0 else 0
        for _ in range(100):
            try:
                sock = socket.create_connection((lb.H, self.server.origin), timeout=30)
                break
            except ConnectionRefusedError:
                time.sleep(.03)
        else:
            raise TimeoutError("origin unavailable")
        with sock:
            budget = self.server.budget or Budget()
            pending = queue.Queue(getattr(self.server, "depth", 6))
            done = threading.Event()
            for peer in (sock, self.request):
                peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            def drain():
                until_stall = MIB
                try:
                    while not done.is_set():
                        try:
                            when, data = pending.get(timeout=.4)
                        except queue.Empty:
                            continue
                        if not data:
                            self.request.shutdown(socket.SHUT_WR)
                            return
                        done.wait(max(0, when-time.monotonic()))
                        if stall:
                            until_stall -= len(data)
                            if until_stall <= 0:
                                done.wait(stall)
                                until_stall += MIB
                        self.request.sendall(data)
                except OSError:
                    pass
                finally:
                    done.set()

            threading.Thread(target=delayed_pipe, args=(self.request, sock, budget.delay), daemon=True).start()
            threading.Thread(target=drain, daemon=True).start()
            try:
                while not done.is_set():
                    data = sock.recv(65536)
                    item = budget.reserve(len(data)), data
                    while not done.is_set():
                        try:
                            pending.put(item, timeout=.3)
                            break
                        except queue.Full:
                            continue
                    if not data:
                        done.wait(5)
                        break
            except OSError:
                pass
            finally:
                done.set()


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        cmd = lb.read_exact(self.request, 1)
        if cmd == b"D":
            self.request.sendall(self.server.data)
        else:
            self.request.sendall(cmd)


def trial(exe, shared, count, enabled):
    with contextlib.ExitStack() as stack:
        if opts.serial:
            from window_rtt import Link
            target = mux.Listener(stack, mux.Target, tls=None, closed=0, finished=threading.Condition())
            origin = lb.port()
            pipe = mux.Listener(stack, Link, origin=origin, remote=origin, rtt=60, step=None)
        else:
            target = mux.Listener(stack, Target, data=os.urandom(3*MIB+91))
            digest = hashlib.sha256(target.data).digest()
            pipe = mux.Listener(stack, Pipe, opened=[], origin=lb.port(), stall_ms=opts.stall_ms, budget=Budget() if shared else None)
        cover = lb.serve(stack, lb.Cover)
        socks = lb.port()
        while socks == pipe.origin:
            socks = lb.port()
        if opts.cdn_h2:
            from cdn_xmux import edge_pair
            server, client = edge_pair(exe, pipe.origin, pipe.port, socks, enabled, "h2")
        else:
            server, client = mux.pair(exe, pipe.origin, cover, pipe.port, socks, False, enabled, enabled)
        ctl = lb.port()
        while ctl in (socks, pipe.origin):
            ctl = lb.port()
        token = secrets.token_hex(16)
        client['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        if opts.window_mib:
            client["outbounds"][0]["transport"]["direct_receive_window"] = opts.window_mib * MIB
        jobs = [lb.start(stack, exe, server, "server.json"), lb.start(stack, exe, client, "client.json")]
        for _ in range(160):
            assert all(p.poll() is None for p in jobs)
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("SOCKS unavailable")

        if opts.serial:
            samples = []
            for i in range(10):
                start = time.monotonic()
                with mux.connect(socks, target, None):
                    samples.append(1000 * (time.monotonic() - start))
                with target.finished:
                    assert target.finished.wait_for(lambda: target.closed == i + 1, timeout=10)
            assert len(target.accepted) == 10
            assert len(pipe.accepted) == (1 if enabled else 10)
            label = "direct-pool" if enabled else "direct-per-session"
            print(f"BENCH {label} RTT=60ms outer={len(pipe.accepted)} "
                  f"first={samples[0]:.1f}ms next9_median={statistics.median(samples[1:]):.1f}ms "
                  f"echo=16385B OK", flush=True)
            return
        got = []
        finished = []
        gate = threading.Barrier(count, timeout=10)
        def request(cmd):
            if cmd == b"D":
                gate.wait()
            start = time.monotonic()
            with lb.proxy(socks) as s:
                s.settimeout(35)
                lb.request(s, 1, target.port)
                s.sendall(cmd)
                if cmd == b"D":
                    first = lb.read_exact(s, 65536)
                    got.append(time.monotonic())
                    data = first + lb.read_exact(s, len(target.data)-len(first))
                    finished.append(time.monotonic())
                    assert hashlib.sha256(data).digest() == digest
                else:
                    assert lb.read_exact(s, 1) == cmd
            return time.monotonic()-start

        with ThreadPoolExecutor(count+4) as pool:
            starts = time.monotonic()
            downloads = [pool.submit(request, b"D") for _ in range(count)]
            time.sleep(.65)
            if opts.steady:
                while len(got) != count and time.monotonic()-starts < 12:
                    time.sleep(.01)
                assert len(got) == count
            shorts = [pool.submit(request, b"S") for _ in range(4)]
            for f in downloads:
                f.result()
            times = [f.result() for f in shorts]
            small = statistics.median(times)
            if opts.trace:
                def stamps(seq):
                    return [round((t-starts)*1000) for t in seq]
                print("TCP open ms", stamps(pipe.opened), "first 64K ms", stamps(got),
                      "small ms", [round(t*1000) for t in times], flush=True)
        assert len(target.accepted) == count + 4
        mbps = count * len(target.data)*8 / (max(finished) - starts) / 1e6
        with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=4)) as api:
            api.request("GET", "/sb/transport", headers={"Authorization": "Bearer " + token})
            r = api.getresponse()
            assert r.status == 200
            counters = [p["counters"] for p in json.loads(r.read())["delivery"]]
        def total(field):
            return sum(row.get(field, 0) for row in counters)
        print(f"RESULT shared={shared} xmux={enabled} flows={count} outer_total={len(pipe.accepted)} "
              f"download={mbps:.2f}Mbps short_median={1000*small:.1f}ms "
              f"first64k={1000 * (statistics.median(got)-starts):.1f}ms "
              f"cdn={opts.cdn_h2} stall_ms={opts.stall_ms} "
              f"parity={total('xor_received_bytes')} early={total('early_bytes')} "
              f"useful={total('confirmed_10ms')} SHA256=OK", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binaries", type=Path, nargs="+")
    ap.add_argument("--steady", action="store_true",help="probe after every download has delivered 64 KiB")
    ap.add_argument("--trace",action="store_true")
    ap.add_argument("--window-mib",type=int,choices=range(1,17),help="set a fixed client window in MiB, otherwise automatic")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--include-off", action="store_true")
    ap.add_argument("--serial", action="store_true", help="ten separate 16 KiB + 1 echoes at 60 ms RTT")
    ap.add_argument("--flows", type=int, default=8, choices=range(1, 33))
    ap.add_argument("--stall-ms", type=int, default=0, help="pause the first carrier after every MiB")
    ap.add_argument("--cdn-h2", action="store_true", help="use the local CDN H2 origin")
    opts = ap.parse_args()
    if opts.serial and (opts.cdn_h2 or opts.stall_ms):
        ap.error("--serial only supports unmodified direct RTT trials")
    if opts.window_mib and opts.cdn_h2:
        ap.error("--window-mib only applies to direct")
    if not 0 <= opts.stall_ms <= 1000:
        ap.error("--stall-ms must be in 0..1000")
    binaries = [str(p.resolve()) for p in opts.binaries]
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        for i in range(opts.repeat):
            for shared in ([False] if opts.serial else [False, True]):
                for exe in (binaries if i % 2 == 0 else binaries[::-1]):
                    print(subprocess.check_output([exe, "version"], text=True).strip(), flush=True)
                    for enabled in (([True, False] if i % 2 == 0 else [False, True]) if opts.include_off else [True]):
                        with tempfile.TemporaryDirectory(dir=tmp) as child, contextlib.chdir(child):
                            for cert in ("ca.pem", "leaf.key", "leaf.pem"):
                                Path(cert).write_bytes((Path(tmp)/cert).read_bytes())
                            trial(exe, shared, opts.flows, enabled)
