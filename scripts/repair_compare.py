"""Reproduce a late single-carrier pause with real XHTTP auto peers.

Runs both roles locally, alternates versions and verifies every byte. The
reported interval is the longest gap between application reads, not ping or
simulated packet loss. Encrypted downstream bytes exclude setup and IP headers.
"""
import argparse
import contextlib
import os
from pathlib import Path
import socket
import socketserver
import statistics
import tempfile
import threading
import time
from unittest.mock import patch

import loopback as lb
import mux_loopback as mux
import repair_loopback as repair
from window_rtt import delayed_pipe

RTT = .040
HOLD = .260
TRIGGER = 512 * 1024
SIZE = 2 * 1024 * 1024


class DelayedWriter:
    def __init__(self, sock, lane, ctl):
        self.sock, self.lane, self.ctl = sock, lane, ctl

    def shutdown(self, how):
        self.sock.shutdown(how)

    def sendall(self, data):
        self.ctl.before_write(self.lane, len(data))
        if self.lane == 0:
            # Delay the entire first lane during promotion, including H2
            # control frames that might otherwise consume the delay.
            warm = getattr(self.ctl, "warm_until", 0)
            if warm > time.monotonic():
                time.sleep(max(0, warm - time.monotonic()))
            until = getattr(self.ctl, "hold_until", 0)
            if until > time.monotonic():
                self.ctl.hit.set()
                time.sleep(max(0, until - time.monotonic()))
        self.sock.sendall(data)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        lane = self.server.accepted[self.client_address]
        for _ in range(80):
            try:
                upstream = socket.create_connection((lb.H, self.server.origin), timeout=30)
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise TimeoutError("origin not ready")
        with upstream:
            for s in (self.request, upstream):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            writer = DelayedWriter(self.request, lane, self.server.control)
            up = threading.Thread(target=delayed_pipe, args=(self.request, upstream, RTT / 2), daemon=True)
            up.start()
            delayed_pipe(upstream, writer, RTT / 2)
            up.join(2)


class PacedDownload(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        assert s.recv(1) == b"!"
        s.sendall(b"R")
        assert s.recv(1) == b"*"
        for n in range(0, SIZE, 16384):
            s.sendall(self.server.data[n:n + 16384])
            time.sleep(.006)
        assert s.recv(1) == b"."


def trial(exe, data, pause, fixed):
    with contextlib.ExitStack() as st:
        ctl, link, socks = repair.boot(st, exe, exe, relay=Relay, fixed=fixed)
        ctl.hit = threading.Event()
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        target = mux.Listener(st, PacedDownload, data=data)
        st.enter_context(mux.connect(socks, echo, None))
        # Warm connections establish an RTT baseline, even on a busy host.
        st.enter_context(mux.connect(socks, echo, None))
        time.sleep(.1)
        ctl.warm_until = time.monotonic() + .9
        st.enter_context(mux.connect(socks, echo, None))
        s = st.enter_context(lb.proxy(socks))
        s.settimeout(12)
        lb.request(s, 1, target.port)
        s.sendall(b"!")
        assert s.recv(1) == b"R"
        assert len(link.accepted) == 3, "no promotion, invalid trial"
        with ctl.lock:
            start = sum(ctl.bytes.values())
        received, gap, delivered = bytearray(), 0., 0
        s.sendall(b"*")
        previous = None
        until = 0
        while len(received) < SIZE:
            if not until and len(received) >= TRIGGER:
                until = time.monotonic() + pause
                ctl.hold_until = until
            block = s.recv(65536)
            assert block, "early EOF"
            now = time.monotonic()
            if previous is not None:
                gap = max(gap, now - previous)
            if now < until:
                delivered += len(block)
            received.extend(block)
            previous = now
        assert received == data and len(target.accepted) == 1
        assert ctl.hit.is_set() == bool(pause)
        s.sendall(b".")
        s.shutdown(socket.SHUT_WR)
        assert s.recv(1) == b"", "extra data"
        time.sleep(.1)
        with ctl.lock:
            wire = sum(ctl.bytes.values()) - start
        return gap * 1000, delivered / 1024, 100 * (wire / SIZE - 1)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe", type=Path)
    p.add_argument("--previous", type=Path)
    p.add_argument("--include-fixed", action="store_true",
                   help="also test the current fixed XOR + XMUX client against the auto server")
    p.add_argument("--trials", type=int, default=3, choices=range(1, 21))
    args = p.parse_args()
    versions = [("current", str(args.exe.resolve()))]
    if args.previous:
        versions.insert(0, ("previous", str(args.previous.resolve())))
    if args.include_fixed:
        versions.append(("fixed", str(args.exe.resolve())))
    data = os.urandom(SIZE)
    with tempfile.TemporaryDirectory() as root, contextlib.chdir(root), patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
        lb.certs()
        for pause in (0, HOLD):
            rows = {name: [] for name, _ in versions}
            for i in range(args.trials):
                first = i % len(versions)
                for name, exe in versions[first:] + versions[:first]:
                    values = trial(exe, data, pause, name == "fixed")
                    rows[name].append(values)
                    print(name, f"pause={pause*1000:.0f}ms trial={i+1}", tuple(round(v, 2) for v in values), flush=True)
            for name, trials in rows.items():
                gap, during, overhead = map(statistics.median, zip(*trials))
                print(f"median {name} pause={pause*1000:.0f}ms gap={gap:.1f}ms "
                      f"during={during:.1f}KiB downstream_extra={overhead:.2f}%", flush=True)


if __name__ == "__main__":
    main()
