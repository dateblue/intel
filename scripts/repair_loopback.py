"""R2.7.3 loopback. Verify post-burst repair, optional v1 peers and UDP isolation."""
import argparse
import contextlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import secrets
import socket
import socketserver
import struct
import tempfile
import threading
import time
from unittest.mock import patch

import auto_loopback as auto
import fec_loopback as fec
import loopback as lb
import mux_loopback as mux


class Gate(auto.Control):
    # Block just one downstream data carrier well past the protected burst.
    def __init__(self):
        super().__init__()
        self.offset = None

    def before_write(self, lane, n):
        with self.lock:
            if lane == 0 and self.offset is not None and self.bytes.get(0, 0) >= self.offset:
                self.active = True
        super().before_write(lane, n)


class Download(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # The reverse direction needs its feedback stream even after upload EOF.
        assert lb.read_exact(s, 1) == b'!'
        assert s.recv(1) == b''
        for n in range(0, len(self.server.data), 16384):
            s.sendall(self.server.data[n:n + 16384])
            time.sleep(.005)
        s.shutdown(socket.SHUT_WR)


def boot(stack, client_bin, server_bin, vision=False, relay=fec.Link, fixed=False):
    ctl = Gate()
    link = mux.Listener(stack, relay, control=ctl, up_control=Gate(), join_timeout=3)
    cover = lb.serve(stack, lb.Cover)
    link.origin = lb.port()
    socks = lb.port()
    while socks == link.origin:
        socks = lb.port()
    server, client = fec.pair(client_bin, link.origin, cover, link.port, socks, vision, False, False)
    for node in (client["outbounds"][0], server["inbounds"][0]):
        node["transport"]["fec"] = "auto"
    if fixed:
        client["outbounds"][0]["transport"].update(fec="xor-2+1", xmux=True)
    processes = [lb.start(stack, server_bin, server, "origin.json"),
                 lb.start(stack, client_bin, client, "client.json")]
    for _ in range(160):
        assert all(p.poll() is None for p in processes), "startup failed"
        try:
            with socket.create_connection((lb.H, socks), .15):
                return ctl, link, socks
        except OSError:
            time.sleep(.05)
    raise TimeoutError("SOCKS unavailable")


def repair(client_bin, server_bin, vision=False, compatible=False):
    with contextlib.ExitStack() as st:
        ctl, link, socks = boot(st, client_bin, server_bin, vision)
        target = mux.Listener(st, Download, data=secrets.token_bytes(1_500_137))
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        a = st.enter_context(mux.connect(socks, echo, None))
        time.sleep(.08)
        with ctl.lock:
            ctl.delay = {0}
        b = st.enter_context(mux.connect(socks, echo, None))
        s = st.enter_context(lb.proxy(socks))
        s.settimeout(10)
        lb.request(s, 1, target.port)
        if not compatible:
            with ctl.lock:
                ctl.offset = ctl.bytes[0] + 280 * 1024
            st.callback(ctl.release.set)
        s.sendall(b'!')
        s.shutdown(socket.SHUT_WR)
        if not compatible:
            assert ctl.paused.wait(6), "lane did not pause"
        result = lb.read_exact(s, len(target.data))
        assert result == target.data
        assert len(link.accepted) == 3 and len(target.accepted) == 1
        if not compatible:
            assert not ctl.resumed.is_set()
            # With standby support, even a promoted business starts on a
            # primary and attaches the same feedback path asynchronously.
            assert 'SB-FEC elastic feedback attached' in auto.trace()
            assert 'SB-FEC gap filled' in auto.trace(), "sparse recovery was not exercised"
            ctl.release.set()
        else:
            assert 'SB-FEC feedback active' not in auto.trace()
        assert s.recv(1) == b'', "late data duplicated"
        for conn in (a, b):
            mux.roundtrip(conn, 32773)
        print("PASS sparse gap and upload EOF" if not compatible else "PASS auto-v1 interop",
              "vision", vision, "bytes", len(result), flush=True)


class Upload(socketserver.BaseRequestHandler):
    def handle(self):
        # Tell the test exactly when all bytes have reached the target, even
        # if a paused lane still prevents delivery of the final FIN.
        received = lb.read_exact(self.request, len(self.server.data))
        if received == self.server.data:
            self.server.complete.set()
        assert self.request.recv(1) == b"", "late upload duplicated"
        self.request.sendall(b"ok")


def upload(exe):
    with contextlib.ExitStack() as st:
        ctl, link, socks = boot(st, exe, exe)
        gate = link.up_control
        target = mux.Listener(st, Upload, data=secrets.token_bytes(1_500_137), complete=threading.Event())
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        st.enter_context(mux.connect(socks, echo, None))
        time.sleep(.1)
        with ctl.lock:
            ctl.delay = {0}
        st.enter_context(mux.connect(socks, echo, None))
        s = st.enter_context(lb.proxy(socks))
        s.settimeout(10)
        lb.request(s, 1, target.port)
        with gate.lock:
            gate.offset = gate.bytes[0] + 280 * 1024
        st.callback(gate.release.set)
        for n in range(0, len(target.data), 16384):
            s.sendall(target.data[n:n + 16384])
            time.sleep(.005)
        s.shutdown(socket.SHUT_WR)
        assert gate.paused.wait(6) and target.complete.wait(8), "upload blocked"
        assert not gate.resumed.is_set()
        assert 'SB-FEC gap filled' in Path("origin.json.log").read_text(errors="replace")
        gate.release.set()
        assert lb.read_exact(s, 2) == b"ok"
        assert len(link.accepted) == 3 and len(target.accepted) == 1
        print("PASS upstream sparse gap and late original", flush=True)


def saturated(exe, vision):
    # Eight protected flows put the parity socket at the H2 limit of 16.
    with contextlib.ExitStack() as st:
        ctl, link, socks = boot(st, exe, exe, vision)
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        first = st.enter_context(mux.connect(socks, echo, None))
        time.sleep(.1)
        with ctl.lock:
            ctl.delay = {0}
        second = st.enter_context(mux.connect(socks, echo, None))
        third = st.enter_context(mux.connect(socks, echo, None))
        attached = "SB-FEC elastic feedback attached"
        until = time.monotonic() + 5
        while auto.trace().count(attached) < 3 and time.monotonic() < until:
            time.sleep(.02)
        assert auto.trace().count(attached) == 3, auto.trace()[-1000:]
        first.close()
        second.close()
        with echo.finished:
            assert echo.finished.wait_for(lambda: echo.closed >= 2, timeout=8)
        time.sleep(.16)
        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = [pool.submit(mux.connect, socks, echo, None) for _ in range(7)]
            conns = [third] + [st.enter_context(j.result(15)) for j in jobs]
            for job in [pool.submit(mux.roundtrip, c, 247729) for c in conns]:
                job.result(10)
        assert len(link.accepted) == 3 and len(echo.accepted) == 10
        until = time.monotonic() + 5
        while auto.trace().count(attached) < 10 and time.monotonic() < until:
            time.sleep(.02)
        # Two retired siblings plus eight live protected streams.
        assert auto.trace().count(attached) == 10, auto.trace()[-1000:]
        print("PASS 8 simultaneous auto flows, 16 parity-carrier streams, 3 TCP, Vision", vision, flush=True)


def manual_override(exe):
    # A single auto listener accepts all three client policies. Keep the
    # connections open so the test also detects cross-client interference.
    with contextlib.ExitStack() as st:
        _, link, socks = boot(st, exe, exe)
        target = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        conns = [st.enter_context(mux.connect(socks, target, None))]
        assert len(link.accepted) == 1
        for mode, count in [("xor-2+1", 4), ("off", 5)]:
            config = json.loads(Path("client.json").read_text())
            config["outbounds"][0]["transport"].update(fec=mode, xmux=True)
            port = lb.port()
            config["inbounds"][0]["listen_port"] = port
            child = lb.start(st, exe, config, f"override-{count}.json")
            for _ in range(160):
                assert child.poll() is None
                try:
                    with socket.create_connection((lb.H, port), .1):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("override client not ready")
            for _ in range(2):
                conns.append(st.enter_context(mux.connect(port, target, None)))
            assert len(link.accepted) == count, (mode, len(link.accepted))
        for conn in conns:
            mux.roundtrip(conn, 77743)
        assert len(target.accepted) == len(conns)
        print("PASS one auto server, concurrent auto / XMUX + fixed / XMUX only clients", flush=True)


def groups(exe):
    with contextlib.ExitStack() as st:
        ctl, link, socks = boot(st, exe, exe)
        target = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        big = st.enter_context(mux.connect(socks, target, None))
        small = st.enter_context(mux.connect(socks, target, None))
        assert len(link.accepted) == 1
        mux.roundtrip(big, 700000)
        other = st.enter_context(mux.connect(socks, target, None))
        assert len(link.accepted) == 2, "short flow packed behind active bulk"
        port = lb.serve(st, lb.UDP)
        pairs = []
        for i in range(5):
            s = st.enter_context(lb.proxy(socks))
            u = st.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            u.settimeout(7)
            _, bound = lb.request(s, 3, 0)
            pairs.append((u, bound))
            ping(u, bound, port)
            assert len(link.accepted) == 3 + i // 2, ("wrong UDP packing", i, len(link.accepted))
        for u, bound in reversed(pairs):
            ping(u, bound, port)
        for conn in (big, small, other):
            mux.roundtrip(conn, 514)
        assert len(target.accepted) == 3
        print("PASS bulk split, 5 UDP associations on 3 separate UDP carriers", flush=True)


def ping(u, bound, port):
    payload = os.urandom(1200)
    frame = b'\0\0\0\1' + socket.inet_aton(lb.H) + struct.pack('!H', port) + payload
    u.sendto(frame, (lb.H, bound))
    assert u.recv(65535)[10:] == payload


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('exe', type=Path)
    parser.add_argument('--v1', type=Path)
    args = parser.parse_args()
    current = str(args.exe.resolve())
    old = str(args.v1.resolve()) if args.v1 else None
    with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp), patch.dict(os.environ, {'SB_TEST_TRACE': '1'}):
        lb.certs()
        repair(current, current)
        repair(current, current, vision=True)
        upload(current)
        saturated(current, False)
        saturated(current, True)
        groups(current)
        manual_override(current)
        if old:
            repair(current, old, compatible=True)
            repair(old, current, compatible=True)
