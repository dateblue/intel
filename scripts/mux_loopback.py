"""Count actual outer sockets and targets across simultaneous SB-XHTTP streams.

All connections stay on loopback. Eight simultaneous 2+1 flows must share
three TCP sockets, the next eight use one more group, and a seventeenth
waits briefly to reuse a slot before expanding. A failing flow may not kill a sibling.
"""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import fec_loopback as fec
import loopback as lb


class Listener(fec.Local):
    request_queue_size = 64


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        try:
            sock = self.request
            if server.tls:
                sock = server.tls.wrap_socket(sock, server_side=True)
            with sock:
                while data := sock.recv(65536):
                    sock.sendall(data)
        except (ConnectionError, ssl.SSLError):
            # A deliberately cancelled client may reset its target.
            pass
        finally:
            with server.finished:
                server.closed += 1
                server.finished.notify_all()


def roundtrip(sock, size):
    data = os.urandom(size)
    sock.sendall(data)
    assert lb.read_exact(sock, len(data)) == data, "data lost, duplicated or sent to another stream"


def connect(port, target, tls, entered=None):
    s = lb.proxy(port)
    try:
        s.settimeout(22)
        if entered:
            entered.set()
        lb.request(s, 1, target.port)
        if tls:
            s = tls.wrap_socket(s, server_hostname="localhost")
            assert s.version() == "TLSv1.3"
        roundtrip(s, 16385)
        return s
    except BaseException:
        s.close()
        raise


def cancel(sock):
    # SO_LINGER with zero timeout creates a local RST instead of a clean FIN.
    fmt = "HH" if sys.platform == "win32" else "ii"
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(fmt, 1, 0))
    sock.close()


def run(exe, mode, *, vision=False, reject_origin=None, only_mux=False, unpooled=False):
    label = f"fec={mode} vision={vision} unpooled={unpooled} reject={bool(reject_origin or only_mux)}"
    print("Running", label, flush=True)
    with contextlib.ExitStack() as stack:
        server_tls = client_tls = None
        if vision:
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.minimum_version = server_tls.maximum_version = ssl.TLSVersion.TLSv1_3
            server_tls.load_cert_chain("leaf.pem", "leaf.key")
            client_tls = ssl.create_default_context(cafile="ca.pem")
            client_tls.minimum_version = client_tls.maximum_version = ssl.TLSVersion.TLSv1_3
        target = Listener(stack, Target, tls=server_tls, closed=0, finished=threading.Condition())
        link = Listener(stack, fec.Link, control=fec.PathControl(False, False), join_timeout=3)
        cover = lb.serve(stack, lb.Cover)
        link.origin = lb.port()
        socks = lb.port()
        while socks == link.origin:
            socks = lb.port()
        server, client = fec.pair(exe, link.origin, cover, link.port, socks, vision, False, False)
        # Keep the legacy server configuration free of all 2.7.1 options.
        outgoing = client["outbounds"][0]["transport"]
        incoming = server["inbounds"][0]["transport"]
        for node in (outgoing, incoming):
            node.pop("xmux", None)
        outgoing["fec"] = mode
        if mode != "auto" and not unpooled:
            outgoing["xmux"] = True
        if only_mux:
            incoming.update(fec="off", xmux=True)
        elif not reject_origin:
            incoming["fec"] = mode
            if mode != "auto" and not unpooled:
                incoming["xmux"] = True
        with patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
            procs = [lb.start(stack, reject_origin or exe, server, "origin.json"),
                     lb.start(stack, exe, client, "client.json")]
        for _ in range(160):
            assert all(p.poll() is None for p in procs), "child exited on startup"
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("SOCKS did not start")
        if reject_origin or only_mux:
            fec.reject(socks, target, link)
            assert not target.accepted
            print("PASS XMUX mismatch, no target", label, flush=True)
            return

        pool = stack.enter_context(ThreadPoolExecutor(max_workers=16))
        live = []
        accepted = 0

        def verify(outer):
            assert len(link.accepted) == outer, (label, "outer TCP", len(link.accepted), outer)
            assert len(target.accepted) == accepted, (label, "target TCP", len(target.accepted), accepted)
            assert all(p.poll() is None for p in procs), "child crashed"

        def batch(count):
            nonlocal accepted
            jobs = [pool.submit(connect, socks, target, client_tls) for _ in range(count)]
            for job in jobs:
                s = job.result(timeout=25)
                stack.callback(s.close)
                live.append(s)
            accepted += count

        def challenge():
            jobs = [pool.submit(roundtrip, s, 98305 + i * 11) for i, s in enumerate(live)]
            for job in jobs:
                job.result(timeout=25)

        if unpooled:
            batch(8)
            challenge()
            verify(24)
            for sock in live:
                sock.close()
            with target.finished:
                assert target.finished.wait_for(lambda: target.closed == accepted, timeout=12)
            print("PASS baseline: 8 unpooled flows on 24 outer sockets", flush=True)
            return
        if mode == fec.FEC:
            batch(8)
            verify(3)
            challenge()
            print("  8 live targets on 3 outer TCP sockets", flush=True)
            batch(1)
            verify(6)
            batch(7)
            verify(6)
            entered = threading.Event()
            waiting = pool.submit(connect, socks, target, client_tls, entered)
            assert entered.wait(5)
            try:
                extra = waiting.result(timeout=.015)
            except FutureTimeout:
                assert not waiting.done(), "seventeenth flow failed rather than waiting"
            else:
                extra.close()
                raise AssertionError("seventeenth flow bypassed both group limits")
            verify(6)
            cancel(live.pop(0))
            resumed = waiting.result(timeout=16)
            stack.callback(resumed.close)
            live.append(resumed)
            accepted += 1
            verify(6)
            print("  16 live targets on 6 outer TCP sockets, queued flow resumed after RST", flush=True)
            # If the first 16 stay open, a web request can still progress.
            batch(1)
            verify(9)
            outer = 9
            print("  17 concurrent targets on 9 TCP sockets after sustained saturation", flush=True)
        else:
            batch(5)
            verify(1)
            cancel(live.pop(0))
            outer = 1
        challenge()
        verify(outer)
        for s in live:
            s.close()
        live.clear()
        with target.finished:
            assert target.finished.wait_for(lambda: target.closed == accepted, timeout=12), (
                "target leak", target.closed, accepted)
        # A new request reuses an established physical connection after all
        # previous target TCP sessions have completed.
        batch(1)
        challenge()
        verify(outer)
        print(f"PASS XMUX {label}, total targets={accepted}, outer TCP={outer}", flush=True)


def migration(exe, legacy):
    """An upgraded listener must still serve an unchanged R2.7.0 client."""
    start = lb.start

    def launch(stack, binary, config, filename):
        if filename == "origin.json":
            config["inbounds"][0]["transport"]["fec"] = "auto"
        elif filename == "client.json":
            binary = legacy
        return start(stack, binary, config, filename)

    with patch.object(lb, "start", launch):
        fec.trial(exe, legacy, "old plain -> auto origin", tx=False)
        fec.trial(exe, legacy, "old fixed Vision -> auto origin", vision=True, stall=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("--legacy", type=Path, help="optional original R2.7.0 executable")
    args = ap.parse_args()
    exe = str(args.exe.resolve())
    legacy = str((args.legacy or args.exe).resolve())
    with tempfile.TemporaryDirectory(prefix="sb-mux-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            run(legacy, fec.FEC, unpooled=True)
            run(exe, "off")
            run(exe, "auto")
            run(exe, fec.FEC)
            run(exe, fec.FEC, vision=True)
            run(exe, "off", reject_origin=legacy)
            run(exe, "auto", only_mux=True)
            migration(exe, legacy)
        except Exception:
            for log in Path().glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-2200:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
