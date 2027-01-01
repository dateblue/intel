"""Loopback XMUX pool size, isolation, full-duplex, FIN and compatibility tests."""
import hashlib
import json
import secrets
import subprocess
import uuid
from concurrent.futures import Future
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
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

import loopback as lb


class Local(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, stack, handler, **fields):
        super().__init__((lb.H, 0), handler)
        stack.enter_context(self)
        self.port = self.server_address[1]
        self.accepted = {}
        self.called = threading.Event()
        self.__dict__.update(fields)
        threading.Thread(target=self.serve_forever, args=(.05,), daemon=True).start()
        stack.callback(self.shutdown)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(30)
        self.accepted[address] = len(self.accepted)
        self.called.set()
        return sock, address


def forward(reader, writer):
    try:
        while data := reader.recv(32768):
            writer.sendall(data)
        writer.shutdown(socket.SHUT_WR)
    except OSError:
        with contextlib.suppress(OSError):
            writer.shutdown(socket.SHUT_WR)


class Link(socketserver.BaseRequestHandler):
    def handle(self):
        for _ in range(120):
            try:
                upstream = socket.create_connection((lb.H, self.server.origin), timeout=30)
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise TimeoutError("origin not listening")
        with upstream:
            for sock in (self.request, upstream):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            up = threading.Thread(target=forward,
                                  args=(self.request, upstream),
                                  daemon=True)
            up.start()
            forward(upstream, self.request)
            # A downstream FIN can precede the whole upload. Keep the other
            # leg alive for its normal socket timeout in half-close trials.
            up.join(self.server.join_timeout)


def verify_eof(sock, expected, direction):
    # Require a real EOF, including after the expected byte count. A reset,
    # extra late copy, truncated tail or hung half-close must fail.
    size = 0
    h = hashlib.sha256()
    while data := sock.recv(65536):
        h.update(data)
        size += len(data)
        assert size <= len(expected), f"{direction}: unexpected extra bytes"
    assert size == len(expected), f"{direction}: EOF after {size}/{len(expected)} bytes"
    assert h.digest() == hashlib.sha256(expected).digest(), f"{direction}: SHA256 mismatch"


def finish_writing(sock, data):
    sock.sendall(data)
    sock.shutdown(socket.SHUT_WR)


class HalfCloseTarget(socketserver.BaseRequestHandler):
    def handle(self):
        t = self.server
        try:
            if t.target_first:
                finish_writing(self.request, t.download)
            verify_eof(self.request, t.upload, "upload")
            if not t.target_first:
                finish_writing(self.request, t.download)
        except Exception as exc:
            t.finished.set_exception(exc)
        else:
            t.finished.set_result(None)


def half_close(sock, target):
    if not target.target_first:
        finish_writing(sock, target.upload)
    verify_eof(sock, target.download, "download")
    if target.target_first:
        # The entire upload must remain writable after the peer's FIN.
        finish_writing(sock, target.upload)
    target.finished.result(timeout=32)
    print(f"  EOF + SHA256 OK upload={len(target.upload)} download={len(target.download)}", flush=True)


def pair(exe, origin, cover, link, socks, vision, tx, rx):
    inbound = json.loads((lb.ROOT / "examples/server.json").read_text())["inbounds"][0]
    outbound = json.loads((lb.ROOT / "examples/client.json").read_text())["outbounds"][0]
    inbound.update(listen=lb.H, listen_port=origin)
    outbound.update(server=lb.H, server_port=link)
    inbound["users"][0]["uuid"] = outbound["uuid"] = str(uuid.uuid4())
    if vision:
        inbound["users"][0]["flow"] = outbound["flow"] = "xtls-rprx-vision"
    for node, enabled in ((inbound, rx), (outbound, tx)):
        node["tls"]["server_name"] = "localhost"
        transport = node["transport"]
        transport["xmux"] = enabled
        if vision:
            transport["vision_inner_tls"] = True
    keys = dict(line.split(": ", 1) for line in subprocess.check_output(
        [exe, "generate", "reality-keypair"], text=True, timeout=10).strip().splitlines())
    short = secrets.token_hex(8)
    inbound["tls"]["reality"].update(private_key=keys["PrivateKey"], short_id=[short],
                                    handshake=dict(server=lb.H, server_port=cover))
    outbound["tls"]["reality"].update(public_key=keys["PublicKey"], short_id=short)
    direct = dict(type="direct", tag="local")
    return (dict(inbounds=[inbound], outbounds=[direct], log=dict(level="info")),
            dict(inbounds=[dict(type="socks", listen=lb.H, listen_port=socks)],
                 outbounds=[outbound, direct], route=dict(final=outbound["tag"]),
                 log=dict(level="info")))


def reject(socks, target, link):
    with lb.proxy(socks) as sock:
        sock.settimeout(18)
        try:
            lb.request(sock, 1, target.port)
            sock.sendall(b"no downgrade")
            assert not sock.recv(1), "received target bytes from an incompatible server"
        except (ConnectionError, RuntimeError):
            pass
        except AssertionError as err:
            # lb.request() includes the four-byte negative SOCKS reply.
            reply = err.args[0] if err.args else None
            if not (isinstance(reply, bytes) and reply[0] == 5 and reply[1] != 0):
                raise
    assert link.called.is_set(), "server was not contacted"
    assert not target.called.wait(.3), "unexpected target dial on XMUX mismatch"


class Listener(Local):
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


def run(exe, *, vision=False, reject_origin=False, unpooled=False, reserve=False):
    label = f"vision={vision} unpooled={unpooled} reject={reject_origin}"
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
        link = Listener(stack, Link, join_timeout=32)
        cover = lb.serve(stack, lb.Cover)
        link.origin = lb.port()
        socks = lb.port()
        while socks == link.origin:
            socks = lb.port()
        server, client = pair(exe, link.origin, cover, link.port, socks, vision,
                              not unpooled, not (reject_origin or unpooled))
        with patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
            procs = [lb.start(stack, exe, server, "origin.json"),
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
        if reject_origin:
            reject(socks, target, link)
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

        # Count the real outer sockets, independently of internal metrics.
        batch(8)
        outer = 8 if unpooled else 4
        challenge()
        verify(outer)
        if reserve:
            # Cross the preconnect threshold on the eight existing
            # streams only after all four carriers have delivered data.
            challenge()
            end = time.monotonic() + 3
            while len(link.accepted) == outer and time.monotonic() < end:
                time.sleep(.02)
            verify(outer + 1)
            time.sleep(.25)
            batch(1)
            verify(outer + 1)
            challenge()
            verify(outer + 1)
            print("PASS busy direct pool, one spare without target, ninth flow reused it",flush=True)
            return
        cancel(live.pop(0))
        # A local close does not mean that the SOCKS relay has consumed
        # the RST. Wait for cancellation at the far target before the
        # remaining seven streams cross the busy-pool threshold.
        with target.finished:
            assert target.finished.wait_for(lambda: target.closed == 1, timeout=12), (
                "cancellation not isolated", target.closed, accepted)
        challenge()
        verify(outer)
        for s in live:
            s.close()
        live.clear()
        with target.finished:
            assert target.finished.wait_for(lambda: target.closed == accepted, timeout=12), (
                "target leak", target.closed, accepted)
        batch(1)
        challenge()
        verify(outer + int(unpooled))
        print(f"PASS {label}, eight simultaneous targets on {outer} TCP, RST and reuse", flush=True)
        for first in (False, True):
            endpoint = Listener(stack, HalfCloseTarget, target_first=first, finished=Future(),
                                upload=os.urandom(3 * 1048576 + 37), download=os.urandom(3 * 1048576 + 91))
            with lb.proxy(socks) as raw:
                raw.settimeout(30)
                lb.request(raw, 1, endpoint.port)
                half_close(raw, endpoint)
            roundtrip(live[0], 4097)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("--reserve",action="store_true")
    args = ap.parse_args()
    exe = str(args.exe.resolve())
    with tempfile.TemporaryDirectory(prefix="sb-mux-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            if args.reserve:
                run(exe,reserve=True)
                return
            run(exe, unpooled=True)
            run(exe)
            run(exe, vision=True)
            run(exe, reject_origin=True)
        except Exception:
            for log in Path().glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-2200:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
