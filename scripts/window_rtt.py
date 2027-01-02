"""End-to-end SB-XHTTP + Vision check with pipelined delay on the outer TCP leg.

All sockets, keys and certificate authorities are local to this run. The reported
rates are diagnostics on a shared runner, never a minimum speed assertion.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from unittest.mock import patch

import loopback as lb

MIB = 1 << 20
BLOCK = bytes(range(256)) * 256
COUNT = 416  # 26 MiB, crosses both growth thresholds
TAIL = b"end-of-payload!"
SIZE = len(BLOCK) * COUNT + len(TAIL)


def send_blob(sock, step=None):
    for i in range(COUNT):
        if step is not None:
            if i == 48:
                # Let the first active PING complete after 3 MiB. The next
                # burst crosses the byte budget on the changed path.
                time.sleep(3.5)
                step.set()
            if i == 96:
                time.sleep(1.3)
        sock.sendall(BLOCK)
    sock.sendall(TAIL)


def digest(sock):
    h = hashlib.sha256()
    left = SIZE
    while left:
        data = sock.recv(min(left, 65536))
        if not data:
            raise EOFError(f"missing {left} bytes")
        h.update(data)
        left -= len(data)
    return h.digest()


class Data(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(60)
        with self.server.ctx.wrap_socket(self.request, server_side=True) as s:
            assert s.version() == "TLSv1.3"
            s.sendall(digest(s))
            send_blob(s, self.server.step)


def delayed_pipe(reader, writer, seconds, step=None):
    # One delay per direction, not one blocking sleep for every packet.
    # At most 16 MiB of staged data per leg. Backpressure propagates to TCP.
    pending = queue.Queue(256)
    done = threading.Event()

    def consume():
        try:
            while True:
                item = pending.get()
                if item is None:
                    return
                due, data = item
                wait = due - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                if not data:
                    writer.shutdown(socket.SHUT_WR)
                    return
                writer.sendall(data)
        except OSError:
            pass
        finally:
            done.set()

    def offer(item):
        while not done.is_set():
            try:
                pending.put(item, timeout=.2)
                return
            except queue.Full:
                continue

    thread = threading.Thread(target=consume, daemon=True)
    thread.start()
    try:
        while not done.is_set():
            data = reader.recv(65536)
            delay = .2 if step is not None and step.is_set() else seconds
            offer((time.monotonic() + delay, data))
            if not data:
                break
    except OSError:
        pass
    finally:
        offer(None)
        thread.join(2)


class StopReads:
    """Drop writes to a formerly healthy socket without closing it."""
    def __init__(self, sock, edge):
        self.sock, self.edge = sock, edge

    def __getattr__(self, key):
        return getattr(self.sock, key)

    def recv(self, size):
        while data := self.sock.recv(size):
            if not self.edge.stale.is_set():
                return data
            self.edge.dropped.set()
        return b''


class Link(socketserver.BaseRequestHandler):
    def handle(self):
        for _ in range(80):
            try:
                connected = socket.create_connection((lb.H, self.server.remote), 5)
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise TimeoutError("SB-XHTTP origin did not bind")
        with connected as target:
            for sock in (self.request, target):
                sock.settimeout(60)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            delay = self.server.rtt / 2000
            up = threading.Thread(target=delayed_pipe, args=(self.request, target, delay, self.server.step), daemon=True)
            up.start()
            delayed_pipe(target, self.request, delay, self.server.step)
            up.join(2)


def listener(stack, handler, **settings):
    s = stack.enter_context(socketserver.ThreadingTCPServer((lb.H, 0), handler))
    s.daemon_threads = True
    for key, value in settings.items():
        setattr(s, key, value)
    threading.Thread(target=s.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(s.shutdown)
    return s.server_address[1]


def trial(exe, rtt, window, expected, change=False, mux=False):
    step = threading.Event() if change else None
    with contextlib.ExitStack() as st:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain("leaf.pem", "leaf.key")
        target = listener(st, Data, ctx=tls, step=step)
        cover = lb.serve(st, lb.Cover)
        remote = lb.port()
        link = listener(st, Link, rtt=rtt, remote=remote, step=step)
        socks = lb.port()
        while socks == remote:
            socks = lb.port()
        inbound = json.loads((lb.ROOT / "examples/server.json").read_text())["inbounds"][0]
        outbound = json.loads((lb.ROOT / "examples/client.json").read_text())["outbounds"][0]
        keys = dict(line.split(": ", 1) for line in subprocess.check_output(
            [exe, "generate", "reality-keypair"], text=True, timeout=10).strip().splitlines())
        inbound.update(listen=lb.H, listen_port=remote)
        outbound.update(server=lb.H, server_port=link)
        inbound["users"][0]["uuid"] = outbound["uuid"] = str(uuid.uuid4())
        inbound["users"][0]["flow"] = outbound["flow"] = "xtls-rprx-vision"
        short = secrets.token_hex(8)
        for node in (inbound, outbound):
            node["transport"].update(vision_inner_tls=True, direct_receive_window=window)
            if mux:
                node["transport"].update(xmux=True)
            node["tls"]["server_name"] = "localhost"
        inbound["tls"]["reality"].update(private_key=keys["PrivateKey"],
            short_id=[short], handshake=dict(server=lb.H, server_port=cover))
        outbound["tls"]["reality"].update(public_key=keys["PublicKey"], short_id=short)
        if change:
            outbound["transport"]["recovery_profile"] = "fast"
        direct = dict(type="direct", tag="local")
        server = dict(inbounds=[inbound], outbounds=[direct], log=dict(level="info"))
        client = dict(inbounds=[dict(type="socks", listen=lb.H, listen_port=socks)],
                      outbounds=[outbound, direct], route=dict(final=outbound["tag"]),
                      log=dict(level="info"))
        with patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
            procs = [lb.start(st, exe, config, name + ".json") for name, config in
                     (("origin", server), ("client", client))]
        for _ in range(100):
            assert all(p.poll() is None for p in procs), "child exited during startup"
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("SOCKS listener did not start")
        ctx = ssl.create_default_context(cafile="ca.pem")
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        with lb.proxy(socks) as s:
            s.settimeout(60)
            lb.request(s, 1, target)
            with ctx.wrap_socket(s, server_hostname="localhost") as secured:
                start = time.monotonic()
                send_blob(secured)
                assert lb.read_exact(secured, 32) == expected, "upload digest mismatch"
                ack = time.monotonic()
                assert digest(secured) == expected, "download digest mismatch"
                finish = time.monotonic()
        observed = []
        for name in ("origin", "client"):
            log = Path(name + ".json.log").read_text(errors="replace")
            assert "SB-XHTTP Vision DIRECT over h2" in log, name
            applied = [line.rsplit(" ", 1)[-1] for line in log.splitlines()
                       if "SB-XHTTP rx window " in line]
            samples = [int(line.split("SB-XHTTP active RTT ", 1)[1].split()[0])
                       for line in log.splitlines() if "SB-XHTTP active RTT " in line]
            if (window and not mux) or name == "origin":
                assert not samples, "unexpected active PING sampling"
            if name == "client" and change:
                print("Active H2 RTT samples in ms", samples, flush=True)
                assert len(samples) >= 2, "no follow-up RTT sample after the path changed"
                assert max(samples[1:]) >= 300, "delayed H2 response was not sampled"
            if window:
                assert not applied, "fixed receive window changed"
            observed.append(",".join(applied) or "initial")
        label = f"{rtt}->400" if change else str(rtt)
        print(f"RTT={label}ms xmux={mux} mode={'fixed4' if window else 'auto'} "
              f"up={8*SIZE/(ack-start)/1e6:.1f} down={8*SIZE/(finish-ack)/1e6:.1f} Mbps "
              f"applied bytes (server/client)={' / '.join(observed)} SHA256=OK", flush=True)


def main():
    exe = str(Path(sys.argv[1]).resolve())
    expected = hashlib.sha256()
    for _ in range(COUNT):
        expected.update(BLOCK)
    expected.update(TAIL)
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        for rtt in (50, 150, 300):
            for window in (4 * MIB, 0):
                trial(exe, rtt, window, expected.digest())
        trial(exe, 50, 0, expected.digest(), change=True)
        for window in (4 * MIB, 0):
            trial(exe, 150, window, expected.digest(), mux=True)


if __name__ == "__main__":
    main()
