"""Exercise SB-XHTTP XOR 2+1 on real loopback TCP connections.

The first accepted outer TCP is the first data lane. Hold its downstream
bytes until the application receives the next random block through the
other two lanes. This tests progress without a minimum speed requirement.
Use --legacy to run the two migration checks against a second executable.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import Future
from unittest.mock import patch

import loopback as lb


MIB = 1 << 20
FEC = "xor-2+1"
TRACE = "SB-FEC recovered"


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


class PathControl:
    def __init__(self, stall, shared):
        self.lock = threading.Lock()
        self.stall = stall
        self.shared = shared
        self.active = False
        self.paused = threading.Event()
        self.release = threading.Event()
        self.resumed = threading.Event()
        self.bytes = {}
        self.due = 0.
        self.mbps = 48

    def before_write(self, lane, n):
        # One shared serialization clock over *all* lanes. Do not sleep with
        # the lock held. The two rates describe the wire, including parity.
        with self.lock:
            self.bytes[lane] = self.bytes.get(lane, 0) + n
            if not self.active:
                return
            if self.stall and lane == 0 and not self.paused.is_set():
                self.since = time.monotonic()
                self.paused.set()
                hold = True
            else:
                hold = False
            if self.shared:
                self.due = max(time.monotonic(), self.due) + n * 8 / (self.mbps * 1e6)
            due = self.due
        if hold:
            # A watchdog aborts the test on deadlock. It never silently
            # delivers the held bytes and lets the recovery assertion pass.
            if not self.release.wait(20):
                raise TimeoutError("data lane never released")
            self.resumed.set()
        if due > time.monotonic():
            time.sleep(max(0., due - time.monotonic()))


def forward(reader, writer, control=None, lane=None):
    try:
        while data := reader.recv(32768):
            if control is not None:
                control.before_write(lane, len(data))
            writer.sendall(data)
        writer.shutdown(socket.SHUT_WR)
    except OSError:
        with contextlib.suppress(OSError):
            writer.shutdown(socket.SHUT_WR)


class Link(socketserver.BaseRequestHandler):
    def handle(self):
        lane = self.server.accepted[self.client_address]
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
                                  args=(self.request, upstream, getattr(self.server, "up_control", None), lane),
                                  daemon=True)
            up.start()
            forward(upstream, self.request, self.server.control, lane)
            # A downstream FIN can precede the whole upload. Keep the other
            # leg alive for its normal socket timeout in half-close trials.
            up.join(self.server.join_timeout)


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        t = self.server
        stream = t.ctx.wrap_socket(self.request, server_side=True) if t.ctx else self.request
        with stream:
            upload = lb.read_exact(stream, len(t.upload))
            stream.sendall(hashlib.sha256(upload).digest() + t.warmup)
            # No challenge byte can be queued before the client arms the
            # stall. Keep the remainder back until the client proves progress.
            assert lb.read_exact(stream, 1) == b"B"
            # Lockstep only for the gated challenge. A queue deliberately
            # shedding parity under overload would test a different case.
            for i in range(0, len(t.block), t.step):
                if i:
                    assert lb.read_exact(stream, 1) == b"N"
                stream.sendall(t.block[i:i + t.step])
            assert lb.read_exact(stream, 1) == b"C"
            stream.sendall(t.tail)
            assert lb.read_exact(stream, 32) == t.expected
            stream.sendall(b"ok")


def verify_eof(sock, expected, direction):
    # Require a real EOF, including after the expected byte count. A reset,
    # extra late copy, truncated last stripe or hung half-close must fail.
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
        transport.pop("fec", None)
        if enabled:
            transport["fec"] = FEC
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
    assert link.control.bytes.get(0, 0), "server was not contacted"
    assert not target.called.wait(.3), "unexpected target dial on FEC mismatch"


def transfer(sock, target, ctl):
    start = time.monotonic()
    sock.sendall(target.upload)
    assert lb.read_exact(sock, 32) == hashlib.sha256(target.upload).digest(), "upload SHA256"
    h = hashlib.sha256(lb.read_exact(sock, len(target.warmup)))
    with ctl.lock:
        ctl.active = True
        before = dict(ctl.bytes)
    t0 = time.monotonic()
    sock.sendall(b"B")
    if ctl.stall:
        assert ctl.paused.wait(10), "no bytes encountered on the first lane"
    sock.settimeout(15)
    for i in range(0, len(target.block), target.step):
        if i:
            sock.sendall(b"N")
        expected = target.block[i:i + target.step]
        part = lb.read_exact(sock, len(expected))
        assert part == expected, "corrupt data before lane release"
        h.update(part)
    t1 = time.monotonic()
    if ctl.stall:
        assert not ctl.resumed.is_set()
        assert all(ctl.bytes.get(i, 0) > before.get(i, 0) for i in (1, 2))
        assert TRACE in Path("client.json.log").read_text(errors="replace"), "no client repair trace"
        time.sleep(max(0., .300 - (time.monotonic() - ctl.since)))
        print(f"  {len(target.block)} verified bytes before releasing lane 0, "
              f"held {(time.monotonic()-ctl.since)*1000:.0f} ms", flush=True)
        ctl.release.set()
        assert ctl.resumed.wait(3)
    with ctl.lock:
        ctl.mbps = 24
    sock.sendall(b"C")
    h.update(lb.read_exact(sock, len(target.tail)))
    end = time.monotonic()
    assert h.digest() == target.expected, "download SHA256"
    sock.sendall(h.digest())
    assert lb.read_exact(sock, 2) == b"ok"
    print(f"  upload/download SHA256 OK, elapsed={end-start:.3f}s", flush=True)
    if ctl.shared:
        rates = len(target.block)*8e-6/(t1-t0), len(target.tail)*8e-6/(end-t1)
        print(f"  shared 48->24 Mbps, application {rates[0]:.2f}->{rates[1]:.2f} Mbps", flush=True)
        return rates


def trial(exe, legacy, name, *, tx=True, rx=True, stall=False, vision=False, shared=False,
          target_first=None, udp_only=False, reply_size=3*MIB + 91):
    rates = None
    print(f"Running {name}", flush=True)
    with contextlib.ExitStack() as st:
        tls = None
        if vision:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.load_cert_chain("leaf.pem", "leaf.key")
        ctl = PathControl(stall, shared)
        if target_first is None:
            target = Local(st, Target, ctx=tls, step=MIB if shared else 16384,
                           upload=os.urandom(MIB + 93), warmup=os.urandom(16391),
                           block=os.urandom(MIB if shared else 131109), tail=os.urandom(2*MIB + 17))
            target.expected = hashlib.sha256(target.warmup + target.block + target.tail).digest()
        else:
            target = Local(st, HalfCloseTarget, target_first=target_first, finished=Future(),
                           upload=os.urandom(3*MIB + 37),
                           download=os.urandom(113 if target_first else reply_size))
        cover = lb.serve(st, lb.Cover)
        link = Local(st, Link, control=ctl, join_timeout=2 if target_first is None else 32)
        link.origin = lb.port()
        socks = lb.port()
        while socks == link.origin:
            socks = lb.port()
        server, client = pair(exe, link.origin, cover, link.port, socks, vision, tx, rx)
        if target_first is not None:
            # Include worker errors in the failure report, even when SOCKS
            # teardown later logs a normal listener shutdown.
            client["log"]["level"] = "debug"
        with patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
            procs = [lb.start(st, legacy if tx and not rx else exe, server, "origin.json"),
                     lb.start(st, legacy if not tx and rx else exe, client, "client.json")]
        st.callback(ctl.release.set)
        for _ in range(120):
            assert all(p.poll() is None for p in procs), "child exited during startup"
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("SOCKS did not start")
        if udp_only:
            udp = lb.serve(st, lb.UDP)
            with lb.proxy(socks) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                _, port = lb.request(control, 3, 0)
                sock.settimeout(8)
                for n in (57, 1100, 1350):
                    payload = os.urandom(n)
                    packet = bytes([0, 0, 0, 1]) + socket.inet_aton(lb.H) + udp.to_bytes(2, "big") + payload
                    sock.sendto(packet, (lb.H, port))
                    assert sock.recvfrom(65536)[0][10:] == payload
            assert len(link.accepted) == 1 and not target.accepted
        elif tx and not rx:
            reject(socks, target, link)
        else:
            with lb.proxy(socks) as raw:
                raw.settimeout(30)
                lb.request(raw, 1, target.port)
                if target_first is not None:
                    half_close(raw, target)
                elif vision:
                    ctx = ssl.create_default_context(cafile="ca.pem")
                    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                    with ctx.wrap_socket(raw, server_hostname="localhost") as stream:
                        transfer(stream, target, ctl)
                else:
                    rates = transfer(raw, target, ctl)
            assert len(target.accepted) == 1, "duplicate or missing target connection"
            lanes = 3 if tx else 1
            assert len(link.accepted) == lanes and len(ctl.bytes) == lanes, ctl.bytes
        assert all(p.poll() is None for p in procs), "child crashed"
        events = Path("client.json.log").read_text(errors="replace").count(TRACE)
        print(f"PASS {name} outer TCP={len(link.accepted)} target TCP={len(target.accepted)} "
              f"downstream bytes={dict(sorted(ctl.bytes.items()))} repair traces={events}", flush=True)
        return rates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--legacy", type=Path, help="optional original 2.6.6 executable")
    parser.add_argument("--compare", type=int, default=0, metavar="PAIRS",
                        help="run only paired 48->24 Mbps bottleneck trials in alternating order")
    args = parser.parse_args()
    if not 0 <= args.compare <= 100:
        parser.error("expected 1 to 100 pairs, or 0 for the normal test suite")
    exe = str(args.exe.resolve())
    legacy = str((args.legacy or args.exe).resolve())
    with tempfile.TemporaryDirectory(prefix="sb-fec-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            if args.compare:
                results = {False: [], True: []}
                for i in range(args.compare):
                    for enabled in ([False, True] if i % 2 == 0 else [True, False]):
                        rates = trial(exe, exe, f"shared fec={enabled} trial={i+1}",
                                      tx=enabled, rx=enabled, shared=True)
                        results[enabled].append(rates)
                for enabled, rows in results.items():
                    a, b = map(statistics.median, zip(*rows))
                    print(f"median {len(rows)} pairs fec={enabled} {a:.2f}->{b:.2f} Mbps")
                return
            trial(exe, legacy, "plain 2+1")
            trial(exe, legacy, "plain 2+1 held data lane", stall=True)
            trial(exe, legacy, "Vision TLS1.3 2+1", vision=True)
            trial(exe, legacy, "Vision TLS1.3 2+1 held data lane", vision=True, stall=True)
            print("Compatibility mode:", "second executable" if args.legacy else "FEC omitted", flush=True)
            trial(exe, legacy, "ordinary client -> enabled origin", tx=False)
            trial(exe, legacy, "enabled client -> ordinary origin must fail closed", rx=False)
            trial(exe, legacy, "ordinary shared bottleneck", tx=False, rx=False, shared=True)
            trial(exe, legacy, "2+1 shared bottleneck", shared=True)
            trial(exe, legacy, "2+1 target FIN before upload", target_first=True)
            trial(exe, legacy, "2+1 client FIN before reply", target_first=False)
            trial(exe, legacy, "2+1 client FIN before large reply",
                  target_first=False, reply_size=12*MIB + 91)
            trial(exe, legacy, "Vision 2+1 target FIN before upload", vision=True, target_first=True)
            trial(exe, legacy, "Vision 2+1 client FIN before reply", vision=True, target_first=False)
            trial(exe, legacy, "ordinary UDP on 2+1 profile", udp_only=True)
            trial(exe, legacy, "Vision UDP on 2+1 profile", udp_only=True, vision=True)
        except Exception:
            for f in Path().glob("*.log"):
                log = f.read_text(errors="replace")
                for line in log[:-1600].splitlines():
                    if "SB-FEC stopped" in line or "SB-FEC transfer failed" in line:
                        print(f.name, line, file=sys.stderr)
                print(f.name, log[-1600:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
