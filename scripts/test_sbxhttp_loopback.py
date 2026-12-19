#!/usr/bin/env python3
"""Offline two-process smoke tests. Requires Python 3.10+, openssl and a local key generator.

Example: python3 test_sbxhttp_loopback.py --client ./sing-box --server ./sing-box --keygen ./sb-vlessenc-keygen
No remote address, system route, user credential or existing configuration is used.
Optional --modes naive requires Naive outbound support and the matching Cronet library.
Optional --modes cdn-auto checks H2 fallback behind a local UDP sink, not successful H3.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid

HOST = "127.0.0.1"
SNI = "sbx.test"
MODES = ["direct", "direct-enc", "cdn", "hy2", "tuic", "direct-enc-vision", "direct-inner-vision", "direct-vless-vision"]
ENC = {"direct-enc", "direct-enc-vision", "cdn", "cdn-auto"}


def readn(stream, size):
    data = bytearray()
    while len(data) < size:
        b = stream.recv(min(size - len(data), 131072))
        if not b:
            raise EOFError(f"unexpected EOF after {len(data)}/{size} bytes")
        data.extend(b)
    return bytes(data)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(60)
        if self.server.ctx:
            with self.server.ctx.wrap_socket(self.request, server_side=True) as tls:
                self.request = tls
                self.transfer()
        else:
            self.transfer()

    def transfer(self):
        size, = struct.unpack("!I", readn(self.request, 4))
        if not 0 < size <= 32 << 20:
            raise ValueError("invalid local test size")
        received = readn(self.request, size)
        # A full-byte comparison at the client checks the response, a separate
        # hash computed at this endpoint checks the bytes delivered upstream.
        self.request.sendall(hashlib.sha256(received).digest() + received[::-1])
        self.request.recv(1)


class TLSOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        # The REALITY handshake target is also local. The test certificate
        # and private keys are generated specifically for each invocation.
        self.request.settimeout(12)
        try:
            with self.server.ctx.wrap_socket(self.request, server_side=True) as s:
                s.recv(1)
        except OSError:
            pass  # REALITY drops the origin socket during a verified handshake.


@contextlib.contextmanager
def endpoint(handler, ctx=None):
    with socketserver.ThreadingTCPServer((HOST, 0), handler) as server:
        server.daemon_threads = True
        server.ctx = ctx
        t = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        t.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            t.join()


def test_transfer(socks_port, target_port, size, client_ctx, idle):
    with socket.create_connection((HOST, socks_port), timeout=20) as s:
        s.sendall(b"\x05\x01\x00")
        if readn(s, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS authentication failed")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", target_port))
        header = readn(s, 4)
        if header[:3] != b"\x05\x00\x00":
            raise RuntimeError(f"SOCKS CONNECT failed {header.hex()}")
        addr_size = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            addr_size = readn(s, 1)[0]
        if not addr_size:
            raise RuntimeError("bad SOCKS reply")
        readn(s, addr_size + 2)
        if client_ctx:
            with client_ctx.wrap_socket(s, server_hostname=SNI) as tls:
                return send_payload(tls, size, idle)
        return send_payload(s, size, idle)


def send_payload(s, size, idle):
    payload = os.urandom(size)
    if idle and size == 17:
        s.sendall(struct.pack("!I", size) + payload[:1])
        time.sleep(idle)
        s.sendall(payload[1:])
    else:
        s.sendall(struct.pack("!I", size) + payload)
    if readn(s, 32) != hashlib.sha256(payload).digest():
        raise RuntimeError("upstream SHA-256 mismatch")
    if readn(s, size) != payload[::-1]:
        raise RuntimeError("downstream data mismatch")
    s.sendall(b"!")
    return size


def free_port(udp=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def launch(binary, folder, name, config):
    path = folder / (name + ".json")
    path.write_text(json.dumps(config), encoding="utf-8")
    logfile = folder / (name + ".log")
    with logfile.open("w") as out:
        subprocess.run([binary, "check", "-c", path], cwd=folder, check=True,
                       stdout=out, stderr=subprocess.STDOUT, timeout=15)
        process = subprocess.Popen([binary, "run", "-c", path], cwd=folder,
                                   stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"{name} exited {process.returncode}")
                if "sing-box started" in logfile.read_text(errors="replace"):
                    break
                time.sleep(0.025)
            else:
                raise TimeoutError(f"{name} not ready")
            yield
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited {process.returncode}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def run_mode(args, folder, target_port, origin_port, mode):
    proxy_port = free_port(mode in ("hy2", "tuic", "hy2-bbr3", "tuic-bbr3"))
    cfg = {"enabled": True, "server_name": SNI, "alpn": ["h3" if mode in ("hy2", "tuic", "hy2-bbr3", "tuic-bbr3") else "h2"]}
    inbound = {"listen": HOST, "listen_port": proxy_port, "tag": "tunnel",
               "tls": cfg.copy()}
    outbound = {"server": HOST, "server_port": proxy_port, "tag": "tunnel",
                "tls": cfg.copy()}
    if mode.startswith("direct"):
        keys = subprocess.check_output([args.server, "generate", "reality-keypair"], text=True)
        pair = dict(line.split(": ", 1) for line in keys.splitlines() if ": " in line)
        sid = secrets.token_hex(8)
        inbound["tls"]["reality"] = {
            "enabled": True, "private_key": pair["PrivateKey"], "short_id": [sid],
            "handshake": {"server": HOST, "server_port": origin_port},
        }
        outbound["tls"]["reality"] = {
            "enabled": True, "public_key": pair["PublicKey"], "short_id": sid,
        }
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": "chrome"}
    else:
        inbound["tls"].update(certificate_path=str(folder / "cert.pem"), key_path=str(folder / "key.pem"))
        outbound["tls"].update(certificate_path=str(folder / "cert.pem"), insecure=False)
    if mode in ("hy2", "hy2-bbr3"):
        shared = {"type": "hysteria2", "obfs": {"type": "gecko", "password": secrets.token_hex(16)}}
        password = secrets.token_hex(16)
        inbound.update(shared, users=[{"name": "test", "password": password}])
        outbound.update(shared, password=password)
        if mode == "hy2-bbr3":
            inbound["bbr_profile"] = outbound["bbr_profile"] = "bbr3"
    elif mode in ("tuic", "tuic-bbr3"):
        user = {"uuid": str(uuid.uuid4()), "password": secrets.token_hex(16)}
        inbound.update(type="tuic", users=[user])
        outbound.update(user, type="tuic")
        if mode == "tuic-bbr3":
            inbound["congestion_control"] = outbound["congestion_control"] = "bbr3"
    elif mode == "naive":
        user = {"username": "loopback", "password": secrets.token_hex(16)}
        inbound.update(type="naive", users=[user], network="tcp")
        del outbound["tls"]["alpn"]
        outbound.update(user, type="naive")
    else:
        uid = str(uuid.uuid4())
        transport = {"type": "sbxhttp", "path": "/local-test"}
        if mode == "direct-fast":
            transport.update(recovery_profile="fast", direct_receive_window=8 << 20)
        if mode in {"cdn", "cdn-auto"}:
            transport["mode"] = "cdn"
        inbound.update(type="vless", transport=transport, users=[{"name": "test", "uuid": uid}])
        outbound.update(type="vless", transport=transport, uuid=uid)
        if mode == "cdn-auto":
            outbound["transport"] = dict(transport, cdn_protocol="auto")
        if mode.endswith("-vision"):
            inbound["users"][0]["flow"] = outbound["flow"] = "xtls-rprx-vision"
            if mode == "direct-inner-vision":
                transport["vision_inner_tls"] = True
            if mode == "direct-vless-vision":
                del inbound["transport"], outbound["transport"]
        if mode in ENC:
            specs = subprocess.check_output([args.keygen], text=True)
            inbound["decryption"], outbound["encryption"] = [
                s for s in specs.splitlines() if s.startswith("mlkem768x25519plus.native.1rtt.")
            ]
    log = {"level": "debug", "timestamp": False}
    server = {"log": log, "inbounds": [inbound], "outbounds": [{"type": "direct", "tag": "local"}]}
    with contextlib.ExitStack() as cleanup:
        if mode == "cdn-auto":
            # Bind a local UDP sink to emulate an unreachable QUIC edge.
            sink = cleanup.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            sink.bind((HOST, proxy_port))
        cleanup.enter_context(launch(args.server, folder, "server", server))
        port = free_port()
        client = {"log": log, "inbounds": [{"type": "socks", "listen": HOST, "listen_port": port}],
                  "outbounds": [outbound], "route": {"final": "tunnel"}}
        if mode == "naive":
            client["dns"] = {"servers": [{"type": "hosts", "tag": "local-hosts",
                                          "predefined": {SNI: [HOST]}}], "final": "local-hosts"}
            outbound["domain_resolver"] = "local-hosts"
        with launch(args.client, folder, "client", client):
            client_ctx = None
            if mode.endswith("-vision"):
                client_ctx = ssl.create_default_context(cafile=str(folder / "cert.pem"))
                client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            sizes = [17, 8193, 131073, args.mib * 1024 * 1024]
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
                amounts = list(pool.map(lambda n: test_transfer(port, target_port, n, client_ctx, args.idle), sizes))
        if mode == "cdn-auto" and "backing off to H2" not in (folder / "client.log").read_text():
            raise RuntimeError("expected HTTP/3 to HTTP/2 fallback")
        if mode in ENC:
            for role, text in [("client", "VLESS encryption handshake completed"),
                               ("server", "VLESS decryption handshake completed")]:
                if (folder / (role + ".log")).read_text().count(text) < len(sizes):
                    raise RuntimeError("incomplete ENC handshake log")
    print(f"PASS {args.client.name} -> {args.server.name} {mode}: "
          f"{len(amounts)} sessions, {sum(amounts)} payload bytes each direction, "
          f"verified upstream hash and exact downstream bytes (idle={args.idle}s)", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("client", "server", "keygen"):
        p.add_argument("--" + name, required=True, type=lambda path: Path(path).resolve(strict=True))
    p.add_argument("--modes", nargs="+", choices=MODES + ["hy2-bbr3", "tuic-bbr3", "naive", "cdn-auto", "direct-fast"], default=MODES)
    p.add_argument("--mib", type=int, default=6, choices=range(1, 33))
    p.add_argument("--idle", type=int, default=0, choices=range(0, 41),
                   help="Pause in the middle of the first live data stream for this many seconds.")
    p.add_argument("--jobs", type=int, default=2, choices=range(1, 5))
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="sbx-loop-") as work:
        folder = Path(work).resolve()
        key, cert = folder / "key.pem", folder / "cert.pem"
        subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-days", "1", "-subj", "/CN=" + SNI, "-addext", "subjectAltName=DNS:" + SNI,
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.set_alpn_protocols(["h2"])
        tls.load_cert_chain(cert, key)
        with endpoint(Echo) as target, endpoint(Echo, tls) as secure, endpoint(TLSOrigin, tls) as origin:
            for mode in args.modes:
                try:
                    run_mode(args, folder, secure if mode.endswith("-vision") else target, origin, mode)
                except BaseException:
                    for path in folder.glob("*.log"):
                        print(path.name, path.read_text(errors="replace")[-3000:], flush=True)
                    raise


if __name__ == "__main__":
    main()
