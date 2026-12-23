"""Hold one real stream through two port changes, including a lost first handshake.

The only UDP peers are two loopback sockets which behave like two NAT mappings
to the same HY2 listener. Tests use throwaway credentials and a local CA.
"""
import contextlib
import hashlib
import json
import os
import pathlib
import secrets
import select
import socket
import struct
import sys
import tempfile
import threading
import time
from contextlib import ExitStack

import loopback as lb


def configs(ip, base, ports, socks, random_interval=False, gecko_key=None):
    client = json.loads((lb.ROOT / "examples/client.json").read_text())
    server = json.loads((lb.ROOT / "examples/server.json").read_text())
    h = server["inbounds"][1]
    node = client["outbounds"][1]
    h.update(listen=ip, listen_port=base)
    server["inbounds"] = [h]
    h["users"][0]["password"] = node["password"] = secrets.token_hex(16)
    h["tls"].update(certificate_path="leaf.pem", key_path="leaf.key")
    node["tls"].update(server_name="localhost", certificate_path="ca.pem")
    del node["server_port"]
    node.update(server=ip, server_ports=[f"{p}:{p}" for p in ports], hop_interval="5s")
    if gecko_key:
        h["obfs"] = node["obfs"] = dict(type="gecko", password=gecko_key)
    if random_interval:
        node["hop_interval_max"] = "6s"
    client = dict(log={"level": "debug"},
                  inbounds=[dict(type="socks", listen=lb.H, listen_port=socks)],
                  outbounds=[node, dict(type="direct", tag="local")],
                  route={"final": node["tag"]})
    return server, client


class TwoPorts:
    def __init__(self, stack, ip, lose_first, key=None):
        self.key = key
        self.flights = {}
        self.complete = set()
        self.ip = ip
        self.family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        self.sockets = []
        for _ in range(2):
            s = stack.enter_context(socket.socket(self.family, socket.SOCK_DGRAM))
            s.bind((ip, 0))
            self.sockets.append(s)
        self.ports = [s.getsockname()[1] for s in self.sockets]
        with socket.socket(self.family, socket.SOCK_DGRAM) as temp:
            temp.bind((ip, 0))
            self.base = temp.getsockname()[1]
        self.stop = threading.Event()
        self.history = []
        self.lost = None
        self.failure = None
        self.lose_first = lose_first
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        stack.callback(self.close)

    def verify(self, block, direction, source, port):
        if self.key is None:
            return
        # Independent parser of the Go profile. Restrict it to the two
        # first complete flights so sustained transfers are not slowed down.
        if direction in self.complete:
            return
        assert len(block) > 8
        mask = hashlib.blake2b(self.key.encode() + block[:8], digest_size=32).digest()
        frame = bytes(b ^ mask[i % 32] for i, b in enumerate(block[8:]))
        if frame[0] & 0x80 == 0:
            return
        assert frame[0] == 0x80 and 512 <= len(block) <= 1200
        n, idx = frame[2] & 15, frame[2] >> 4
        offset = 5 + int.from_bytes(frame[3:5], "big")
        assert 2 <= n <= 8 and idx < n and offset <= len(frame)
        key = (direction, source, port, frame[1], n)
        parts = self.flights.setdefault(key, {})
        parts[idx] = frame[offset:]
        if len(parts) == n:
            packet = b"".join(parts[i] for i in range(n))
            assert packet and packet[0] & 0x80
            self.complete.add(direction)

    def run(self):
        destination = (self.ip, self.base)
        peers = {}
        try:
            while not self.stop.is_set():
                for sock in select.select(self.sockets, [], [], 0.04)[0]:
                    block, source = sock.recvfrom(65535)
                    if source[:2] == destination:
                        self.verify(block, "server", source, sock.getsockname()[1])
                        if sock in peers:
                            sock.sendto(block, peers[sock])
                        continue
                    assert source[0] == self.ip
                    number = sock.getsockname()[1]
                    if self.lose_first:
                        if self.lost is None:
                            self.lost = number
                        if number == self.lost:
                            continue
                        self.lose_first = False
                    self.verify(block, "client", source, number)
                    if not self.history or self.history[-1][0] != number:
                        self.history.append((number, time.monotonic(), source[1]))
                    peers[sock] = source
                    sock.sendto(block, destination)
        except BaseException as exc:
            self.failure = exc

    def close(self):
        self.stop.set()
        self.thread.join(2)
        if self.failure:
            raise self.failure
        assert not self.thread.is_alive()


def await_proxy(port, *processes):
    for _ in range(160):
        if any(p.poll() is not None for p in processes):
            raise RuntimeError("child exited")
        try:
            with socket.create_connection((lb.H, port), .15):
                time.sleep(.25)
                return
        except OSError:
            time.sleep(.05)
    raise TimeoutError("SOCKS startup")


def exchange(s, length=8192):
    payload = os.urandom(length)
    s.sendall(payload)
    assert lb.read_exact(s, length) == payload


def udp_exchange(sock, bound, echo):
    payload = os.urandom(900)
    header = b'\0\0\0\1' + socket.inet_aton(lb.H) + struct.pack("!H", echo)
    sock.sendto(header + payload, (lb.H, bound))
    assert sock.recvfrom(65535)[0][10:] == payload


def run(exe, ip, retry, gecko=False):
    with ExitStack() as st:
        tcp = lb.serve(st, lb.Echo)
        udp = lb.serve(st, lb.UDP)
        key = secrets.token_hex(16) if gecko else None
        relay = TwoPorts(st, ip, retry, key)
        local = lb.port()
        srv, cli = configs(ip, relay.base, relay.ports, local, not retry, key)
        a = lb.start(st, exe, srv, "hy2-server.json")
        b = lb.start(st, exe, cli, "hy2-client.json")
        await_proxy(local, a, b)
        with lb.proxy(local) as tcp_s, lb.proxy(local) as ctrl, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as d:
            lb.request(tcp_s, 1, tcp)
            exchange(tcp_s)
            _, bound = lb.request(ctrl, 3, 0)
            d.settimeout(5)
            udp_exchange(d, bound, udp)
            end = time.monotonic() + 17
            while len(relay.history) < 3 and time.monotonic() < end:
                time.sleep(.15)
                exchange(tcp_s)
            assert len(relay.history) >= 3, relay.history
            exchange(tcp_s, 65536)
            udp_exchange(d, bound, udp)
            if ip == lb.H and gecko:
                # Leave the current stream open. A graceful shutdown must
                # reach the old client before its QUIC idle timeout.
                a.terminate()
                assert a.wait(timeout=5) == 0
                tcp_s.settimeout(5)
                try:
                    assert tcp_s.recv(1) == b"", "unexpected data after shutdown"
                except (ConnectionResetError, ConnectionAbortedError):
                    pass
                again = lb.start(st, exe, srv, "hy2-restart.json")
                time.sleep(.4)
                assert again.poll() is None and b.poll() is None
                with lb.proxy(local) as fresh:
                    lb.request(fresh, 1, tcp)
                    exchange(fresh)
                print("PASS HY2 shutdown, port reuse and reconnect with same client", flush=True)
        if retry:
            assert relay.lost and relay.lost != relay.history[0][0], relay.history
        for prev, curr in zip(relay.history[:2], relay.history[1:3]):
            assert prev[0] != curr[0] and prev[2] != curr[2], relay.history
            # First datagram timestamps include scheduling delay.
            assert 3.5 <= curr[1]-prev[1] <= 9, relay.history
        if gecko:
            assert relay.complete == {"client", "server"}, relay.complete
        print("PASS HY2", ip, "Gecko" if gecko else "plain", "one TCP stream + UDP session across 2 hops",
              [x[0] for x in relay.history], "silent first port", relay.lost, flush=True)


def main():
    exe = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            run(exe, lb.H, True)
            run(exe, lb.H, False, gecko=True)
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as test:
                    test.bind(("::1", 0))
            except OSError:
                print("::warning::IPv6 loopback is unavailable")
            else:
                run(exe, "::1", False, gecko=True)
        except Exception:
            for path in pathlib.Path(".").glob("hy2-*.log"):
                print(path.name, path.read_text(errors="replace")[-2400:])
            raise


if __name__ == "__main__":
    main()
