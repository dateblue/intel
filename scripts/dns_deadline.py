"""Verify the actual wire response when a local UDP upstream goes silent."""
import contextlib
import pathlib
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time

from dns_concurrent import wire
from dns_local import Authoritative, query
from loopback import H, port, read_exact, start


class Switch(Authoritative):
    def handle(self):
        if self.server.silent.is_set():
            self.server.arrived.set()
            return
        super().handle()


def exchange(target, tcp, message):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
        client.settimeout(2.5)
        client.connect(target)
        if tcp:
            client.sendall(struct.pack("!H", len(message)) + message)
            return read_exact(client, int.from_bytes(read_exact(client, 2), "big"))
        client.send(message)
        return client.recv(4096)


def run(binary, stack):
    up = stack.enter_context(socketserver.ThreadingUDPServer((H, 0), Switch))
    up.silent, up.arrived = threading.Event(), threading.Event()
    threading.Thread(target=up.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(up.shutdown)
    target = H, port(True)
    cfg = {"dns": {"listen": f"{H}:{target[1]}", "strategy": "ipv4_only",
                   "timeout": "350ms", "final": "local-dns",
                   "servers": [{"type": "udp", "tag": "local-dns", "server": H,
                                "server_port": up.server_address[1]}]},
           "inbounds": [{"type": "socks", "listen": H, "listen_port": port()}],
           "outbounds": [{"type": "direct", "tag": "local"}], "route": {"final": "local"}}
    core = start(stack, binary, cfg, "deadline.json")
    for _ in range(45):
        assert core.poll() is None, "resolver exited at startup"
        try:
            if str(query(target, "ready.test", 1, .3)) == "192.0.2.8":
                break
        except (TimeoutError, ConnectionRefusedError):
            time.sleep(.05)
    else:
        raise AssertionError("DNS listener not ready")
    for tcp in (False, True):
        name = "tcp.test" if tcp else "udp.test"
        up.arrived.clear()
        up.silent.set()
        msg = wire(417, name, 1)
        started = time.monotonic()
        reply = exchange(target, tcp, msg)
        elapsed = time.monotonic() - started
        assert up.arrived.is_set()
        rid, flags, qd, an, _, _ = struct.unpack("!6H", reply[:12])
        assert (rid, flags & 0x800f, qd, an) == (417, 0x8002, 1, 0)
        assert .18 < elapsed < 2.5, elapsed
        up.silent.clear()
        assert str(query(target, name, 1)) == "192.0.2.8"
        print("PASS", "TCP" if tcp else "UDP", "deadline SERVFAIL and recovery", round(elapsed, 3))


if __name__ == "__main__":
    exe = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), contextlib.ExitStack() as stack:
        run(exe, stack)
