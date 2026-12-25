"""Check both UDP and TCP clients when a local UDP upstream goes silent."""
import contextlib
import errno
import pathlib
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time

from dns_concurrent import wire
from dns_local import Authoritative
from dns_transport import parse
from loopback import H, port, read_exact, start


class Switch(Authoritative):
    def handle(self):
        if self.server.silent.is_set():
            self.server.arrived.set()
            return
        super().handle()


def choose_ports():
    # A vacant UDP port need not be free for TCP. Hold both reservations
    # while choosing a separate TCP port for SOCKS.
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind((H, 0))
            target = tcp.getsockname()
            try:
                udp.bind(target)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                continue
            return target, port()
    raise RuntimeError("no shared loopback UDP/TCP port available")


def exchange(target, tcp, message, timeout=2.5):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.connect(target)
        if tcp:
            client.sendall(struct.pack("!H", len(message)) + message)
            return read_exact(client, int.from_bytes(read_exact(client, 2), "big"))
        client.send(message)
        return client.recv(4096)


def check_answer(target, tcp, name, timeout=2.5):
    reply = exchange(target, tcp, wire(418, name, 1), timeout)
    rid, flags, _, answers, _, _ = parse(reply)
    assert (rid, flags & 0x800f, answers) == (418, 0x8000, [socket.inet_aton("192.0.2.8")]), name


def run(binary, stack):
    up = stack.enter_context(socketserver.ThreadingUDPServer((H, 0), Switch))
    up.silent, up.arrived = threading.Event(), threading.Event()
    threading.Thread(target=up.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(up.shutdown)
    target, socks = choose_ports()
    addr = f"{H}:{target[1]}"
    cfg = {"dns": {"listen": {"udp": addr, "tcp": addr}, "strategy": "ipv4_only",
                   "timeout": "350ms", "final": "local-dns",
                   "servers": [{"type": "udp", "tag": "local-dns", "server": H,
                                "server_port": up.server_address[1]}]},
           "inbounds": [{"type": "socks", "listen": H, "listen_port": socks}],
           "outbounds": [{"type": "direct", "tag": "local"}], "route": {"final": "local"}}
    core = start(stack, binary, cfg, "deadline.json")
    for tcp in (False, True):
        proto = "TCP" if tcp else "UDP"
        for _ in range(45):
            assert core.poll() is None, "resolver exited at startup"
            try:
                check_answer(target, tcp, f"ready-{proto.lower()}.test", .3)
                break
            except (TimeoutError, ConnectionRefusedError):
                time.sleep(.05)
        else:
            raise AssertionError(f"{proto} DNS listener not ready at {addr}")
        name = f"{proto.lower()}.test"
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
        check_answer(target, tcp, name)
        print("PASS", proto, "deadline SERVFAIL and recovery", round(elapsed, 3))


if __name__ == "__main__":
    exe = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        try:
            with contextlib.ExitStack() as stack:
                run(exe, stack)
        except Exception:
            log = pathlib.Path("deadline.json.log")
            if log.exists():
                print(log.read_text(errors="replace")[-1800:], file=sys.stderr)
            raise
