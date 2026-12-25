"""Route by name while replaying the original HTTP/TLS prefix to a local echo socket."""
import contextlib
import pathlib
import socket
import ssl
import sys
import tempfile
import time

from loopback import Echo, H, port, proxy, read_exact, request, serve, start


def hello(name):
    # Generate a fresh TLS ClientHello. No external handshake is performed.
    ctx = ssl.create_default_context()
    output = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    raw = output.read()
    assert raw[0] == 22 and len(raw) == 5 + int.from_bytes(raw[3:5], "big")
    body = raw[5:]
    pos = body.index(name.encode()) + 3
    fragments = (body[:3], body[3:pos], body[pos:])
    return b"".join(raw[:3] + len(chunk).to_bytes(2, "big") + chunk for chunk in fragments)


def http(name):
    return b"GET / HTTP/1.1\r\nHost: " + name.encode() + b":80\r\n\r\n\xfe\xff"


def run(exe, stack):
    echo = serve(stack, Echo)
    local = port()
    cfg = {"dns": {"strategy": "ipv4_only", "final": "dns1",
                   "servers": [{"type": "udp", "tag": "dns1", "server": H, "server_port": 9}]},
           "inbounds": [{"type": "socks", "listen": H, "listen_port": local}],
           "outbounds": [{"type": "direct", "tag": "local"}],
           "route": {"final": "local", "rules": [
               {"action": "sniff", "sniffer": ["http", "tls"], "timeout": "1500ms"},
               {"domain": ["reject.test"], "action": "reject"}]}}
    core = start(stack, exe, cfg, "sniff.json")
    for _ in range(100):
        assert core.poll() is None
        try:
            with socket.create_connection((H, local), .2):
                break
        except OSError:
            time.sleep(.05)
    else:
        raise AssertionError("SOCKS listener did not start")
    for form in (http, hello):
        for blocked in (False, True):
            wire = form("reject.test" if blocked else "pass.test")
            with proxy(local) as s:
                request(s, 1, echo)
                s.settimeout(3)
                cut = wire.index(b"\r\n\r\n") + 2 if form == http else 7
                try:
                    s.sendall(wire[:cut])
                    time.sleep(.025)
                    s.sendall(wire[cut:])
                    if blocked:
                        assert s.recv(1) == b"", "name-based rejection missed"
                    else:
                        assert read_exact(s, len(wire)) == wire, "sniff changed the forwarded prefix"
                except (ConnectionResetError, BrokenPipeError):
                    if not blocked:
                        raise
    print("PASS segmented HTTP, multi-record TLS, name match, exact replay")


if __name__ == "__main__":
    executable = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), contextlib.ExitStack() as st:
        run(executable, st)
