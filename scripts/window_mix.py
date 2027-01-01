"""Controlled mixed TLS workload. No external targets or pass/fail speed thresholds."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import loopback as lb
import mux_loopback as mux
from cdn_xmux import edge_pair
from xmux_compare import Budget, Pipe, MIB

# Shared downstream bytes/s, one-way delay, MiB per flow, queued chunks, probes.
PROFILES = {
    "fast": (40_000_000, .040, 24, 128, False),
    "mixed": (4_000_000, .020, 3, 6, True),
    "burst": (80_000_000, .040, 48, 200, False),
}


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.tls.wrap_socket(self.request, server_side=True) as peer:
            cmd = lb.read_exact(peer, 1)
            if cmd == b"D":
                peer.sendall(self.server.payload)
                # Prove both ends stayed live past the last data byte.
                assert lb.read_exact(peer, 1) == b"A"
                peer.sendall(b"K")
            else:
                assert cmd == b"S"
                peer.sendall(cmd)


def trial(exe, mode, profile, payload):
    rate, delay, size, depth, probe = PROFILES[profile]
    digest = hashlib.sha256(payload).digest()
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("leaf.pem", "leaf.key")
        cli = ssl.create_default_context(cafile="ca.pem")
        target = mux.Listener(stack, Target, tls=tls, payload=payload)
        pipe = mux.Listener(stack, Pipe, opened=[], origin=lb.port(), budget=Budget(rate, delay),
                            depth=depth, stall_ms=0)
        cover = lb.serve(stack, lb.Cover)
        socks, ctl = lb.port(), lb.port()
        while len({pipe.origin, socks, ctl}) != 3:
            socks, ctl = lb.port(), lb.port()
        if mode == "direct":
            server, client = mux.pair(exe, pipe.origin, cover, pipe.port, socks, True, True, True)
        else:
            server, client = edge_pair(exe, pipe.origin, pipe.port, socks, True, "h2")
        token = secrets.token_hex(16)
        client["experimental"] = dict(clash_api=dict(external_controller=f"{lb.H}:{ctl}", secret=token))
        assert "direct_receive_window" not in client["outbounds"][0]["transport"]
        processes = [lb.start(stack, exe, server, "server.json"), lb.start(stack, exe, client, "client.json")]
        for _ in range(180):
            assert all(p.poll() is None for p in processes)
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("client startup")
        gate = threading.Barrier(3, timeout=10)

        def request(cmd):
            if cmd == b"D":
                gate.wait()
            begin = time.monotonic()
            with lb.proxy(socks) as raw:
                raw.settimeout(25)
                lb.request(raw, 1, target.port)
                with cli.wrap_socket(raw, server_hostname="localhost") as peer:
                    assert peer.version() == "TLSv1.3"
                    peer.sendall(cmd)
                    if cmd == b"S":
                        assert lb.read_exact(peer, 1) == b"S"
                        return round((time.monotonic() - begin) * 1000)
                    h, total, samples = hashlib.sha256(), 0, []
                    while total < len(payload):
                        data = peer.recv(65536)
                        assert data, f"short download {total} of {len(payload)}"
                        h.update(data)
                        total += len(data)
                        samples.append((time.monotonic(), len(data)))
                    assert total == len(payload) and h.digest() == digest
                    peer.sendall(b"A")
                    assert lb.read_exact(peer, 1) == b"K"
                    return samples

        with ThreadPoolExecutor(7) as group:
            start = time.monotonic()
            large = [group.submit(request, b"D") for _ in range(3)]
            short = []
            if probe:
                time.sleep(.65)
                assert any(not f.done() for f in large)
                short = [group.submit(request, b"S") for _ in range(4)]
            records = [j.result() for j in large]
            small = [j.result() for j in short]
        stamps, total = [], 0
        for t, n in sorted(item for series in records for item in series):
            total += n
            if total >= (len(stamps) + 1) * MIB:
                stamps.append(t)
        assert total == len(payload) * 3 and len(stamps) == 3 * size
        with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=5)) as api:
            api.request("GET", "/sb/transport", headers={"Authorization": "Bearer " + token})
            response = api.getresponse()
            assert response.status == 200
            rows = json.loads(response.read())["delivery"]
        trace = Path("client.json.log").read_text(errors="replace")
        levels = [int(n)//MIB for n in re.findall(r"(?:SB-XHTTP|SB-CDN H2) rx window (\d+)", trace)]
        return dict(mode=mode, profile=profile, outer=len(pipe.accepted),
                    mbps=round(total*8/(stamps[-1]-start)/1e6, 2),
                    first_mib=1 if probe else 12, first_ms=round(1000*(stamps[0 if probe else 11]-start)),
                    short_ms=small, median_ms=statistics.median(small) if small else None,
                    windows_mib=levels, xor=sum(r["counters"]["xor_received_bytes"] for r in rows),
                    sha256=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, nargs="+")
    parser.add_argument("--repeat", type=int, default=1, choices=range(1, 21))
    parser.add_argument("--mode", choices=("direct", "cdn", "both"), default="both")
    parser.add_argument("--profiles", choices=list(PROFILES), nargs="+", default=["fast", "mixed"])
    opts = parser.parse_args()
    os.environ["SB_TEST_TRACE"] = "1"
    binaries = [str(p.resolve()) for p in opts.binaries]
    for mode in (["direct", "cdn"] if opts.mode == "both" else [opts.mode]):
        for profile in opts.profiles:
            data = os.urandom(PROFILES[profile][2] * MIB)
            for i in range(opts.repeat):
                for exe in (binaries if i % 2 == 0 else binaries[::-1]):
                    result = trial(exe, mode, profile, data)
                    print("SAMPLE", json.dumps(dict(binary=Path(exe).name, run=i+1, **result)), flush=True)


if __name__ == "__main__":
    main()
