"""Two real, staggered downloads on loopback with paced test sources.

One source per target or one shared budget. The inputs are deliberately
synthetic. This exercises the estimator and verifies every byte. The result is
not a line speed benchmark or a reason to assert exact rates in CI.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import http.client
import json
from pathlib import Path
import secrets
import socket
import socketserver
import tempfile
import threading
import time

import loopback as lb
import mux_loopback as mux
from window_rtt import Link


class Budget:
    def __init__(self):
        self.lock = threading.Lock()
        self.next = 0.

    def tick(self):
        # Approx. 43.7 Mbps per budget. Do not repay scheduler stalls as bursts.
        with self.lock:
            at = max(time.monotonic(), self.next)
            self.next = at + .006
        time.sleep(max(0., at-time.monotonic()))


BLOCK = b'Z' * 32768
BLOCKS = 480


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        budget = self.server.shared or Budget()
        assert self.request.recv(1) == b'G'
        for _ in range(BLOCKS):
            budget.tick()
            self.request.sendall(BLOCK)
        self.request.shutdown(socket.SHUT_WR)
        assert self.request.recv(1) == b''


def trial(exe, shared):
    with contextlib.ExitStack() as st:
        target = mux.Listener(st, Target, shared=Budget() if shared else None)
        link = mux.Listener(st, Link, remote=lb.port(), rtt=50, step=None)
        cover = lb.serve(st, lb.Cover)
        socks, ctl = lb.port(), lb.port()
        while len({link.remote, socks, ctl}) != 3:
            socks, ctl = lb.port(), lb.port()
        server, client = mux.pair(exe, link.remote, cover, link.port, socks, False, True, True)
        auth = secrets.token_hex(16)
        client['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=auth))
        procs = [lb.start(st, exe, server, 'origin.json'), lb.start(st, exe, client, 'client.json')]
        for port in (link.remote, socks, ctl):
            for _ in range(180):
                assert all(p.poll() is None for p in procs)
                try:
                    with socket.create_connection((lb.H, port), .2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError(port)

        def stats():
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=4)) as api:
                api.request('GET', '/sb/transport', headers={'Authorization':'Bearer '+auth})
                response = api.getresponse()
                assert response.status == 200
                report = json.loads(response.read())
                observed = report['delivery']
                assert len(observed) == 1, (observed, report['xmux'])
                return observed[0]

        def download(ready=None):
            with lb.proxy(socks) as raw:
                raw.settimeout(15)
                lb.request(raw, 1, target.port)
                raw.sendall(b'G')
                total = 0
                while chunk := raw.recv(65536):
                    assert chunk.count(b'Z') == len(chunk)
                    total += len(chunk)
                    if ready is not None:
                        ready.set()
                        ready = None
                assert total == BLOCKS*len(BLOCK), total
                return total

        with ThreadPoolExecutor(2) as pool:
            # Exclude dial, process startup and the host's scheduling latency.
            # Start each observation interval on actual delivery.
            def start():
                ready = threading.Event()
                job = pool.submit(download, ready)
                if not ready.wait(15):
                    if job.done():
                        job.result()
                    raise TimeoutError('no payload received')
                return job
            first = start()
            time.sleep(1.0)
            pre = stats()['down']
            second = start()
            time.sleep(1.25)
            after = stats()['down']
            total = first.result()+second.result()
            final = stats()
        assert len(target.accepted) == 2 and final['counters']['sent']
        print(f"shared={shared} carriers={len(link.accepted)} verified={total} bytes "
              f"before={pre['bps']/1e6:.1f} during={after['bps']/1e6:.1f} Mbps "
              f"comparisons={after['comparisons']} estimated_gain={after['gain_bps']/1e6:.1f} Mbps "
              f"bulk_width={after['limit'] or 'undecided'} reports={final['counters']['sent']}", flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('exe', type=Path)
    parser.add_argument('--pairs', type=int, default=1)
    args = parser.parse_args()
    binary = str(args.exe.resolve())
    with tempfile.TemporaryDirectory(prefix='sb-capacity-') as temp, contextlib.chdir(temp):
        lb.certs()
        for i in range(args.pairs):
            for common in (bool(i % 2), not bool(i % 2)):
                trial(binary, common)
