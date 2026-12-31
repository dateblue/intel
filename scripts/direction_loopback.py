"""Sample both R2.7.6 controllers while a local relay delays only one direction."""
import contextlib
import os
from pathlib import Path
import secrets
import socketserver
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import loopback as lb
import mux_loopback as mux
import repair_loopback as repair
from node_ipv6 import query


def send(sock, done, value):
    total = 0
    while not done.is_set():
        sock.sendall(value * 4096)
        total += 4096
        done.wait(.012)
    return total


def receive(sock, value):
    count = 0
    while data := sock.recv(32768):
        assert data == value * len(data)
        count += len(data)
    return count


class Stream(socketserver.BaseRequestHandler):
    def handle(self):
        with ThreadPoolExecutor(1) as worker:
            self.request.settimeout(8)
            job = worker.submit(send, self.request, self.server.done, b'D')
            try:
                self.server.received = receive(self.request, b'U')
            finally:
                self.server.done.set()
                self.server.sent = job.result(4)
                self.request.shutdown(1)


def run(exe, uphill):
    with contextlib.ExitStack() as st:
        endpoints = {}
        start = lb.start

        def with_api(stack, binary, config, name):
            port, secret = lb.port(), secrets.token_hex(20)
            endpoints[name] = port, secret
            config['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{port}', secret=secret))
            return start(stack, binary, config, name)

        with patch.object(lb, 'start', with_api):
            down, link, socks = repair.boot(st, exe, exe)
        warm = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        first = st.enter_context(mux.connect(socks, warm, None))
        time.sleep(.08)
        with down.lock:
            down.delay = {0}
        st.enter_context(mux.connect(socks, warm, None))
        for _ in range(100):
            mux.roundtrip(first, 257)
            if len(link.accepted) == 3:
                break
            time.sleep(.02)
        assert len(link.accepted) == 3, 'expected three carriers'

        done = threading.Event()
        target = mux.Listener(st, Stream, done=done, received=0, sent=0)
        client = st.enter_context(lb.proxy(socks))
        lb.request(client, 1, target.port)
        client.settimeout(6)
        gate = link.up_control if uphill else down
        original = gate.before_write
        resume = 0.

        def batch(lane, n):
            until = resume
            if until:
                time.sleep(max(0, until - time.monotonic()))
            original(lane, n)

        def read():
            return [query(*endpoints[name+'.json'])['fec'] for name in ('client', 'origin')]

        with patch.object(gate, 'before_write', batch), ThreadPoolExecutor(2) as pool:
            upload = pool.submit(send, client, done, b'U')
            download = pool.submit(receive, client, b'D')
            try:
                for _ in range(60):
                    time.sleep(.05)
                    before = read()
                    if all(r['cc_timed_reports'] >= 5 for r in before):
                        break
                assert all(r['cc_timed_reports'] >= 5 for r in before), before
                # Several data and feedback reports cross the same hold.
                for _ in range(4):
                    resume = time.monotonic() + .110
                    time.sleep(.32)
                after = read()
            finally:
                done.set()
                sent = upload.result(5)
                client.shutdown(1)
            got = download.result(7)
            assert sent == target.received > 65536 and got == target.sent > 65536
        def difference(i, key):
            return after[i][key] - before[i][key]
        values = [(difference(i,'cc_forward_queued'), difference(i,'cc_return_queued')) for i in range(2)]
        data, feedback = values if uphill else values[::-1]
        assert data[0] and feedback[1], values
        print('PASS', 'upstream' if uphill else 'downstream', '110ms holds, (forward, return) client, server', values, flush=True)


if __name__ == '__main__':
    exe = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as work, contextlib.chdir(work):
        lb.certs()
        for uphill in (True, False):
            run(exe, uphill)
