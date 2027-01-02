"""Two real local endpoints, no public traffic. Exercise failures after TLS
accept or after data on both lanes of a single TCP destination."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import tempfile
import threading
import time
from urllib.parse import urlencode

import cdn_stripe as cdn
import loopback as lb
import mux_loopback as mux
from cdn_media import Source
from probe_loopback import Target

M = cdn.M


class Silent(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.attempts += 1
        self.request.settimeout(8)
        with contextlib.suppress(OSError):
            while self.request.recv(16384):
                pass


def silent_first(exe, previous):
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), contextlib.ExitStack() as stack:
        lb.certs()
        good = stack.enter_context(socketserver.ThreadingTCPServer((lb.H, 0), cdn.Edge))
        port = good.server_address[1]
        bad = stack.enter_context(cdn.V6EdgeServer(('::1', port), Silent))
        ports = {port}
        while len(ports) < 4:
            ports.add(lb.port())
        origin, socks, ctl = sorted(ports - {port})
        bad.attempts = 0
        good.sent = good.cut = good.rtt_ms = 0
        good.budget = cdn.Budget(12*M)
        good.origin = origin
        for edge in (bad, good):
            edge.daemon_threads = True
            threading.Thread(target=edge.serve_forever, args=(.025,), daemon=True).start()
            stack.callback(edge.shutdown)
        token = secrets.token_hex(16)
        srv, cli = cdn.edge_pair(exe, origin, port, socks, True, 'h2')
        cli['outbounds'][0]['server'] = '::1'  # The legacy server endpoint is unreachable.
        cli['outbounds'][0]['transport']['cdn_ips'] = ['::1', lb.H]
        cli['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        jobs = [lb.start(stack, exe, srv, 'origin.json'), lb.start(stack, exe, cli, 'client.json')]
        for p in (origin, socks, ctl):
            for _ in range(180):
                assert all(job.poll() is None for job in jobs)
                try:
                    with socket.create_connection((lb.H, p), .1):
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise TimeoutError(p)
        first = threading.Event()
        first.set()
        target = mux.Listener(stack, Target, first=first)
        for i in range(2):
            query = urlencode(dict(timeout=5000, url=f'http://{lb.H}:{target.port}/ok'))
            start = time.monotonic()
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=8)) as c:
                c.request('GET', '/proxies/edge/delay?' + query, headers={'Authorization': 'Bearer '+token})
                r = c.getresponse()
                body = r.read()
            elapsed = round(1000*(time.monotonic()-start))
            print('PROBE', i+1, 'HTTP', r.status, 'elapsed_ms', elapsed, 'silent_dials', bad.attempts, flush=True)
            if not previous:
                assert r.status == 200 and json.loads(body)['overall'] < 5000, body[:120]
                assert bad.attempts == 1, 'failed IPv6 preferred over healthy IPv4'
        if not previous:
            assert len(target.accepted) == 2
            print('PASS first deadline, cooldown and real HTTP target')
            udp = lb.serve(stack, lb.UDP)
            with lb.proxy(socks) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                _, bound = lb.request(control, 3, 0)
                sock.settimeout(7)
                for n in (57, 1100, 1350):
                    payload = os.urandom(n)
                    packet = b'\0\0\0\1' + socket.inet_aton(lb.H) + struct.pack('!H', udp) + payload
                    sock.sendto(packet, (lb.H, bound))
                    assert sock.recvfrom(65536)[0][10:] == payload
            assert bad.attempts == 1, 'datagrams ignored the failed edge'
            print('PASS UDP single path on surviving IPv4')


def cold_start(exe):
    """A slow but connected first path must not prevent the second from joining."""
    def workload(stack, socks, edges, stats):
        data = os.urandom(5*M)
        target = mux.Listener(stack, Source, payload=data)
        edges[0].budget = cdn.Budget(128*1024)
        with lb.proxy(socks) as raw:
            raw.settimeout(25)
            start = time.monotonic()
            lb.request(raw, 1, target.port)
            raw.sendall(bytes([5]))
            assert lb.read_exact(raw, len(data)) == data
            elapsed = time.monotonic()-start
            edges[0].budget = cdn.Budget(10*M)
            raw.shutdown(socket.SHUT_WR)
            assert raw.recv(1) == b''
        m = stats()
        assert len(target.accepted) == 1
        assert m['stripe_dual'] == 1 and m['stripe_down_2'] > 0
        print('PASS slow start, single target, elapsed_ms', round(1000*elapsed),
              'download_bytes', m['stripe_down_1'], m['stripe_down_2'], flush=True)
    cdn.run(exe, 2, workload=workload, rate=6*M)


def mid_transfer(exe, lane, pair_ips=None):
    """Cut an active edge with outstanding data and verify the entire byte sequence."""
    def workload(stack, socks, edges, stats):
        data = os.urandom(16*M)
        target = mux.Listener(stack, Source, payload=data)
        with lb.proxy(socks) as c:
            c.settimeout(15)
            lb.request(c, 1, target.port)
            c.sendall(bytes([16]))
            pos = 0
            edge = edges[lane]
            while pos < len(data):
                chunk = c.recv(min(65536, len(data)-pos))
                assert chunk and data[pos:pos+len(chunk)] == chunk, (lane, pos)
                pos += len(chunk)
                if not edge.cut and pos >= 5*M and stats()['stripe_down_2'] > 0:
                    edge.cut = edge.sent + 1
            assert edge.cut and edge.sent > edge.cut and len(target.accepted) == 1
            c.sendall(bytes([1]))
            assert lb.read_exact(c, M) == data[:M]
            c.shutdown(socket.SHUT_WR)
            assert c.recv(1) == b''
            print('PASS midstream cut', (pair_ips or ['::1', lb.H])[lane], 'bytes', pos)
    cdn.run(exe, 2, workload=workload, rate=5*M, pair_ips=pair_ips)


def learned(exe):
    """Keep the same two processes and inspect which edge opens each new stream."""
    class Limits:
        rtt_ms = [0, 0]

        def edge(self, i):
            return cdn.Budget([128*1024, 4*M][i])

    limits = Limits()

    def workload(stack, socks, edges, stats):
        data = os.urandom(16*M)
        target = mux.Listener(stack, Source, payload=data)
        for trial in range(3):
            stats()
            start_counts = {r['slot']: r['primary'] for r in limits.views}
            with lb.proxy(socks) as c:
                c.settimeout(15)
                start = time.monotonic()
                lb.request(c, 1, target.port)
                c.sendall(bytes([16]))
                assert lb.read_exact(c, len(data)) == data
                elapsed = time.monotonic()-start
                c.shutdown(socket.SHUT_WR)
                assert c.recv(1) == b''
            stats()
            chosen = [r['family'] for r in limits.views if r['primary'] > start_counts.get(r['slot'], 0)]
            assert len(chosen) == 1, chosen
            print('REPEAT', trial+1, chosen[0], 'seconds', round(elapsed, 3),
                  'Mbps', round(8*len(data)/elapsed/1e6, 2), flush=True)
            time.sleep(.35)
        assert len(target.accepted) == 3
    cdn.run(exe, 2, profile=limits, workload=workload)


class Gate:
    def __init__(self):
        self.resume = threading.Event()
        self.hit = threading.Event()

    def pause(self, n):
        self.hit.set()
        self.resume.wait(12)


def fail_live(exe, lane, silent=False, previous=False):
    def workload(stack, socks, edges, stats):
        data = os.urandom(12*M)
        target = mux.Listener(stack, Source, payload=data)
        gate = Gate()
        with lb.proxy(socks) as c:
            c.settimeout(10)
            lb.request(c, 1, target.port)
            c.sendall(bytes([12]))
            assert lb.read_exact(c, len(data)) == data
            before = stats()
            assert before['stripe_down_2'] > 0 and before['stripe_dual'] == 1, before
            if not previous:
                assert before['stripe_pair_sessions'] > 0
            time.sleep(.55)
            edge = edges[lane]
            if silent:
                edge.budget = gate
            else:
                edge.cut = edge.sent + 1
            size = 8*M
            count = 0
            start = last = time.monotonic()
            worst = 0
            try:
                c.sendall(bytes([8]))
                while count < size:
                    part = c.recv(min(size-count, 65536))
                    if not part:
                        break
                    now = time.monotonic()
                    worst = max(worst, now-last)
                    last = now
                    assert part == data[count:count+len(part)]
                    count += len(part)
                elapsed = round(1000*(last-start))
                if count == size:
                    # Reuse the same destination for a later short request.
                    c.sendall(bytes([1]))
                    assert lb.read_exact(c, M) == data[:M]
                    c.shutdown(socket.SHUT_WR)
                    assert c.recv(1) == b''
            except (OSError,RuntimeError):
                if not previous:
                    raise
                elapsed = round(1000*(time.monotonic()-start))
            finally:
                gate.resume.set()
        assert len(target.accepted) == 1, 'destination opened twice'
        final = stats()
        print('STREAM', 'IPv6' if lane == 0 else 'IPv4', 'silent' if silent else 'reset',
              'bytes', count, 'elapsed_ms', elapsed, 'max_gap_ms', round(worst*1000),
              'takeovers', final.get('stripe_takeover', 0), flush=True)
        if not previous:
            assert count == size
            if silent:
                assert gate.hit.is_set(), 'test did not block a live edge'
            else:
                assert edge.sent > edge.cut and final['stripe_disconnected'] >= 1
                if lane == 0:
                    assert final['stripe_takeover'] == 1, final
            for _ in range(120):
                if stats()['active'] == 0:
                    break
                time.sleep(.05)
            assert stats()['active'] == 0, 'stale session after close'
            print('PASS exact data, original connection, follow-up, EOF, cleanup', flush=True)
    cdn.run(exe, 2, workload=workload, rate=6*M)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('exe', type=Path)
    ap.add_argument('--previous', action='store_true', help='record old behavior without enforcing recovery')
    cases = ['dial','reset6','reset4','silent6','silent4','cold','mid6','mid4','v4pair']
    ap.add_argument('--cases', nargs='+', choices=cases+['learned','v6pair'], default=cases)
    args = ap.parse_args()
    exe = str(args.exe.resolve())
    for case in args.cases:
        if case == 'dial':
            silent_first(exe, args.previous)
        elif case == 'learned':
            if not args.previous:
                learned(exe)
        elif case in ('v4pair', 'v6pair'):
            if not args.previous:
                ips = [lb.H, '127.0.0.2'] if case == 'v4pair' else ['::1', 'fd00:282::2']
                for lane in (0, 1):
                    mid_transfer(exe, lane, ips)
        elif case.startswith('mid'):
            if not args.previous:
                mid_transfer(exe, int(case.endswith('4')))
        elif case == 'cold':
            if not args.previous:
                cold_start(exe)
        else:
            fail_live(exe, int(case.endswith('4')), case.startswith('silent'), args.previous)
