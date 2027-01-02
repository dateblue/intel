"""One edge IP. Local synthetic interactive traffic and real /delay faults.
No public host, customer credentials or platform-specific TUN required.
"""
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
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import loopback as lb
import mux_loopback as mux
from cdn_xmux import edge_pair
from window_rtt import Link


class Pausable:
    def __init__(self, sock, gate):
        self.sock, self.gate = sock, gate

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def recv(self, n):
        data = self.sock.recv(n)
        if data and not self.gate.is_set():
            self.gate.wait(10)
        return data


class Gate(Link):
    def handle(self):
        if self.server.blackhole:
            self.server.blackhole -= 1
            self.request.settimeout(11)
            with contextlib.suppress(OSError):
                while self.request.recv(4096):
                    pass
            return
        if self.server.arm:
            self.server.arm = False
            self.request = Pausable(self.request, self.server.release)
        super().handle()


class Check(socketserver.BaseRequestHandler):
    def handle(self):
        with contextlib.suppress(OSError):
            head = b''
            while b'\r\n\r\n' not in head:
                part = self.request.recv(4096)
                if not part:
                    return
                head += part
            if b'/hold ' in head:
                self.request.recv(1)
            else:
                self.request.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')


class Feed(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                data = lb.read_exact(self.request, 128)
                self.request.sendall(data * 32)
        except (OSError, RuntimeError):
            pass


def exchange(peer, rounds):
    now = time.monotonic
    peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    peer.settimeout(15)
    peer.sendall(bytes(128))
    assert lb.read_exact(peer, 4096) == bytes(4096)
    time.sleep(.3)
    for i in range(rounds):
        sent, got = [], []
        train = [os.urandom(128) for _ in range(180)]

        def send():
            for frame in train:
                sent.append(now())
                peer.sendall(frame)
                time.sleep(.01)

        with ThreadPoolExecutor(1) as pool:
            up = pool.submit(send)
            for data in train:
                assert lb.read_exact(peer, 4096) == data * 32
                got.append(now())
            up.result(3)
        samples = sorted(1000 * (b-a) for a, b in zip(sent, got))
        gaps = [1000 * (b-a) for a, b in zip(got, got[1:])]
        print(f'train={i+1} replies={len(got)} median={samples[90]:.1f}ms '
              f'p95={samples[170]:.1f}ms max_gap={max(gaps):.1f}ms '
              f'send_gap={1000*max(b-a for a,b in zip(sent,sent[1:])):.1f}ms', flush=True)
        time.sleep(.25)


def udp_trial(st, socks):
    port = lb.serve(st, lb.UDP)
    with lb.proxy(socks) as raw, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        _, bound = lb.request(raw, 3, 0)
        sock.settimeout(10)
        for n in (57, 1100, 1350):
            payload = os.urandom(n)
            packet = bytes([0, 0, 0, 1]) + socket.inet_aton(lb.H) + struct.pack('!H', port) + payload
            sock.sendto(packet, (lb.H, bound))
            assert sock.recvfrom(65536)[0][10:] == payload
    print('PASS SOCKS UDP 57/1100/1350 bytes')


def run(exe, mode, rtt, rounds, faults):
    with contextlib.ExitStack() as st:
        origin = lb.port()
        edge = mux.Listener(st, Gate, rtt=rtt, remote=origin, step=None, blackhole=0, arm=False, release=threading.Event())
        edge.release.set()
        ports = {origin, edge.port}
        assert len(ports) == 2
        while len(ports) < 4:
            ports.add(lb.port())
        socks, ctl = sorted(ports - {origin, edge.port})
        target = mux.Listener(st, Feed)
        test = mux.Listener(st, Check)
        token = secrets.token_hex(16)
        server, client = edge_pair(exe, origin, edge.port, socks, True, mode)
        client['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        jobs = [lb.start(st, exe, server, 'origin.json'), lb.start(st, exe, client, 'client.json')]
        for port in (origin, socks, ctl):
            for _ in range(160):
                assert all(p.poll() is None for p in jobs)
                try:
                    with socket.create_connection((lb.H, port), .1):
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise TimeoutError(port)

        def api(path):
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=12)) as c:
                c.request('GET', path, headers={'Authorization': 'Bearer ' + token})
                response = c.getresponse()
                data = response.read()
                return response.status, json.loads(data) if response.status == 200 else data[:150]

        def probe(ms, path='ok'):
            params = urlencode(dict(timeout=ms, sb_cdn_ms=9000, url=f'http://{lb.H}:{test.port}/{path}'))
            result, data = api('/proxies/edge/delay?' + params)
            row = api('/sb/transport')[1]['probes'][0]
            assert token not in json.dumps(row) and 'http://' not in json.dumps(row)
            print('probe', result, row, flush=True)
            assert row['node'] == 'edge'
            if result == 200:
                assert data['overall'] >= data['delay'] > 0
            return result, row

        if faults:
            edge.blackhole = 1
            code, p = probe(5000)
            assert code == 200 and 4900 <= p['total_ms'] < 9200
            a, b = p['cdn']
            assert a['status'] == 'timeout' and a['stage'] == 'tls'
            assert b['isolated'] and not b['reused'] and b['status'] == 'ok'
            assert len(test.accepted) == 1
            edge.blackhole = 1
            code, p = probe(350)
            assert code == 400 and p['status'] == 'timeout' and p['total_ms'] < 1200
            assert len(p['cdn']) == 1 and len(test.accepted) == 1
            print('PASS first TLS stuck, independent retry, one HTTP request, short deadline respected')
            edge.arm = True
        with lb.proxy(socks) as peer:
            lb.request(peer, 1, target.port)
            print(f'{mode} RTT={rtt}ms 128 B up / 4096 B down, 10 ms spacing', flush=True)
            exchange(peer, rounds)
            if faults:
                # Let the existing business carrier cool down, then stall
                # only its uplink. A fresh independent connection can still
                # succeed. Resume to verify that the business session survived.
                time.sleep(1)
                edge.release.clear()
                try:
                    code, p = probe(5000)
                finally:
                    edge.release.set()
                assert code == 200
                used, fresh = p['cdn']
                assert used['reused'] and used['stage'] == 'get' and fresh['isolated']
                assert used['status'] == 'timeout' and fresh['status'] == 'ok'
                assert len(test.accepted) == 2
                peer.sendall(bytes(128))
                assert lb.read_exact(peer, 4096) == bytes(4096)
                print('PASS stalled shared carrier, isolated retry, live session resumed')
                code, p = probe(2400, 'hold')
                assert code == 400 and p['stage'] == 'http' and len(p['cdn']) == 1
                assert len(test.accepted) == 3
                code, p = probe(5000)
                assert code == 200 and p['status'] == 'ok'
                peer.sendall(bytes(128))
                assert lb.read_exact(peer, 4096) == bytes(4096)
                print('PASS target timeout visible without retry, health restored, live stream intact')
        udp_trial(st, socks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('exe', type=Path)
    parser.add_argument('--mode', choices=['ws', 'h2'], default='ws')
    parser.add_argument('--rtt', type=int, default=180)
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--faults', action='store_true')
    args = parser.parse_args()
    exe = str(args.exe.resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            run(exe, args.mode, args.rtt, args.rounds, args.faults)
        except Exception:
            for log in Path().glob('*.json.log'):
                print(log.name, log.read_text(errors='replace')[-1400:])
            raise
