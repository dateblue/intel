"""Test one real CDN TCP connection at a time, with loopback endpoints only."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import tempfile
import threading
import time

import loopback as lb
import mux_loopback as mux
from cdn_xmux import edge_pair
from window_rtt import Link, StopReads

MIB = 1 << 20


class Payload(socketserver.BaseRequestHandler):
    def handle(self):
        peer, blob = self.request, self.server.blob
        peer.settimeout(45)
        while cmd := peer.recv(1):
            if cmd == b'D':
                peer.sendall(blob)
            elif cmd == b'U':
                peer.sendall(hashlib.sha256(lb.read_exact(peer, len(blob))).digest())
            else:
                assert cmd == b'P'
                peer.sendall(cmd)


class Edge(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(60)
        self.opened += 1
        if self.opened == 1:
            self.first = addr
        return sock, addr


class Edge6(Edge):
    address_family = socket.AF_INET6


class Relay(Link):
    def handle(self):
        if self.client_address == self.server.first:
            self.request = StopReads(self.request, self.server)
        super().handle()


def run(exe, family, size, rtt, stale, pooled=True, mode='h2'):
    from time import monotonic as now
    ip = '::1' if family == 6 else lb.H
    blob = os.urandom(size * MIB + 73)
    digest = hashlib.sha256(blob).digest()
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), contextlib.ExitStack() as stack:
        lb.certs()
        target = mux.Listener(stack, Payload, blob=blob)
        edge = stack.enter_context((Edge6 if family == 6 else Edge)((ip, 0), Relay))
        port = edge.server_address[1]
        ports = {port}
        while len(ports) < 4:
            ports.add(lb.port())
        origin, socks, ctl = sorted(ports - {port})
        edge.remote, edge.rtt, edge.step = origin, rtt, None
        edge.stale, edge.dropped, edge.opened = threading.Event(), threading.Event(), 0
        threading.Thread(target=edge.serve_forever, args=(.03,), daemon=True).start()
        stack.callback(edge.shutdown)
        srv, cli = edge_pair(exe, origin, port, socks, pooled, mode)
        cli['outbounds'][0]['server'] = ip
        token = secrets.token_hex(16)
        cli['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        jobs = [lb.start(stack, exe, srv, 'origin.json'), lb.start(stack, exe, cli, 'client.json')]
        for p in (origin, socks, ctl):
            for _ in range(200):
                assert all(j.poll() is None for j in jobs)
                try:
                    with socket.create_connection((lb.H, p), .1):
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise TimeoutError(p)

        def status():
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=5)) as c:
                c.request("GET", "/sb/transport", headers={"Authorization": "Bearer " + token})
                res = c.getresponse()
                assert res.status == 200
                return json.loads(res.read())

        begin = now()
        with lb.proxy(socks) as peer:
            peer.settimeout(45)
            lb.request(peer, 1, target.port)
            peer.sendall(b'P')
            assert lb.read_exact(peer, 1) == b'P'
            cold = now() - begin
            times = []
            for i in range(3):
                if i:
                    time.sleep(.15)
                t0 = now()
                peer.sendall(b'D')
                h = hashlib.sha256()
                left = len(blob)
                while left:
                    chunk = peer.recv(min(left, 65536))
                    assert chunk, 'premature EOF'
                    left -= len(chunk)
                    h.update(chunk)
                times.append(now() - t0)
                assert h.digest() == digest
            t0 = now()
            peer.sendall(b'U')
            peer.sendall(blob)
            assert lb.read_exact(peer, 32) == digest
            up = now() - t0
            peer.shutdown(socket.SHUT_WR)
            assert not peer.recv(1)
        assert edge.opened == len(target.accepted) == 1
        for _ in range(150):
            api = status()
            if api['cdn_xmux']['active'] == 0:
                break
            time.sleep(.03)
        m = api['cdn_xmux']
        assert not m['active'] and m[mode+'_opened'] == int(pooled)
        assert 'cdn_edges' not in api and not any(k.startswith('stripe_') for k in m)
        if pooled:
            paths = [view for view in api['delivery'] if view['edge']]
            assert len(paths) == 1 and paths[0]['transport'] == 'CDN '+mode.upper(), paths
            counts = paths[0]['counters']
            assert counts['flows'] == 1
            enabled = os.getenv('SB_XMUX_REPAIR') not in ('off', 'false', '0')
            assert counts['repair_sessions'] == int(enabled)
            assert counts['xor_sent_bytes'] == counts['xor_received_bytes'] == 0
        ms = round(cold * 1000)
        print(f'PASS {mode} IPv{family} xmux={pooled} tcp=1 cold_ms={ms} down_Mbps={24*len(blob)/sum(times)/1e6:.2f}'
              f' up_Mbps={8*len(blob)/up/1e6:.2f} segments_ms={[round(x*1000) for x in times]}', flush=True)
        if not pooled:
            return
        if stale:
            edge.stale.set()
        t0 = now()
        with lb.proxy(socks) as peer:
            lb.request(peer, 1, target.port)
            peer.sendall(b'P')
            assert lb.read_exact(peer, 1) == b'P'
        ms = round(1000*(now()-t0))
        assert edge.opened == 1 + int(stale) and len(target.accepted) == 2
        assert edge.dropped.is_set() == stale
        print(f'PASS follow-up stale={stale} ms={ms} tcp_total={edge.opened} targets=2', flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('exe', type=Path)
    ap.add_argument('--family', choices=[4, 6], nargs='+', type=int, default=[4, 6])
    ap.add_argument('--size', type=int, default=4, choices=range(1, 65))
    ap.add_argument('--rtt', type=int, default=40)
    ap.add_argument('--unpooled', action='store_true')
    ap.add_argument('--mode', choices=['h2', 'ws'], default='h2')
    args = ap.parse_args()
    for family in args.family:
        run(str(args.exe.resolve()), family, args.size, args.rtt, family == 4, not args.unpooled, args.mode)
