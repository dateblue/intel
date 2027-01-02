"""Replay a long-lived stream with paced writes or intermittent bursts.

Use local authenticated client and origin processes. Never contacts a public
site. Timings are diagnostic only. Always verify the bytes, FIN and target count.
"""
import argparse
import csv
import os
from pathlib import Path
import socket
import socketserver
import time

import cdn_stripe as cdn
import loopback as lb
import mux_loopback as mux

M = 1 << 20
CHUNK = 48 * 1024
FRAMES = 120
PERIOD = .060


class Source(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        data = self.server.payload
        while cmd := self.request.recv(1):
            if cmd == b'l':
                start = time.monotonic()
                for i in range(FRAMES):
                    time.sleep(max(0., start + i*PERIOD - time.monotonic()))
                    self.request.sendall(data[i*CHUNK:(i+1)*CHUNK])
            else:
                self.request.sendall(data[:cmd[0]*M])


class Model:
    rtt_ms = [85, 105, 125]

    def edge(self, index):
        return cdn.Budget(10*M)


class VariableLink:
    """Change bandwidth during a single live stream without reopening it."""
    def __init__(self, index, start, cap, common):
        self.index, self.start, self.common = index, start, common
        self.normal = cdn.Budget(10*M)
        self.busy = cdn.Budget(cap*1024)

    def pause(self, n):
        elapsed = time.monotonic() - self.start
        if 4.8 <= elapsed < 6.0:
            link = self.common
        elif ((1.2 <= elapsed < 3.0 and self.index == 0)
              or (3.0 <= elapsed < 4.8 and self.index == 1)):
            link = self.busy
        else:
            link = self.normal
        link.pause(n)


def trial(exe, count, lane, live, cap, payload, origin=None, rotate=False, dual=False):
    def workload(stack, socks, edges, stats):
        target = mux.Listener(stack, Source, payload=payload)
        with lb.proxy(socks) as raw:
            raw.settimeout(35)
            lb.request(raw, 1, target.port)
            raw.sendall(bytes([12]))
            assert lb.read_exact(raw, len(payload)) == payload
            if not live:
                time.sleep(1.18)
                raw.sendall(bytes([4]))
                assert lb.read_exact(raw, 4*M) == payload[:4*M]
            time.sleep(1.18)
            if not rotate and lane == 0:
                shared = cdn.Budget(cap*1024)
                for e in edges:
                    e.budget = shared
            elif not rotate and lane <= len(edges):
                edges[lane-1].budget = cdn.Budget(cap*1024)
            before = stats()
            start = last = time.monotonic()
            if rotate:
                common = cdn.Budget(512*1024)
                for index, edge in enumerate(edges):
                    edge.budget = VariableLink(index, start, cap, common)
            gaps, delays = [], []
            raw.sendall(b'l' if live else bytes([4]))
            step = CHUNK if live else 65536
            for i in range(FRAMES if live else 64):
                data = lb.read_exact(raw, step)
                now = time.monotonic()
                assert data == payload[i*step:(i+1)*step], 'incorrect media content'
                gaps.append(now-last)
                delays.append(now-start-i*PERIOD if live else now-start)
                last = now
            result = stats()
            # Let a delayed carrier drain to verify end markers, even if it
            # was the only path, or a rescue delivered the entire response.
            for e in edges:
                e.budget = cdn.Budget(10*M)
            raw.shutdown(socket.SHUT_WR)
            assert raw.recv(1) == b''
        assert len(target.accepted) == 1
        def delta(key):
            return result['stripe_'+key] - before['stripe_'+key]
        down = [delta('down_'+str(i)) for i in (1, 2, 3)]
        if count > 1:
            assert sum(down) == (CHUNK*FRAMES if live else 4*M), down
        return dict(workload='rotate' if rotate else 'paced' if live else 'burst', ips=count,
                    slow_ip='1,2,all' if rotate else lane if lane <= count else 0,
                    cap_KiBs=cap if rotate or lane <= count else 0,
                    seconds=round(last-start, 4), first_ms=round(gaps[0]*1000),
                    max_gap_ms=round(max(gaps)*1000), gaps_over_300ms=sum(g > .3 for g in gaps),
                    worst_paced_delay_ms=round(max(delays)*1000) if live else '',
                    lane1_B=down[0], lane2_B=down[1], lane3_B=down[2],
                    rescue_B=delta('remote_rescue_bytes'))
    return cdn.run(exe, count, profile=Model(), origin_exe=origin, workload=workload,
                   dual_stack=dual)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('exe', type=Path)
    ap.add_argument('--compare', type=Path, help='original 2.8.1')
    ap.add_argument('--origin', type=Path, help='use a different origin binary for interoperability')
    ap.add_argument('--rounds', type=int, default=1)
    ap.add_argument('--output', type=Path)
    ap.add_argument('--ips', type=int, choices=(1, 2, 3), nargs='+', default=[3])
    ap.add_argument('--dual-stack', action='store_true',
                    help='use --ips 2 with IPv4 in slot 1 and IPv6 in slot 2, requires dual-stack routing or isolated loopback')
    ap.add_argument('--slow', type=int, choices=(0, 1, 2, 3), default=2,
                    help='one-based edge number, 0 shares one cap across all edges')
    ap.add_argument('--cap', type=int, default=128, help='slow edge KiB/s')
    ap.add_argument('--mode', choices=('all','burst','paced','rotate'), default='all',
                    help='all runs burst and paced. rotate varies the constrained IP during playback')
    args = ap.parse_args()
    if args.rounds <= 0 or args.cap <= 0:
        ap.error('positive rounds and rate required')
    rotate = args.mode == 'rotate'
    if rotate and min(args.ips) < 2:
        ap.error('rotate needs at least two IPs')
    if args.dual_stack and args.ips != [2]:
        ap.error('--dual-stack requires --ips 2')
    origin = str(args.origin.resolve()) if args.origin else None
    items = [('candidate', str(args.exe.resolve()))]
    if args.compare:
        items.insert(0, ('baseline', str(args.compare.resolve())))
    rows = []
    payload = os.urandom(12*M)
    for r in range(args.rounds):
        for count in args.ips:
            for live in (False, True):
                if args.mode != 'all' and live != (args.mode in ('paced', 'rotate')):
                    continue
                for name, binary in (items if r % 2 == 0 else reversed(items)):
                    row = dict(build=name, trial=r+1, **trial(binary, count, args.slow, live, args.cap,
                                                             payload, origin, rotate, args.dual_stack))
                    rows.append(row)
                    print('MEDIA', row, flush=True)
    if args.output:
        with args.output.open('w', newline='') as f:
            out = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
            out.writeheader()
            out.writerows(rows)


if __name__ == '__main__':
    main()
