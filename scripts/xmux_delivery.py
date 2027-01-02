"""Time warm POSTs and verify real two-way delivery reports on loopback only."""
import argparse
import os
import contextlib
import http.client
import json
from pathlib import Path
import secrets
import socket
import ssl
from statistics import median
import tempfile
import threading
import time

import loopback as lb
import mux_loopback as mux
from window_rtt import Link, StopReads


class IdleLink(Link):
    def handle(self):
        if self.server.accepted[self.client_address] == 0:
            self.request = StopReads(self.request, self.server)
        super().handle()


def run(client_exe, server_exe, vision, upgraded, count, previous=False, stale=False):
    with contextlib.ExitStack() as st:
        server_tls = client_tls = None
        if vision:
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.minimum_version = server_tls.maximum_version = ssl.TLSVersion.TLSv1_3
            server_tls.load_cert_chain("leaf.pem", "leaf.key")
            client_tls = ssl.create_default_context(cafile="ca.pem")
            client_tls.minimum_version = client_tls.maximum_version = ssl.TLSVersion.TLSv1_3
        target = mux.Listener(st, mux.Target, tls=server_tls, closed=0, finished=threading.Condition())
        link = mux.Listener(st, IdleLink if stale else Link, remote=lb.port(), rtt=60, step=None,
                            stale=threading.Event(), dropped=threading.Event())
        cover = lb.serve(st, lb.Cover)
        socks, ctl = lb.port(), lb.port()
        while len({link.remote, socks, ctl}) != 3:
            socks, ctl = lb.port(), lb.port()
        server, client = mux.pair(client_exe, link.remote, cover, link.port, socks, vision, True, True)
        if stale:
            client['outbounds'][0]['transport']['recovery_profile'] = 'fast'
        token = secrets.token_hex(16)
        client['experimental'] = dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token))
        procs = [lb.start(st, server_exe, server, 'origin.json'), lb.start(st, client_exe, client, 'client.json')]
        for port in (link.remote, socks, ctl):
            for _ in range(160):
                assert all(p.poll() is None for p in procs)
                try:
                    with socket.create_connection((lb.H, port), .2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError(port)

        def transport():
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=4)) as api:
                api.request('GET', '/sb/transport', headers={'Authorization': 'Bearer ' + token})
                r = api.getresponse()
                assert r.status == 200
                return json.loads(r.read())

        samples = []
        for i in range(count+1):
            start = time.monotonic()
            with mux.connect(socks, target, client_tls) as s:
                samples.append((time.monotonic()-start)*1000)
                if i == count:
                    for _ in range(6):
                        mux.roundtrip(s, 98317)
                    info = transport().get('delivery', [])
            with target.finished:
                assert target.finished.wait_for(lambda: target.closed >= i+1, timeout=6), 'target not closed'
            # The origin observes FIN first. Wait for the corresponding client
            # stream to drain so the next timed request is a sequential reuse.
            deadline = time.monotonic()+6
            while transport()['xmux']['in_flight']:
                if time.monotonic() >= deadline:
                    raise TimeoutError('previous POST still active')
                time.sleep(.01)
        assert len(target.accepted) == count+1, 'missing or replayed target'
        assert len(link.accepted) == 1, ('warm trial used extra TCP', transport()['xmux'], samples)
        if upgraded:
            assert len(info) == 1 and not info[0]['edge'], info
            c = info[0]['counters']
            assert c['flows'] == count+1 and c['early'] == count, info
            assert c['received'] and c['sent'], info
            capable = not previous and os.getenv('SB_XMUX_REPAIR') not in ('off','false','0')
            assert c.get('repair_sessions',0) == (count+1 if capable else 0), c
            assert not c.get('xor_sent_bytes') and not c.get('xor_received_bytes'), c
            assert info[0]['up']['samples'] and info[0]['down']['samples'], info
        else:
            assert not info, info
        print(f'PASS direct vision={vision} delivery={upgraded} RTT=60ms cold={samples[0]:.1f}ms '
              f'warm{count}_median={median(samples[1:]):.1f}ms through 16385B echo, no replay',flush=True)

        if stale:
            # Keep TCP open and silently discard the next POST on this
            # carrier. The replacement must reach the target exactly once.
            time.sleep(10.25)
            link.stale.set()
            start = time.monotonic()
            with mux.connect(socks, target, client_tls):
                elapsed = time.monotonic() - start
            counters = transport()['xmux']
            assert link.dropped.is_set() and len(link.accepted) == 2, counters
            assert counters['header_retries'] == counters['header_timeouts'] == 1, counters
            assert len(target.accepted) == count + 2, 'replayed or missing target'
            print(f'PASS stale direct vision={vision} recovery={elapsed:.3f}s, one pre-payload retry', flush=True)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("exe", type=Path)
    ap.add_argument("--old", type=Path, help="also test an old pre-link (2.7.7) version in both roles")
    ap.add_argument("--previous", type=Path, help="2.7.8 binary with link v1")
    ap.add_argument("--count",type=int,default=5)
    ap.add_argument("--stale", action="store_true", help="also simulate an idle carrier losing traffic")
    args=ap.parse_args()
    exe=str(args.exe.resolve())
    prior=str(args.previous.resolve()) if args.previous else None
    old=str(args.old.resolve()) if args.old else None
    with tempfile.TemporaryDirectory(prefix='sb-delivery-') as tmp, contextlib.chdir(tmp):
        lb.certs()
        for vision in (False, True):
            if old:
                for first,second in ((old,old),(exe,old),(old,exe)):
                    run(first,second,vision,False,args.count)
            if prior:
                for first,second in ((prior,exe),(exe,prior)):
                    run(first,second,vision,True,args.count,True)
            run(exe,exe,vision,True,args.count,stale=args.stale)


if __name__ == '__main__':
    main()
