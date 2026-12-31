"""Overlap two real /delay probes while a separate SB-XHTTP stream stays active."""
import contextlib
import http.client
import json
import secrets
import socketserver
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

import loopback as lb
import mux_loopback as mux
import repair_loopback as repair


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(9)
        data = b''
        while b'\r\n\r\n' not in data:
            piece = sock.recv(4096)
            if not piece:
                return
            data += piece
        if b'/hold ' in data or not self.server.first.is_set():
            self.server.first.set()
            try:
                if not sock.recv(2048):
                    self.server.gone.set()
            except ConnectionError:
                self.server.gone.set()
            return
        sock.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')


def run(binary):
    with contextlib.ExitStack() as st:
        token = secrets.token_hex(16)
        start = lb.start
        controller = {}

        def with_api(stack, exe, cfg, name):
            if name == 'client.json':
                port = lb.port()
                while port in (cfg['inbounds'][0]['listen_port'], controller['origin']):
                    port = lb.port()
                controller['api'] = port
                cfg['experimental'] = dict(clash_api=dict(
                    external_controller=f'{lb.H}:{port}', secret=token))
                cfg['outbounds'][0]['tag'] = 'probe'
                cfg['route']['final'] = 'probe'
            else:
                controller['origin'] = cfg['inbounds'][0]['listen_port']
            return start(stack, exe, cfg, name)

        with patch.object(lb, 'start', with_api):
            _, _, socks = repair.boot(st, binary, binary, True)
        target = mux.Listener(st, Target, first=threading.Event(), gone=threading.Event())
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        live = st.enter_context(mux.connect(socks, echo, None))
        mux.roundtrip(live, 64001)

        def api(path):
            with contextlib.closing(http.client.HTTPConnection(lb.H, controller['api'], timeout=8)) as c:
                c.request('GET', path, headers={'Authorization': 'Bearer ' + token})
                r = c.getresponse()
                b = r.read()
                return r.status, json.loads(b) if r.status == 200 else b[:160]

        url = f'http://{lb.H}:{target.port}/'

        def probe(timeout, path='ok'):
            args = urlencode(dict(timeout=timeout, url=url + path))
            return api('/proxies/probe/delay?' + args)

        def sample():
            status, report = api('/sb/transport')
            assert status == 200
            rows = report['probes']
            assert len(rows) == 1 and rows[0]['node'] == 'probe'
            assert url not in json.dumps(rows) and token not in json.dumps(rows)
            return rows[0]

        # Different deadlines require separate probes even against the same URL.
        with ThreadPoolExecutor(1) as pool:
            old = pool.submit(probe, 3000)
            assert target.first.wait(2), 'first probe did not reach target'
            mux.roundtrip(live, 65537)
            status, fresh = probe(5000)
            assert status == 200 and fresh['overall'] >= fresh['delay'] > 0
            assert not old.done(), 'probes did not overlap'
            assert old.result(6)[0] == 400
        assert target.gone.wait(3), 'expired probe still owned its target'
        _, node = api('/proxies/probe')
        assert node['alive'] and node['history'][-1]['delay'] == fresh['delay'], node
        assert node['extra'][url + 'ok']['alive']
        assert sample()['status'] == 'ok'
        mux.roundtrip(live, 8193)
        print('PASS late timeout preserved newer node and URL status, live stream intact')

        # A genuinely newer timeout must still be visible. Then recover.
        assert probe(1200, 'hold')[0] == 400
        row = sample()
        assert row['stage'] == 'http' and row['status'] == 'timeout', row
        assert row['http_ms'] > 0 and row['total_ms'] >= row['http_ms']
        assert not api('/proxies/probe')[1]['alive']
        assert probe(3000)[0] == 200 and sample()['status'] == 'ok'
        assert api('/proxies/probe')[1]['alive']
        mux.roundtrip(live, 8193)
        print('PASS genuine HTTP timeout reported, fresh success restored health')


if __name__ == '__main__':
    exe = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        run(exe)
