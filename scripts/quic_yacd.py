"""Local authenticated HY2/TUIC v5 + real /delay API. IPv6 accepts but
never answers QUIC. IPv4 reaches a real SB-Rust server or a control sink.
No external network, production secrets, generated real IPs or timeouts
longer than the dashboard's 5s are needed.
"""
import argparse
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
from urllib.parse import urlencode
import uuid

import loopback as lb
from node_ipv6 import query


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        self.server.reached.set()
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def run(exe, old=False, blocked=False, v4_only=False):
    with contextlib.ExitStack() as st:
        web = st.enter_context(http.server.ThreadingHTTPServer((lb.H, 0), Web))
        web.reached = threading.Event()
        threading.Thread(target=web.serve_forever, args=(.05,), daemon=True).start()
        st.callback(web.shutdown)
        server = json.loads((lb.ROOT / 'examples/server.json').read_text(encoding='utf8'))
        config = json.loads((lb.ROOT / 'examples/client.json').read_text(encoding='utf8'))
        server['inbounds'] = server['inbounds'][1:3]
        nodes = config['outbounds'][1:3]
        silent, blackhole = {}, {}
        for inbound, node in zip(server['inbounds'], nodes):
            port = lb.port(udp=True)
            while port in silent:
                port = lb.port(udp=True)
            silent[port] = st.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            silent[port].setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            silent[port].bind(('::1', port))
            if blocked:
                blackhole[port] = st.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                blackhole[port].bind((lb.H, port))
            inbound.update(listen=lb.H, listen_port=port)
            node.update(server='node.test', server_port=port)
            if v4_only:
                node['domain_resolver'] = dict(server='dns_direct', strategy='ipv4_only')
            if node['type'] == 'tuic':
                inbound['users'][0]['uuid'] = node['uuid'] = str(uuid.uuid4())
            inbound['users'][0]['password'] = node['password'] = secrets.token_hex(16)
            inbound['tls'].update(certificate_path='leaf.pem', key_path='leaf.key')
            node['tls'].update(server_name='localhost', certificate_path='ca.pem')
        token = secrets.token_hex(16)
        ctl, local = lb.port(), lb.port()
        while local == ctl:
            local = lb.port()
        client = dict(
            dns=dict(strategy='prefer_ipv6', final='dns_direct', servers=[
                dict(type='hosts', tag='hosts', predefined={'node.test': [lb.H, '::1']}),
                dict(type='udp', tag='dns_direct', server=lb.H, server_port=9)]),
            inbounds=[dict(type='socks', listen=lb.H, listen_port=local)],
            outbounds=nodes + [dict(type='direct', tag='local')],
            route=dict(final='HY'),
            experimental=dict(clash_api=dict(external_controller=f'{lb.H}:{ctl}', secret=token)))
        procs = []
        if not blocked:
            procs.append(lb.start(st, exe, server, 'srv.json'))
        procs.append(lb.start(st, exe, client, 'cli.json'))
        for _ in range(180):
            assert all(p.poll() is None for p in procs)
            try:
                query(ctl, token)
                break
            except OSError:
                time.sleep(.05)
        else:
            raise AssertionError('controller did not start')
        time.sleep(.25)
        for n in nodes:
            tag, port = n['tag'], n['server_port']
            web.reached.clear()
            args = urlencode(dict(timeout=5000, url=f'http://{lb.H}:{web.server_port}/generate_204'))
            with contextlib.closing(http.client.HTTPConnection(lb.H, ctl, timeout=8)) as c:
                start = time.monotonic()
                c.request('GET', f'/proxies/{tag}/delay?{args}', headers={'Authorization':'Bearer '+token})
                response = c.getresponse()
                payload = response.read()
                elapsed = time.monotonic() - start
            silent[port].settimeout(.3)
            if v4_only:
                # The source check selects this same policy for the current dial.
                # Neither transport should send even an initial packet to ::1.
                try:
                    silent[port].recv(65535)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError('unexpected IPv6 packet with strict IPv4')
            else:
                assert len(silent[port].recv(65535)) >= 1200
            expected = v4_only or not (old or blocked)
            assert (response.status == 200) == expected, (response.status, payload[:200])
            assert web.reached.is_set() == expected
            label = 'original' if old else ('both-silent' if blocked else 'v4-server')
            if v4_only:
                label = 'explicit-v4-' + ('original' if old else 'current')
                if not old:
                    view = query(ctl, token)
                    attempt = next(x for x in view['quic_attempts'] if x['node'] == tag)
                    assert (attempt['first'], attempt['last']) == ('IPv4', 'IPv4'), attempt
                    assert attempt['state'] == 'ready' and attempt['switch_ms'] is None
            elif old:
                assert 4.8 <= elapsed < 7 and b'timeout' in payload.lower(), (elapsed, payload)
            else:
                view = query(ctl, token)
                attempt = next(x for x in view['quic_attempts'] if x['node'] == tag)
                assert (attempt['first'], attempt['last']) == ('IPv6', 'IPv4'), attempt
                assert 3100 < attempt['switch_ms'] < 4500, attempt
                assert 'node.test' not in json.dumps(attempt)
                assert attempt['state'] == ('cancelled' if blocked else 'ready'), attempt
                if blocked:
                    blackhole[port].settimeout(.3)
                    assert len(blackhole[port].recv(65535)) >= 1200
                    assert not view['peers']
                else:
                    assert any(p['node'] == tag and p['family'] == 'IPv4' for p in view['peers'])
            print(f'PASS {label} {tag} /delay status={response.status} in {elapsed:.3f}s '
                  f'HTTP target reached={web.reached.is_set()}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    parser.add_argument('--previous', type=Path)
    args = parser.parse_args()
    binary = str(args.exe.resolve())
    previous = str(args.previous.resolve()) if args.previous else None
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        if previous:
            run(previous, old=True)
            run(previous, old=True, v4_only=True)
        run(binary, v4_only=True)
        run(binary)
        run(binary, blocked=True)
