"""Observe the first actual UDP datagram on loopback. No public VPS or credentials.

Use --silent-v6 on a dual-stack runner to keep the IPv6 socket silent and
verify IPv4 is tried after the preferred timeout. No server authentication
or website reachability is implied by these socket-level tests.
"""
import argparse
import contextlib
import json
from pathlib import Path
import secrets
import socket
import tempfile
import time
import uuid

import loopback as lb


def check(exe, kind, case):
    with contextlib.ExitStack() as st:
        v4 = st.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        v4.bind((lb.H, 0))
        port = v4.getsockname()[1]
        if case == 'silent-v6':
            v6 = st.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(('::1', port))
        cfg = json.loads((lb.ROOT / 'examples/client.json').read_text(encoding='utf-8'))
        node = next(n for n in cfg['outbounds'] if n['type'] == kind)
        node.update(server=lb.H if case == 'literal' else 'node.test',
                    server_port=port, password=secrets.token_hex(16))
        if kind == 'tuic':
            node['uuid'] = str(uuid.uuid4())
        node['tls']['server_name'] = 'localhost'
        if case == 'explicit-v4':
            node['domain_resolver'] = dict(server='dns_direct', strategy='ipv4_only')
        answers = [lb.H] if case == 'A-only' else [lb.H, '::1']
        local = lb.port()
        client = dict(
            dns=dict(strategy='prefer_ipv6', final='dns_direct', servers=[
                dict(type='hosts', tag='hosts', predefined={'node.test': answers}),
                dict(type='udp', tag='dns_direct', server=lb.H, server_port=9)]),
            inbounds=[dict(type='socks', listen=lb.H, listen_port=local)],
            outbounds=[node, dict(type='direct', tag='local')],
            route=dict(final=node['tag']))
        proc = lb.start(st, exe, client, 'node.json')
        for _ in range(160):
            assert proc.poll() is None
            try:
                s = st.enter_context(lb.proxy(local))
                break
            except OSError:
                time.sleep(.05)
        else:
            raise AssertionError('local SOCKS did not start')
        start = time.monotonic()
        s.sendall(b'\x05\x01\x00\x03\x09localhost\x01\xbbhello')
        if case == 'silent-v6':
            v6.settimeout(3)
            assert len(v6.recv(65535)) >= 1200
        v4.settimeout(12 if case == 'silent-v6' else 5)
        assert len(v4.recv(65535)) >= 1200
        delay = time.monotonic() - start
        if case == 'silent-v6':
            assert 7.5 <= delay < 13, delay
        print(f'PASS {kind} {case}, first IPv4 datagram at {delay:.3f}s', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    parser.add_argument('--silent-v6', action='store_true')
    args = parser.parse_args()
    binary = str(args.exe.resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        for protocol in ['hysteria2', 'tuic']:
            for test in ['literal', 'A-only', 'explicit-v4']:
                check(binary, protocol, test)
            if args.silent_v6:
                check(binary, protocol, 'silent-v6')
