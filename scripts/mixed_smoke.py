"""Run the shared HTTP/SOCKS code on loopback, including a reject rule. No WAN."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import http.client
import pathlib
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import time
from loopback import H, Echo, SecureEcho, UDP, certs, port, proxy, read_exact, request, serve, start


class Web(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = b''
        while b'\r\n\r\n' not in data and len(data) < 16384:
            chunk = self.request.recv(2048)
            if not chunk:
                return
            data += chunk
        assert b'proxy-authorization:' not in data.lower()
        assert b'proxy-connection:' not in data.lower()
        assert data.startswith(b'GET ') and b'/mixed-proof ' in data
        self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nmixed-proof')


def socks(ingress, target, allow):
    with proxy(ingress) as client:
        client.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(H) + struct.pack('!H', target))
        assert read_exact(client, 4) == b'\x05\x00\x00\x01'
        read_exact(client, 6)
        client.settimeout(4)
        try:
            client.sendall(b'mixed-test')
            if allow:
                assert read_exact(client, 10) == b'mixed-test'
            else:
                assert client.recv(16) == b''
        except (ConnectionResetError, BrokenPipeError):
            if allow:
                raise


def tunnel(ingress, authority, expected, early=b'', timeout=5):
    with socket.create_connection((H, ingress), timeout=timeout) as s:
        s.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode() + early)
        response = b''
        while not response.endswith(b'\r\n\r\n'):
            response += read_exact(s, 1)
            assert len(response) < 4096
        assert int(response.split()[1]) == expected, (expected, response)
        if expected != 200:
            assert b'connection: close' in response.lower(), response
            return
        assert b'content-length:' not in response.lower()
        assert b'transfer-encoding:' not in response.lower()
        # The proxy must replay speculative data once and then continue.
        s.sendall(b'-tail')
        assert read_exact(s, len(early) + 5) == early + b'-tail'


def check(exe, stack):
    certs()
    tls = serve(stack, SecureEcho)
    echo = serve(stack, Echo)
    denied = serve(stack, Echo)
    web = serve(stack, Web)
    inbound = port()
    cfg = dict(inbounds=[dict(type='mixed', tag='mixed-local', listen=H, listen_port=inbound)],
               outbounds=[dict(type='direct', tag='local')],
               route=dict(rules=[dict(port=denied, action='reject'),
                                 dict(domain=['deny.test'], action='reject')], final='local'))
    cfg['dns'] = dict(strategy='ipv4_only', final='local-dns',
                      servers=[dict(type='hosts', tag='pinned', predefined={'echo.test': [H]}),
                               dict(type='udp', tag='local-dns', server=H, server_port=9)])
    cfg['route']['rules'].insert(0, dict(action='sniff', sniffer=['tls', 'http'], timeout='1500ms'))
    proc = start(stack, exe, cfg, 'test.json')
    for _ in range(100):
        assert proc.poll() is None
        try:
            idle = stack.enter_context(socket.create_connection((H, inbound), timeout=3))
            break
        except ConnectionRefusedError:
            time.sleep(.05)
    else:
        raise TimeoutError('mixed listener was not reachable')
    # Reject absolute secure/unknown URI schemes before a plaintext dial.
    for scheme in ('https', 'wss', 'ftp'):
        with contextlib.closing(http.client.HTTPConnection(H, inbound, timeout=5)) as c:
            c.request('GET', f'{scheme}://{H}:{web}/mixed-proof')
            assert c.getresponse().status == 501, scheme
    print('PASS mixed URI scheme validation')
    # A silent connection must not block the dispatcher.
    with contextlib.closing(http.client.HTTPConnection(H, inbound, timeout=5)) as c:
        c.request('GET', f'http://{H}:{web}/mixed-proof',
                  headers={'Proxy-Authorization': 'Basic cHJveHk6dGVzdA==',
                           'Proxy-Connection': 'keep-alive'})
        r = c.getresponse()
        assert r.status == 200 and r.read() == b'mixed-proof'
    with contextlib.closing(http.client.HTTPConnection(H, inbound, timeout=5)) as c:
        c.set_tunnel(H, echo)
        c.connect()
        c.sock.sendall(b'hello-https')
        assert read_exact(c.sock, 11) == b'hello-https'
    tunnel(inbound, f'echo.test:{echo}', 200, b'pinned-host')
    tunnel(inbound, f'{H}:0', 400)
    tunnel(inbound, 'echo.test', 400)
    tunnel(inbound, 'user@echo.test:443', 400)
    tunnel(inbound, 'deny.test:443', 403)
    tunnel(inbound, f'{H}:{denied}', 403, b'do-not-forward')
    # A bound but non-listening socket deterministically refuses the dial.
    with socket.socket() as unused:
        unused.bind((H, 0))
        tunnel(inbound, f'{H}:{unused.getsockname()[1]}', 502)
    if '--check-timeout' in sys.argv[2:]:
        # Opt-in Linux test. A full listen queue ignores further SYNs with
        # default kernel settings. Keep this separate from portable CI.
        with socket.socket() as waiting:
            waiting.bind((H, 0))
            waiting.listen(0)
            with socket.create_connection(waiting.getsockname(), timeout=3):
                tunnel(inbound, f'{H}:{waiting.getsockname()[1]}', 504, timeout=24)
        print('PASS stalled local dial returned 504')
    with ThreadPoolExecutor(max_workers=8) as pool:
        tasks = [pool.submit(tunnel, inbound, f'{H}:{echo}', 200,
                             b'\x16\x03\x01' + bytes([i]) * 8192) for i in range(16)]
        for t in tasks:
            t.result(timeout=8)
    ctx = ssl.create_default_context(cafile='ca.pem')
    with contextlib.closing(http.client.HTTPConnection(H, inbound, timeout=5)) as c:
        c.set_tunnel(H, tls)
        c.connect()
        with ctx.wrap_socket(c.sock, server_hostname='localhost') as secure:
            assert secure.version() == 'TLSv1.3'
            secure.sendall(b'after-connect')
            assert read_exact(secure, 13) == b'after-connect'
    socks(inbound, echo, True)
    socks(inbound, denied, False)
    datagram = serve(stack, UDP)
    with proxy(inbound) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        _, relay = request(control, 3, 0)
        udp.settimeout(5)
        payload = b'mixed-udp'
        packet = bytes([0, 0, 0, 1]) + socket.inet_aton(H) + struct.pack('!H', datagram) + payload
        udp.sendto(packet, (H, relay))
        assert udp.recvfrom(65536)[0][10:] == payload
    idle.close()
    print('PASS mixed GET, proxy headers, CONNECT 200/400/403/502, early data, concurrency, TLS 1.3, SOCKS5 TCP/UDP, idle')


if __name__ == '__main__':
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as directory, contextlib.chdir(directory):
        try:
            with contextlib.ExitStack() as stack:
                check(binary, stack)
        except Exception:
            log = pathlib.Path('test.json.log')
            if log.is_file():
                print(log.read_text(errors='replace')[-1200:])
            raise
