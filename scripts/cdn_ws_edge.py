"""Local TLS-terminating WebSocket reverse proxy. No DNS or public edge.
Two independent TLS connections, v6 client, v4 origin. Validate the upgrade,
strict route, reused sessions and legacy H2 on the same listener.
"""
import asyncio
import contextlib
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
from concurrent.futures import Future

import loopback as lb
import mux_loopback as mux
from cdn_xmux import edge_pair


def tls(server=False):
    if server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('leaf.pem', 'leaf.key')
    else:
        ctx = ssl.create_default_context(cafile='ca.pem')
    ctx.set_alpn_protocols(['http/1.1'])
    return ctx


@contextlib.contextmanager
def edge(origin, path):
    ready, handshakes = Future(), []
    listener, upstream = tls(True), tls()
    # Some TLS reverse proxies omit ALPN on a standard HTTP/1.1 Upgrade.
    upstream.set_alpn_protocols([])

    async def pipe(source, dest):
        while data := await source.read(1531):
            dest.write(data)
            await dest.drain()

    async def connection(reader, writer):
        peer = None
        tasks = []
        try:
            header = await reader.readuntil(b'\r\n\r\n')
            assert header.startswith(f'GET {path}/ws HTTP/1.1\r\n'.encode())
            assert b'upgrade: websocket' in header.lower()
            req, peer = await asyncio.open_connection(lb.H, origin, ssl=upstream, server_hostname='localhost')
            peer.write(header[:-2] + b'X-Forwarded-Proto: https\r\n\r\n')
            await peer.drain()
            reply = await req.readuntil(b'\r\n\r\n')
            assert reply.startswith(b'HTTP/1.1 101 ')
            handshakes.append(1)
            writer.write(reply)
            await writer.drain()
            tasks = [asyncio.create_task(pipe(reader, peer)), asyncio.create_task(pipe(req, writer))]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if peer:
                peer.close()
            writer.close()

    async def listen():
        done = asyncio.Event()
        async with await asyncio.start_server(connection, '::1', 0, ssl=listener) as server:
            ready.set_result((server.sockets[0].getsockname()[1], asyncio.get_running_loop(), done))
            await done.wait()

    def background():
        try:
            asyncio.run(listen())
        except BaseException as error:
            if not ready.done():
                ready.set_exception(error)
            else:
                raise

    worker = threading.Thread(target=background, daemon=True)
    worker.start()
    port, loop, done = ready.result(10)
    try:
        yield port, handshakes
    finally:
        loop.call_soon_threadsafe(done.set)
        worker.join(5)


def wait(process, port):
    for _ in range(150):
        assert process.poll() is None
        try:
            with socket.create_connection((lb.H, port), .1):
                return
        except OSError:
            time.sleep(.04)
    raise TimeoutError(port)


def run(exe):
    with contextlib.ExitStack() as stack:
        target = mux.Listener(stack, mux.Target, tls=None, closed=0, finished=threading.Condition())
        origin, socks, legacy = lb.port(), lb.port(), lb.port()
        while len({origin, socks, legacy}) != 3:
            socks, legacy = lb.port(), lb.port()
        server, client = edge_pair(exe, origin, origin, socks, True, 'ws')
        wait(lb.start(stack, exe, server, 'origin.json'), origin)
        path = client['outbounds'][0]['transport']['path']
        port, handshakes = stack.enter_context(edge(origin, path))
        client['outbounds'][0].update(server='::1', server_port=port)
        wait(lb.start(stack, exe, client, 'client.json'), socks)
        with mux.connect(socks, target, None) as conn:
            mux.roundtrip(conn, 33007)
        time.sleep(.22)
        with mux.connect(socks, target, None) as conn:
            mux.roundtrip(conn, 29301)
        assert len(handshakes) == 1, handshakes
        print('PASS one IPv6 WebSocket Upgrade, two independent sessions, TLS to IPv4 origin without ALPN')
        client['outbounds'][0].update(server=lb.H, server_port=origin)
        client['outbounds'][0]['transport']['cdn_protocol'] = 'h2'
        client['inbounds'][0]['listen_port'] = legacy
        wait(lb.start(stack, exe, client, 'legacy.json'), legacy)
        with mux.connect(legacy, target, None) as conn:
            mux.roundtrip(conn, 32775)
        for bad in ('/other', '/ws?query=1', '/ws'):
            with socket.create_connection((lb.H, origin), 3) as raw, tls().wrap_socket(raw, server_hostname='localhost') as s:
                suffix = 'Origin: https://example.org\r\n' if bad == '/ws' else ''
                s.sendall((f'GET {path}{bad} HTTP/1.1\r\nHost: localhost\r\n'
                           'Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n'
                           'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' + suffix + '\r\n').encode())
                assert lb.read_exact(s, 12) == b'HTTP/1.1 404'
        assert len(target.accepted) == 3
        print('PASS coexisting H2 and WSS, wrong route, query and browser Origin rejected')


if __name__ == '__main__':
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        run(binary)
