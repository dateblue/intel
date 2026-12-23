"""Loopback DNS client, TCP authority and hop checks. No external resolver."""
import collections
import contextlib
import itertools
import pathlib
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time

from dns_concurrent import wire
from dns_local import query
from loopback import H, port, start

EMPTY = b'\x00\x0b\x00\x00'
OTHER = b'\xfd\xe9\x00\x01\x09'
IP = b'\xc0\x00\x02\x19'


def opt(data=b'', flags=0, size=1232):
    return struct.pack('!BHHIH', 0, 41, size, flags, len(data)) + data


def question(name, ident, options=EMPTY, flags=0):
    q = wire(ident, name + '.test', 1)
    return q[:10] + b'\x00\x01' + q[12:] + opt(options, flags)


def skip_name(msg, i):
    while msg[i]:
        if msg[i] & 0xc0 == 0xc0:
            return i + 2
        assert msg[i] <= 63
        i += msg[i] + 1
    return i + 1


def parse(msg):
    ident, flags, qd, an, ns, ar = struct.unpack('!6H', msg[:12])
    assert qd == 1
    end = skip_name(msg, 12) + 4
    i = end
    options, answers = [], []
    do = False
    for _ in range(an + ns + ar):
        i = skip_name(msg, i)
        ty, cls, ttl, length = struct.unpack('!HHIH', msg[i:i+10])
        i += 10
        stop = i + length
        assert stop <= len(msg)
        if ty == 41:
            do = bool(ttl & 0x8000)
            while i < stop:
                key, n = struct.unpack('!HH', msg[i:i+4])
                i += 4
                assert i + n <= stop
                options.append((key, msg[i:i+n]))
                i += n
        elif ty == 1 and cls == 1:
            answers.append(msg[i:stop])
        i = stop
    assert i == len(msg)
    return ident, flags, end, answers, options, do


class Authority(socketserver.BaseRequestHandler):
    def handle(self):
        number = next(self.server.ids)
        self.request.settimeout(25)
        with self.request.makefile('rb') as reader:
            while prefix := reader.read(2):
                data = reader.read(int.from_bytes(prefix, 'big'))
                _, _, end, _, options, do = parse(data)
                tag = data[13:13+data[12]].decode().lower()
                with self.server.lock:
                    entries = self.server.seen[tag]
                    entries.append((number, options, do))
                    count = len(entries)
                if tag == 'stale' and count == 1:
                    return  # A previously good TCP stream closes before this answer.
                idle = {'stop': 0, 'brief': 1, 'long': 600}.get(tag)
                extra = b'' if idle is None else struct.pack('!HHH', 11, 2, idle)
                answer = struct.pack('!HHHIH', 0xc00c, 1, 1, 60, 4) + IP
                reply = (data[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 1)
                         + data[12:end] + answer + opt(extra))
                self.request.sendall(struct.pack('!H', len(reply)) + reply)


def run(exe, stack):
    up = stack.enter_context(socketserver.ThreadingTCPServer((H, 0), Authority))
    up.daemon_threads = True
    up.ids = itertools.count()
    up.lock = threading.Lock()
    up.seen = collections.defaultdict(list)
    threading.Thread(target=up.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(up.shutdown)
    listen = (H, port(True))
    cfg = {'dns': {'listen': f'{H}:{listen[1]}', 'final': 'localdns',
                   'servers': [{'tag': 'localdns', 'type': 'tcp', 'server': H,
                                'server_port': up.server_address[1]}]},
           'inbounds': [{'type': 'socks', 'listen': H, 'listen_port': port()}],
           'outbounds': [{'type': 'direct', 'tag': 'local'}], 'route': {'final': 'local'}}
    core = start(stack, exe, cfg, 'dns-transport.json')
    for _ in range(40):
        assert core.poll() is None
        try:
            assert str(query(listen, 'ready.test', 1, .4)) == '192.0.2.25'
            break
        except socket.timeout:
            pass
    else:
        raise RuntimeError('DNS listener did not start')

    ids = itertools.count(1500)
    def ask(name, options=EMPTY, flags=0):
        ident = next(ids)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(6)
            sock.connect(listen)
            sock.send(question(name, ident, options, flags))
            rid, code, _, data, received, _ = parse(sock.recv(4096))
        assert (rid, code & 0x800f, data) == (ident, 0x8000, [IP]), name
        assert not any(k == 11 for k, _ in received), (name, received)
        return up.seen[name][-1][0]

    first = ask('cache')
    ask('cache')
    assert len(up.seen['cache']) == 1
    assert ask('other', EMPTY + OTHER) == first
    ask('other', EMPTY + OTHER)
    assert len(up.seen['other']) == 2
    assert all((65001, b'\x09') in opts for _, opts, _ in up.seen['other'])
    ask('dnssec', EMPTY, 0x8000)
    ask('dnssec', EMPTY, 0x8000)
    assert len(up.seen['dnssec']) == 2 and all(x[2] for x in up.seen['dnssec'])
    assert ask('stop') == first
    second = ask('brief')
    assert second != first, 'reused after zero idle timeout'
    time.sleep(.25)
    third = ask('again')
    assert third != second, 'reused after peer deadline'
    fourth = ask('stale')
    assert fourth != third and len(up.seen['stale']) == 2, up.seen['stale']
    assert ask('long') == fourth
    assert not any(k == 11 for seen in up.seen.values() for _, opts, _ in seen for k, _ in opts)
    print('PASS DNS hop isolation, cache, EDNS options, peer timeout and one reconnect')


if __name__ == '__main__':
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        try:
            with contextlib.ExitStack() as st:
                run(binary, st)
        except Exception:
            log = pathlib.Path('dns-transport.json.log')
            if log.exists():
                print(log.read_text()[-1800:])
            raise
