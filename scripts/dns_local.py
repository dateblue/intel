"""Check the real DNS listener with a temporary local upstream. Python 3.11+."""
import contextlib
import ipaddress
import pathlib
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
from loopback import H, port, start

class Authoritative(socketserver.BaseRequestHandler):
    def handle(self):
        req, sock = self.request
        end = req.index(b'\0', 12) + 5
        t = int.from_bytes(req[end-4:end-2], 'big')
        data = ipaddress.ip_address('192.0.2.8' if t == 1 else '2001:db8::8').packed
        reply = (req[:2]+struct.pack('!5H',0x8180,1,1,0,0)+req[12:end]
                 +struct.pack('!HHHIH',0xc00c,t,1,60,len(data))+data)
        sock.sendto(reply, self.client_address)

def query(address, name, qtype, timeout=3):
    q = b''.join(bytes([len(s)])+s.encode() for s in name.split('.'))
    msg = struct.pack('!6H',47,256,1,0,0,0)+q+b'\0'+struct.pack('!HH',qtype,1)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(msg,address)
        r=s.recv(4096)
    ident, flags, _, n, *_ = struct.unpack('!6H',r[:12])
    assert ident == 47 and flags & 0xf == 0, r
    if not n:
        return None
    assert n == 1
    i = len(msg)
    if r[i] & 0xc0 == 0xc0:
        i += 2
    else:
        i = r.index(b'\0',i)+1
    typ, _, _, size = struct.unpack('!HHIH',r[i:i+10])
    assert typ == qtype
    return ipaddress.ip_address(r[i+10:i+10+size])

def test(exe, st):
    udp = st.enter_context(socketserver.ThreadingUDPServer((H,0),Authoritative))
    threading.Thread(target=udp.serve_forever,daemon=True).start()
    st.callback(udp.shutdown)
    listen = (H,port(True))
    dns = {'listen':f'{H}:{listen[1]}','strategy':'ipv4_only','final':'cn',
           'servers':[{'tag':'cn','type':'udp','server':H,'server_port':udp.server_address[1]},
                      {'tag':'fake','type':'fakeip','inet4_range':'198.18.0.1/16'}],
           'fake_ip_filter':['+.example.org']}
    config={'inbounds':[{'type':'socks','listen':H,'listen_port':port()}],
            'outbounds':[{'type':'direct','tag':'local'}],'dns':dns,'route':{'final':'local'}}
    p=start(st,exe,config,'dns.json')
    for _ in range(8):
        assert p.poll() is None
        try:
            actual = query(listen,'real.example.org',1)
            break
        except socket.timeout:
            time.sleep(.1)
    else:
        raise RuntimeError('no DNS response')
    assert str(actual)=='192.0.2.8',actual
    ip=query(listen,'mapping.example.net',1)
    assert ip in ipaddress.ip_network('198.18.0.0/16'),ip
    assert query(listen,'mapping.example.net',1)==ip
    assert query(listen,'real.example.org',28) is None
    assert query(listen,'mapping.example.net',28) is None
    print('PASS DNS local upstream, FakeIP and IPv4-only AAAA')

if __name__=='__main__':
    exe=str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        try:
            with contextlib.ExitStack() as stack:
                test(exe,stack)
        except Exception:
            if pathlib.Path('dns.json.log').exists():
                print(pathlib.Path('dns.json.log').read_text()[-1300:])
            raise
