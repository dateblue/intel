"""Loopback-only check for the R2.2 single-flight DNS path. No public resolvers."""
import collections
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

from dns_local import query
from loopback import H, port, start


def wire(ident, host, ty):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in host.split("."))
    return struct.pack("!6H",ident,256,1,0,0,0)+labels+b"\0"+struct.pack("!HH",ty,1)


class Slow(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        end = packet.index(b"\0",12) + 5
        ty = int.from_bytes(packet[end-4:end-2],"big")
        if b"parallel" in packet.lower():
            with self.server.lock:
                self.server.counts[ty] += 1
            time.sleep(.2)
        address = ipaddress.ip_address("192.0.2.77" if ty==1 else "fd01::77").packed
        answer = struct.pack("!HHHIH",0xc00c,ty,1,60,len(address)) + address
        sock.sendto(packet[:2]+struct.pack("!5H",0x8180,1,1,0,0)+packet[12:end]+answer,self.client_address)


def run(exe, st):
    up = st.enter_context(socketserver.ThreadingUDPServer((H,0),Slow))
    up.counts = collections.Counter()
    up.lock = threading.Lock()
    threading.Thread(target=up.serve_forever,args=(.05,),daemon=True).start()
    st.callback(up.shutdown)
    listen=(H,port(True))
    cfg={"dns":{"listen":f"{H}:{listen[1]}","strategy":"prefer_ipv6","final":"cn",
                "servers":[{"type":"udp","tag":"cn","server":H,"server_port":up.server_address[1]}]},
        "inbounds":[{"type":"socks","listen":H,"listen_port":port()}],
        "outbounds":[{"type":"direct","tag":"local"}],"route":{"final":"local"}}
    core=start(st,exe,cfg,"concurrent.json")
    for _ in range(60):
        assert core.poll() is None, "resolver failed to start"
        try:
            assert str(query(listen,"probe.example.org",1,.25))=="192.0.2.77"
            break
        except socket.timeout:
            pass
    else:
        raise RuntimeError("local DNS listener not ready")
    # Use independent sockets and IDs. The same hostname fans out in both families.
    sockets=[]
    for i in range(16):
        s=st.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        s.settimeout(5)
        ty=1 if i%2==0 else 28
        ident=401+i
        data=wire(ident,"parallel.example.org",ty)
        s.sendto(data,listen)
        sockets.append((s,ident,ty,len(data)))
    for s,ident,ty,end in sockets:
        reply=s.recv(4096)
        rid,flags,qd,count,_,_=struct.unpack("!6H",reply[:12])
        assert (rid,flags & 15,qd,count)==(ident,0,1,1)
        assert int.from_bytes(reply[end-4:end-2],"big")==ty
        ip="192.0.2.77" if ty==1 else "fd01::77"
        assert reply.endswith(ipaddress.ip_address(ip).packed)
    assert up.counts=={1:1,28:1},up.counts
    print("PASS DNS burst: 16 responses, independent IDs, one upstream request per family")


if __name__=="__main__":
    binary=str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp),contextlib.ExitStack() as st:
        run(binary,st)
