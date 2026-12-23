"""Two isolated network namespaces exercise real LAN DNS packets, TUN and nft."""
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time

SCRIPT = Path(__file__).resolve()
ROUTER = "192.168.10.2"


def run(*args):
    return sp.run(args, text=True, stdout=sp.PIPE, timeout=10, check=True).stdout


def read_n(sock, n):
    data = b""
    while len(data) < n:
        pkt = sock.recv(n-len(data))
        if not pkt:
            raise EOFError("short TCP DNS reply")
        data += pkt
    return data


def probe(proto, expected):
    name = secrets.token_hex(10) + ".example.test"
    ident = secrets.randbelow(65536)
    labels = b"".join(bytes([len(a)])+a.encode() for a in name.split("."))
    wire = struct.pack("!6H",ident,256,1,0,0,0)+labels+b"\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect((ROUTER,53))
            if proto == "tcp":
                sock.sendall(struct.pack("!H",len(wire))+wire)
                reply = read_n(sock, int.from_bytes(read_n(sock,2),"big"))
            else:
                sock.sendall(wire)
                reply = sock.recv(4096)
    except (TimeoutError, ConnectionRefusedError):
        if expected == "offline":
            return
        raise
    assert expected == "active", ("unexpected DNS response", proto)
    transaction, flags, qd, count, _, _ = struct.unpack("!6H",reply[:12])
    assert (transaction, flags & 0x800f, qd, count) == (ident,0x8000,1,1)
    i = len(wire)
    i = i+2 if reply[i] & 0xc0 == 0xc0 else reply.index(0,i)+1
    record, cls, _, size = struct.unpack("!HHIH",reply[i:i+10])
    assert (record,cls,size)==(1,1,4)
    assert ipaddress.ip_address(reply[i+10:i+14]) in ipaddress.ip_network("28.0.0.0/8")
    print(f"PASS {proto.upper()} fresh LAN DNS A")


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=12)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
            raise


def tables():
    return [line.split()[-1] for line in run("nft","list","tables").splitlines()
            if line.startswith("table ip sb_rust_dns_")]


def test(exe, work):
    # Do not run on a live host, even if called as root without unshare.
    if (os.geteuid() or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
            or [name for _,name in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use sudo unshare --net in a dedicated Linux CI runner")
    cfg = json.loads((SCRIPT.parents[1]/"examples/linux-lan-dns-test.json").read_text())
    f = work/"config.json"
    f.write_text(json.dumps(cfg))
    run(exe,"check","-c",f)
    assert not tables()
    peer = sp.Popen(["unshare","--net","sleep","180"])
    try:
        pid = str(peer.pid)
        for _ in range(100):
            if os.stat("/proc/"+pid+"/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("client namespace missing")
        into = ("nsenter","-t",pid,"-n","--")
        run("ip","link","set","lo","up")
        run("ip","link","add","br-lan","type","veth","peer","name","client0")
        run("ip","link","set","client0","netns",pid)
        run("ip","addr","add",ROUTER+"/24","dev","br-lan")
        run("ip","link","set","br-lan","up")
        run(*into,"ip","addr","add","192.168.10.221/24","dev","client0")
        run(*into,"ip","link","set","client0","up")
        run(*into,"ip","link","set","lo","up")
        run("ip","route","add","default","via","192.168.10.1","dev","br-lan")
        run("sysctl","-q","-w","net.ipv4.ip_forward=1")
        def query(proto,stage):
            print(run(*into,sys.executable,"-B",SCRIPT,"client",proto,stage),end="")
        query("udp","offline")
        # An unrelated program can use protocol 236. Cleanup must leave
        # its different table, fwmark and port selectors intact.
        run("ip","-4","rule","add","pref","8888","fwmark","0x55",
            "lookup","23777","protocol","236")
        run("ip","-4","rule","add","pref","8889","dport","5309",
            "lookup","2468","protocol","236")
        def foreign():
            return [line for line in run("ip","-4","rule","show").splitlines()
                    if line.startswith(("8888:", "8889:"))]
        kept = foreign()
        assert len(kept) == 2
        core = sp.Popen([exe,"run","-c",f],cwd=work)
        try:
            for _ in range(200):
                assert core.poll() is None, "core exited before DNS setup"
                if tables():
                    break
                time.sleep(.05)
            assert len(tables())==1
            assert foreign() == kept, "startup touched another service's rules"
            query("udp","active")
            query("tcp","active")
            # A firewall reload may remove the private table. Recreate it
            # without writing any other tables. No waiting on public DNS.
            run("nft","delete","table","ip",tables()[0])
            for _ in range(65):
                if tables():
                    break
                assert core.poll() is None
                time.sleep(1)
            assert len(tables())==1, "no recovery after losing the table"
            query("udp","active")
            query("tcp","active")
        finally:
            stop(core)
        assert core.returncode==0 and not tables()
        assert foreign() == kept, "shutdown touched another service's rules"
        query("tcp","offline")
        print("PASS LAN DNS activation, fresh UDP/TCP, reload and shutdown")
    finally:
        stop(peer)


if __name__=="__main__":
    if sys.argv[1]=="client":
        probe(*sys.argv[2:])
    else:
        with tempfile.TemporaryDirectory() as tmp:
            test(Path(sys.argv[1]).resolve(), Path(tmp))
