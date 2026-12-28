"""Three authenticated transports in one process. No public DNS or network."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import loopback as lb


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(125)
        while data := self.request.recv(4096):
            self.request.sendall(self.server.family + data)


class Six(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    daemon_threads = True


def target(stack, ip, cls, port=0):
    srv = stack.enter_context(cls((ip, port), Echo))
    srv.family = b'6' if ip == '::1' else b'4'
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    stack.callback(srv.shutdown)
    return srv.server_address[1]


def query(port, token):
    c = http.client.HTTPConnection(lb.H, port, timeout=3)
    try:
        c.request('GET', '/sb/transport', headers={'Authorization':'Bearer '+token})
        r = c.getresponse()
        assert r.status == 200
        return json.loads(r.read())
    finally:
        c.close()


def through(local, port, expect):
    s = lb.proxy(local)
    # Force a domain target over the proxy, including when the website
    # only accepts IPv4. A literal would not test the VPS resolver.
    s.sendall(b'\5\1\0\3\11localhost' + struct.pack('!H', port))
    reply = lb.read_exact(s, 4)
    assert reply[:2] == b'\5\0', reply
    lb.read_exact(s, 6 if reply[3] == 1 else 18)
    s.sendall(b'hi')
    value = lb.read_exact(s,3)
    assert value == expect+b'hi', value
    return s


def run(exe, listen):
    with contextlib.ExitStack() as stack:
        cover=lb.serve(stack, lb.Cover)
        v6=target(stack, '::1', Six)
        v4=target(stack, lb.H, socketserver.ThreadingTCPServer)
        dual=target(stack, '::1', Six)
        target(stack,lb.H,socketserver.ThreadingTCPServer,dual)
        srv=json.loads((lb.ROOT/'examples/server.json').read_text())
        cli=json.loads((lb.ROOT/'examples/client.json').read_text())
        kp=dict(s.split(': ',1) for s in subprocess.check_output(
            [exe,'generate','reality-keypair'],text=True).strip().splitlines())
        used=set()
        for i,(server,node) in enumerate(zip(srv['inbounds'],cli['outbounds'])):
            p=lb.port(i!=0)
            while p in used:
                p=lb.port(i!=0)
            used.add(p)
            server.update(listen=listen,listen_port=p)
            node.update(server='node.test',server_port=p)
            node['tls']['server_name']='localhost'
            if i!=1:
                server['users'][0]['uuid']=node['uuid']=str(uuid.uuid4())
            if i==0:
                server['tls'].update(server_name='localhost')
                server['tls']['reality'].update(private_key=kp['PrivateKey'],handshake=dict(server=lb.H,server_port=cover))
                node['tls']['reality'].update(public_key=kp['PublicKey'])
                for side in (node,server):
                    side['transport'].update(fec='auto',vision_inner_tls=True)
                server['users'][0]['flow']=node['flow']='xtls-rprx-vision'
            else:
                server['users'][0]['password']=node['password']=secrets.token_hex(16)
                server['tls'].update(certificate_path='leaf.pem',key_path='leaf.key')
                node['tls'].update(certificate_path='ca.pem')
        cli['dns']=dict(strategy='prefer_ipv4',final='dns_direct',servers=[
            dict(type='hosts',tag='hosts',predefined={'node.test':[lb.H,'::1']}),
            dict(type='udp',tag='dns_direct',server=lb.H,server_port=9)])
        token=secrets.token_hex(12)
        ctl=lb.port()
        local=lb.port()
        while local==ctl:
            local=lb.port()
        cli['inbounds']=[dict(type='socks',listen=lb.H,listen_port=local)]
        cli['experimental']['clash_api'].update(external_controller=f'{lb.H}:{ctl}',secret=token)
        cli['route']={'final':'PROXY'}
        nodes=cli['outbounds'][:3]
        cli['outbounds']=nodes+[dict(type='selector',tag='PROXY',outbounds=['SB','HY','TU']),dict(type='direct',tag='local')]
        a=lb.start(stack,exe,srv,'server.json')
        b=lb.start(stack,exe,cli,'client.json')
        for _ in range(180):
            assert a.poll() is None and b.poll() is None
            try:
                query(ctl,token)
                with socket.create_connection((lb.H,local),timeout=.3):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError('startup timeout')
        time.sleep(.3)
        active=[]
        for node in nodes:
            tag=node['tag']
            lb.dashboard(ctl,token,tag)
            if listen==lb.H:
                active.append(stack.enter_context(through(local,v4,b'4')))
            # Same node link, opposite target addresses.
            for port,family in ((dual,b'6'),(v6,b'6'),(v4,b'4')):
                through(local,port,family).close()
            view=query(ctl,token)
            peer=next(p['family'] for p in view['peers'] if p['node']==tag)
            assert peer==('IPv6' if ':' in listen else 'IPv4'), (tag,peer)
            print('PASS',tag,peer,'transport, dual-stack, IPv6-only and IPv4-only targets',flush=True)
        assert view['fec']['live_opened']>=3
        if listen==lb.H and '--recover' in sys.argv[2:]:
            for s in srv['inbounds']:
                s['listen']='::1'
            lb.start(stack,exe,srv,'recovered.json')
            # Allow one complete cooldown after an IPv4 fallback. Existing
            # sockets must still exchange data after new IPv6 sessions win.
            until=time.monotonic()+61
            while time.monotonic()<until:
                for old in active:
                    old.sendall(b'old')
                    assert lb.read_exact(old,4)==b'4old'
                time.sleep(min(5,max(0,until-time.monotonic())))
            for node,old in zip(nodes,active):
                tag=node['tag']
                lb.dashboard(ctl,token,tag)
                through(local,v6,b'6').close()
                assert any(p['node']==tag and p['family']=='IPv6' for p in query(ctl,token)['peers'])
                old.sendall(b'old')
                assert lb.read_exact(old,4)==b'4old'
                print('PASS new IPv6 session with live IPv4 sibling',tag,flush=True)


if __name__=='__main__':
    exe=str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            run(exe,'::1')
            run(exe,lb.H)
        except Exception:
            for log in Path('.').glob('*.log'):
                print(log.name,log.read_text(errors='replace')[-1100:],file=sys.stderr)
            raise
