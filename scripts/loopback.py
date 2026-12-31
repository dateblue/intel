"""Ephemeral local-only regression test, no Internet and no production credentials."""
import argparse, sys, contextlib, http.client, json, os, pathlib, secrets, socket, socketserver
import ssl, struct, subprocess as sp, tempfile, threading, time, uuid
from contextlib import ExitStack
ROOT=pathlib.Path(__file__).resolve().parents[1]
H='127.0.0.1'
def read_exact(s,n):
    data=bytearray()
    while len(data)<n:
        part=s.recv(n-len(data))
        if not part: raise RuntimeError(f'unexpected EOF after {len(data)}/{n}')
        data.extend(part)
    return bytes(data)
def port(udp=False):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind((H,0));return s.getsockname()[1]
def openssl(*a):
    sp.run(['openssl',*a],check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
def certs():
    openssl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-x509','-subj','/CN=Loopback CA','-days','1','-addext','basicConstraints=critical,CA:TRUE','-keyout','ca.key','-out','ca.pem')
    openssl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN=localhost','-keyout','leaf.key','-out','leaf.csr')
    pathlib.Path('ext').write_text('basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    openssl('x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-out','leaf.pem','-extfile','ext')
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        while data:=self.request.recv(65536):self.request.sendall(data)
class UDP(socketserver.BaseRequestHandler):
    def handle(self):data,s=self.request;s.sendto(data,self.client_address)
class EndEcho(socketserver.BaseRequestHandler):
    # Do not send anything before EOF. This catches a broken half-close.
    def handle(self):
        import hashlib
        checksum=hashlib.sha256()
        self.request.settimeout(12)
        while data:=self.request.recv(65536):
            checksum.update(data)
        self.request.sendall(checksum.digest())
class SecureEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        with self.server.ctx.wrap_socket(self.request,server_side=True) as s:
            assert s.version()=='TLSv1.3'
            while data:=s.recv(65536):
                s.sendall(data)
class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            with self.server.ctx.wrap_socket(self.request,server_side=True) as s:s.recv(512)
        except (OSError,ssl.SSLError):pass
def serve(stack,handler):
    cls=socketserver.ThreadingUDPServer if handler is UDP else socketserver.ThreadingTCPServer
    s=stack.enter_context(cls((H,0),handler));s.daemon_threads=True
    if handler in (Cover, SecureEcho):
        s.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);s.ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        s.ctx.set_alpn_protocols(['h2']);s.ctx.load_cert_chain('leaf.pem','leaf.key')
    threading.Thread(target=s.serve_forever,args=(.05,),daemon=True).start();stack.callback(s.shutdown)
    return s.server_address[1]
def save(name,v):
    pathlib.Path(name).write_text(json.dumps(v))
def start(stack,exe,cfg,name):
    save(name,cfg);sp.run([exe,'check','-c',name],check=True,timeout=25)
    log=stack.enter_context(open(name+'.log','wb'))
    p=sp.Popen([exe,'run','-c',name],stdout=log,stderr=sp.STDOUT)
    def close():
        if p.poll() is None:p.terminate()
        try:p.wait(4)
        except sp.TimeoutExpired:p.kill();p.wait()
    stack.callback(close);return p
def proxy(socks):
    s=socket.create_connection((H,socks),timeout=6)
    s.settimeout(10);s.sendall(b'\x05\x01\x00')
    assert read_exact(s,2)==b'\x05\x00'
    return s
def request(s,cmd,p):
    s.sendall(bytes([5,cmd,0,1])+socket.inet_aton(H)+struct.pack('!H',p))
    r=read_exact(s,4);assert r[:2]==bytes([5,0]),r
    ip=socket.inet_ntop(socket.AF_INET if r[3]==1 else socket.AF_INET6,read_exact(s,4 if r[3]==1 else 16))
    return ip,struct.unpack('!H',read_exact(s,2))[0]
def dashboard(port,token,mode):
    def api(method,path,data=None,auth=True):
        c=http.client.HTTPConnection(H,port,timeout=4)
        h={'Content-Type':'application/json'}
        if auth:h['Authorization']='Bearer '+token
        c.request(method,path,body=None if data is None else json.dumps(data),headers=h)
        r=c.getresponse();body=r.read();c.close();return r.status,body
    assert api('GET','/proxies',auth=False)[0] in (401,403)
    assert api('GET','/ui/',auth=False)[0]==200
    result=api('PUT','/proxies/PROXY',{'name':mode});assert result[0] in (200,202,204),result
    assert json.loads(api('GET','/proxies')[1])['proxies']['PROXY']['now']==mode
def run(exe,mode,skip_udp=False):
    print('Probing',mode,flush=True)
    with ExitStack() as st:
        echo=serve(st,Echo);udp=serve(st,UDP);cover=serve(st,Cover)
        server=json.loads((ROOT/'examples/server.json').read_text())
        client=json.loads((ROOT/'examples/client.json').read_text())
        idx={'sb':0,'sb-vision':0,'sb-dual':0,'cdn':0,'cdn-auto':0,'hy2':1,'hy2-gecko':1,'hy2-dual':1,'tuic':2,'tuic-dual':2,'tuic-native':2}[mode]
        srv=server['inbounds'][idx];node=client['outbounds'][idx]
        # bind(0) followed immediately by close can give the dashboard
        # and SOCKS test listeners the same TCP port. Reserve all three
        # across config generation, then hand off to the two child processes.
        def reserve_listener(udp=False):
            sock=st.enter_context(socket.socket(socket.AF_INET,
                socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
            sock.bind((H,0))
            return sock
        origin_port=reserve_listener(idx!=0)
        api_port=reserve_listener()
        socks_port=reserve_listener()
        tunnel,ctl,local=[s.getsockname()[1] for s in (origin_port,api_port,socks_port)]
        srv.update(listen=H,listen_port=tunnel);node.update(server=H,server_port=tunnel,tag=mode)
        if idx!=1:srv['users'][0]['uuid']=node['uuid']=str(uuid.uuid4())
        if mode in ('cdn','cdn-auto'):
            # Exercise the same generator that ships in the Linux release.
            out=pathlib.Path("pair-"+mode)
            sp.run([sys.executable,str(ROOT/'docs/cdn/new_pair.py'),'--exe',exe,
                    '--domain','edge.r23.test','--port',str(tunnel),
                    '--cert','leaf.pem','--key','leaf.key','--out',str(out)],check=True,timeout=50)
            node=json.loads((out/'client-outbound.json').read_text())
            srv=json.loads((out/'kr-inbound.json').read_text())
            assert 'decryption' not in node and 'encryption' not in srv
            assert node['uuid']==srv['users'][0]['uuid']
            assert node['transport']['path']==srv['transport']['path']
            assert all((p.stat().st_mode & 0o077)==0 for p in out.iterdir())
            node.update(server=H,tag=mode)
            srv['listen']=H
            node['tls'].update(server_name='localhost',certificate_path='ca.pem')
            if mode=='cdn-auto':node['transport']['cdn_protocol']='auto'
        elif idx==0:
            if mode=='sb-vision':
                srv['transport']['vision_inner_tls']=node['transport']['vision_inner_tls']=True
                srv['users'][0]['flow']=node['flow']='xtls-rprx-vision'
            result=sp.check_output([exe,'generate','reality-keypair'],text=True)
            kp=dict(x.split(': ',1) for x in result.strip().splitlines())
            srv['tls']['server_name']=node['tls']['server_name']='localhost'
            srv['tls']['reality'].update(private_key=kp['PrivateKey'],handshake=dict(server=H,server_port=cover))
            node['tls']['reality']['public_key']=kp['PublicKey']
        else:
            srv['users'][0]['password']=node['password']=secrets.token_hex(16)
            node['tls'].update(server_name='localhost',certificate_path='ca.pem')
            srv['tls'].update(certificate_path='leaf.pem',key_path='leaf.key')
            if mode=='hy2-gecko':
                srv['obfs']=node['obfs']=dict(type='gecko',password=secrets.token_hex(16))
            if mode=='tuic-native':node['udp_over_stream']=False
        server['inbounds']=[srv];client.pop('dns')
        if mode.endswith('-dual'):
            node['server']='r23.test'
            client['dns']={'strategy':'prefer_ipv6','final':'dns_direct',
                 'servers':[{'type':'hosts','tag':'hosts','predefined':{'r23.test':['::1',H]}},
                            {'type':'udp','tag':'dns_direct','server':H,'server_port':9}]}
        check_connect = mode in ('sb', 'sb-vision', 'hy2', 'tuic', 'cdn')
        client['inbounds']=[dict(type='mixed' if check_connect else 'socks',listen=H,listen_port=local)]
        client['outbounds']=[node,dict(type='selector',tag='PROXY',outbounds=['local',mode]),dict(type='direct',tag='local')]
        client['route']={'final':'PROXY'}
        token=secrets.token_hex(16)
        client['experimental']['clash_api'].update(external_controller=f'{H}:{ctl}',secret=token)
        import shutil
        shutil.copytree(ROOT/'yacd','yacd',dirs_exist_ok=True)
        from unittest.mock import patch
        with patch.dict(os.environ,{'SB_TEST_TRACE':'1'} if mode=='sb-vision' else {}):
            origin_port.close()
            a=start(st,exe,server,'server.json')
            api_port.close()
            socks_port.close()
            b=start(st,exe,client,'client.json')
        for _ in range(150):
            if a.poll()!=None or b.poll()!=None:raise RuntimeError('startup failed')
            try:
                with socket.create_connection((H,local),.2):pass
                with socket.create_connection((H,ctl),.2):pass
                break
            except OSError:time.sleep(.1)
        time.sleep(.25)
        dashboard(ctl,token,mode)
        def transfer():
            with proxy(local) as s:
                request(s,1,echo)
                data=os.urandom(192*1024)
                s.sendall(data);assert read_exact(s,len(data))==data
        transfer()
        if check_connect:
            # A verified application exchange through the selected relay.
            # Some tunnels defer target setup until the first payload.
            target = serve(st, SecureEcho)
            ctx = ssl.create_default_context(cafile='ca.pem')
            with contextlib.closing(http.client.HTTPConnection(H, local, timeout=12)) as c:
                c.set_tunnel(H, target)
                c.connect()
                with ctx.wrap_socket(c.sock, server_hostname='localhost') as inner:
                    data = os.urandom(96 * 1024)
                    inner.sendall(data)
                    assert read_exact(inner, len(data)) == data
            print('PASS mixed CONNECT + verified TLS 1.3 via', mode, flush=True)
        if mode=='sb-vision':
            import hashlib
            # This is an independent, verified TLS 1.3 connection INSIDE the
            # tunnel. Require the sender on BOTH ends to report a transition.
            secure=serve(st,SecureEcho)
            ctx=ssl.create_default_context(cafile='ca.pem')
            ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
            with proxy(local) as s:
                request(s,1,secure)
                with ctx.wrap_socket(s,server_hostname='localhost') as inner:
                    assert inner.version()=='TLSv1.3'
                    for size in [1,17,2047,32768]+[65536]*88:
                        data=os.urandom(size)
                        inner.sendall(data)
                        assert read_exact(inner,size)==data
            for log in ('server.json.log','client.json.log'):
                assert b'SB-XHTTP Vision DIRECT over h2' in pathlib.Path(log).read_bytes(),log
            with proxy(local) as s:
                request(s,1,serve(st,EndEcho))
                data=os.urandom(2_200_000)
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)
                assert read_exact(s,32)==hashlib.sha256(data).digest()
            print('PASS Vision inner TLS, bidirectional DIRECT and half-close', flush=True)
        if mode=='cdn':
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=3) as pool:
                for r in [pool.submit(transfer) for _ in range(3)]:r.result(timeout=20)
        if not skip_udp:
            with proxy(local) as s,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                _,bound=request(s,3,0);sock.settimeout(8)
                for n in (57,1100,1350):
                    payload=os.urandom(n)
                    packet=b'\0\0\0\1'+socket.inet_aton(H)+struct.pack('!H',udp)+payload
                    sock.sendto(packet,(H,bound));assert sock.recvfrom(65536)[0][10:]==payload
        if mode=='sb-vision':
            import copy
            wrong=copy.deepcopy(client)
            wrong['outbounds'][0].pop('flow')
            wrong['outbounds'][0]['transport'].pop('vision_inner_tls')
            alternate=port()
            wrong['inbounds'][0]['listen_port']=alternate
            # Avoid sharing the active process's writable cache or dashboard.
            wrong.pop('experimental',None)
            wrong['outbounds']=[wrong['outbounds'][0],dict(type='direct',tag='local')]
            wrong['route']={'final':'sb-vision'}
            with ExitStack() as wrong_stack:
                alt=start(wrong_stack,exe,wrong,'wrong-profile.json')
                for _ in range(120):
                    if alt.poll() is not None:raise RuntimeError('plain peer failed to start')
                    try:
                        with socket.create_connection((H,alternate),.2):pass
                        break
                    except OSError:time.sleep(.05)
                else:raise RuntimeError('plain peer not listening')
                with proxy(alternate) as s:
                    try:
                        request(s,1,echo)
                        s.sendall(b'wrong')
                        data=read_exact(s,5)
                    except (OSError,RuntimeError,AssertionError):pass
                    else:raise AssertionError('mismatched Vision peer was accepted')
        # Negative control: a misrouted DIRECT would still succeed here.
        a.kill();a.wait()
        try:transfer()
        except (OSError,RuntimeError,AssertionError):pass
        else:raise AssertionError('traffic survived removal of the selected relay')
        print('PASS',mode,flush=True)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('exe');ap.add_argument('--mode',choices=['hy2','hy2-gecko','tuic','sb','sb-dual','sb-vision','tuic-native','hy2-dual','tuic-dual','cdn','cdn-auto']);ap.add_argument('--skip-udp',action='store_true');a=ap.parse_args()
    exe=str(pathlib.Path(a.exe).resolve())
    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp):
        certs()
        for mode in ([a.mode] if a.mode else ['sb','sb-dual','sb-vision','hy2','hy2-gecko','tuic','tuic-native','hy2-dual','tuic-dual','cdn','cdn-auto']):
            try:run(exe,mode,a.skip_udp)
            except Exception:
                for f in pathlib.Path('.').glob('*.log'):
                    print(f.name,f.read_text(errors='ignore')[-2400:])
                raise
if __name__=='__main__':main()
