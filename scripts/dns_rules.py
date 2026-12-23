"""Real two-upstream tests, compressed binary SRS v5, no external network."""
import ssl, contextlib, ipaddress, pathlib, socket, socketserver, struct, sys, tempfile, threading, time, zlib
from loopback import H,port,start,proxy,request,serve,Echo,read_exact
from dns_local import query

def fixture(tag,keyword=None,cidr=None):
    if keyword:
        text=keyword.encode()
        item=bytes([3,1,len(text)])+text
    else:
        network=ipaddress.ip_network(cidr)
        end=network.broadcast_address.packed
        item=b'\x06\1'+struct.pack('!Q',1)+bytes([len(end)])+network.network_address.packed+bytes([len(end)])+end
    pathlib.Path(tag+'.srs').write_bytes(b'SRS\5'+zlib.compress(b'\1\0'+item+b'\xff\0'))
    return {'type':'local','tag':tag,'format':'binary','path':tag+'.srs'}

class Answer(socketserver.BaseRequestHandler):
    def handle(self):
        q,sock=self.request
        pos=12
        labels=[]
        while q[pos]>0:
            ln=q[pos]
            labels.append(q[pos+1:pos+1+ln].decode().lower())
            pos+=ln+1
        name='.'.join(labels)
        ty=int.from_bytes(q[pos+1:pos+3],'big')
        self.server.queries.append((name,ty))
        addr=self.server.base
        if name in ('reverse.locald.test','via.test','via2.test'):addr=H
        if name.startswith('cnip.'): addr='192.0.2.36'
        if name.startswith('private.'):addr='10.9.8.7'
        if ty==28:addr='fd42::1' if name.startswith('lan.') else '240e:1::44'
        ttl=1 if name.startswith('stale.') else 60
        data=ipaddress.ip_address(addr).packed
        reply=(q[:2]+struct.pack('!5H',0x8180,1,1,0,0))+q[12:pos+5]+struct.pack('!HHHIH',0xc00c,ty,1,ttl,len(data))+data
        sock.sendto(reply,self.client_address)

def upstream(st,base):
    s=st.enter_context(socketserver.ThreadingUDPServer((H,0),Answer))
    s.base=base;s.queries=[]
    threading.Thread(target=s.serve_forever,args=(.05,),daemon=True).start()
    st.callback(s.shutdown)
    return s

def blocked(address,name):
    msg=struct.pack('!6H',161,256,1,0,0,0)+b''.join(bytes([len(s)])+s.encode() for s in name.split('.'))+b'\0\0\1\0\1'
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(3);s.sendto(msg,address);res=s.recv(4096)
    assert (res[3]&15)==3 and res[6:8]==b'\0\0',res

def test(exe,st):
    a=upstream(st,'198.51.100.22')
    b=upstream(st,'203.0.113.99')
    sets=[fixture('ads','adsx'),fixture('direct','locald'),fixture('proxy','proxyd'),
          fixture('cnip',cidr='192.0.2.0/24'),fixture('privateip',cidr='10.0.0.0/8')]
    local=port();listen=(H,port(True))
    test_ok=serve(st,Echo);test_reject=serve(st,Echo)
    cfg={'dns':{'servers':[
        {'type':'hosts','tag':'hosts','predefined':{'resolver.test':['127.0.0.1'],'fixed.test':['192.0.2.23','fd11::22']}},
        {'type':'udp','tag':'dns_direct','server':'resolver.test','server_port':a.server_address[1],'domain_resolver':'hosts'},
        {'type':'udp','tag':'dns_alt','server':H,'server_port':b.server_address[1]},
        {'type':'fakeip','tag':'dns_fakeip','inet4_range':'28.0.0.0/8','inet6_range':'2001:db8::/32'}],
        'listen':f'{H}:{listen[1]}','strategy':'prefer_ipv6','reverse_mapping':True,'optimistic':True,'final':'dns_direct',
        'rules':[{'preferred_by':['hosts'],'action':'route','server':'hosts'},
                 {'action':'predefined','rule_set':['ads'],'rcode':'NXDOMAIN'},
                 {'rule_set':['direct'],'server':'dns_direct'},
                 {'domain_suffix':['other.test'],'server':'dns_alt'},
                 {'rule_set':['proxy'],'server':'dns_fakeip'},
                 {'action':'evaluate','server':'dns_direct'},
                 {'match_response':True,'rule_set':['privateip','cnip'],'action':'respond'},
                 {'server':'dns_fakeip'}]},
         'inbounds':[{'type':'socks','listen':H,'listen_port':local}],
         'outbounds':[{'type':'direct','tag':'local'}],
         'route':{'rule_set':sets,'rules':[{'action':'sniff','sniffer':['http','tls'],'timeout':'350ms'},
             {'domain':['reject.test','reverse.locald.test'],'action':'reject'},
             {'domain':['via.test','via2.test'],'action':'resolve','server':'dns_direct','strategy':'ipv4_only','route_only':True},
             {'domain':['via.test','via2.test'],'port':test_reject,'action':'reject'},
             {'type':'logical','mode':'and','rules':[{'network':'tcp','port':[test_reject]},{'ip_cidr':['127.0.0.0/8']}],'action':'reject'}],'final':'local'}}
    p=start(st,exe,cfg,'policy.json')
    for _ in range(125):
        assert p.poll() is None
        try:
            with socket.create_connection((H,local),.2):break
        except OSError:time.sleep(.08)
    time.sleep(.3)
    def assert_ip(domain,ip):
        result=query(listen,domain,28 if ':' in ip else 1)
        assert str(result)==ip,(domain,ip,result)
    assert_ip('fixed.test','192.0.2.23')
    assert_ip('fixed.test','fd11::22')
    blocked(listen,'adsx.test')
    assert not a.queries and not b.queries,(a.queries,b.queries)
    fake=query(listen,'proxyd.test',1)
    assert fake in ipaddress.ip_network('28.0.0.0/8')
    assert query(listen,'proxyd.test',28) in ipaddress.ip_network('2001:db8::/32')
    for ty in (64, 65):  # SVCB and HTTPS use successful NODATA on FakeIP routes.
        assert query(listen,'proxyd.test',ty) is None
    assert query(listen,'proxyd.test',1) == fake
    assert not a.queries and not b.queries,(a.queries,b.queries)
    assert_ip('locald.test','198.51.100.22')
    assert_ip('lan.locald.test','fd42::1')
    assert_ip('www.other.test','203.0.113.99')
    assert_ip('cnip.test','192.0.2.36')
    assert_ip('private.test','10.9.8.7')
    fake2=query(listen,'unmatched.test',1)
    assert fake2 in ipaddress.ip_network('28.0.0.0/8') and fake2!=fake
    assert query(listen,'unmatched.test',1)==fake2
    assert a.queries.count(('unmatched.test',1))==1,a.queries
    assert b.queries==[('www.other.test',1)],b.queries
    assert ('www.other.test',1) not in a.queries
    assert_ip('stale.locald.test','198.51.100.22')
    a.base='198.51.100.32'
    time.sleep(1.15)
    assert_ip('stale.locald.test','198.51.100.22')
    for _ in range(40):
        if a.queries.count(('stale.locald.test',1))>=2:break
        time.sleep(.05)
    time.sleep(.1)
    assert_ip('stale.locald.test','198.51.100.32')
    print('PASS hosts, SRS NXDOMAIN, two upstreams, FakeIP v4/v6, evaluate, respond, optimistic refresh',flush=True)
    def transfer(dest, data=b'echo'):
        with proxy(local) as s:
            request(s,1,dest)
            s.sendall(data)
            assert read_exact(s,len(data))==data
    transfer(test_ok)
    try: transfer(test_reject)
    except (RuntimeError,AssertionError,OSError):pass
    else: raise AssertionError('compound reject did not take effect')
    print('PASS logical route, positive and negative TCP controls',flush=True)
    def http(name):
        return f'GET / HTTP/1.1\r\nHost: {name}\r\n\r\n'.encode()
    def hello(name):
        out=ssl.MemoryBIO()
        c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(),out,server_hostname=name)
        try:c.do_handshake()
        except ssl.SSLWantReadError:pass
        return out.read()
    for build in [http,hello]:
        transfer(test_ok,build('ok.test'))
        try:transfer(test_ok,build('reject.test'))
        except (RuntimeError,AssertionError,ConnectionResetError,BrokenPipeError):pass
        else:raise AssertionError('sniff failed')
    print('PASS HTTP Host and TLS SNI, prefix replay',flush=True)
    with proxy(local) as s:
        domain=b'via.test'
        s.sendall(bytes([5,1,0,3,len(domain)])+domain+struct.pack('!H',test_reject))
        try:
            assert read_exact(s,2)==bytes([5,0])
            read_exact(s,8)
            s.sendall(b'test')
            assert read_exact(s,4)==b'test'
        except (RuntimeError,AssertionError,ConnectionResetError,BrokenPipeError):pass
        else:raise AssertionError('resolved route not rejected')
    assert ('via.test',1) in a.queries
    print('PASS explicit resolve before a non-final domain rule',flush=True)
    transfer(test_ok)
    assert_ip('reverse.locald.test',H)
    try:transfer(test_ok)
    except (RuntimeError,AssertionError,ConnectionResetError,BrokenPipeError):pass
    else:raise AssertionError('reverse_mapping failed for a real IP with FakeIP enabled')
    print('PASS reverse_mapping with FakeIP enabled',flush=True)

if __name__=='__main__':
    exe=str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp):
        try:
            with contextlib.ExitStack() as stack:test(exe,stack)
        except Exception:
            if pathlib.Path('policy.json.log').exists():print(pathlib.Path('policy.json.log').read_text(errors='replace')[-2400:])
            raise
