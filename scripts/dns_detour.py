"""Offline explicit DNS detour. No fallback when the sole proxy is gone."""
import contextlib, pathlib, secrets, socket, sys, tempfile, time
from dns_rules import upstream
from dns_local import query
from loopback import start, port, H, certs

def run(exe, st):
    certs()
    upstream1=upstream(st, '192.0.2.36')
    upstream2=upstream(st, '198.51.100.122')
    pw=secrets.token_hex(24)
    t=port(True)
    local=port()
    listener=H,port(True)
    server={'inbounds':[{'type':'hysteria2','tag':'h','listen':H,'listen_port':t,
                  'users':[{'password':pw}],
                  'tls':{'enabled':True,'certificate_path':'leaf.pem','key_path':'leaf.key'}}],
            'outbounds':[{'type':'direct','tag':'local'}]}
    node={'type':'hysteria2','tag':'hy','server':H,'server_port':t,'password':pw,
          'tls':{'enabled':True,'server_name':'localhost','certificate_path':'ca.pem'}}
    client={'inbounds':[{'type':'socks','listen':H,'listen_port':local}],
            'outbounds':[node,{'type':'selector','tag':'NETFLIX','outbounds':['hy']},
                         {'type':'direct','tag':'local'}],
            'route':{'final':'local'},
            'dns':{'listen':f'{H}:{listener[1]}','strategy':'prefer_ipv6','final':'dns_direct',
              'servers':[{'tag':'dns_direct','type':'udp','server':H,'server_port':upstream1.server_address[1]},
                        {'tag':'dns_netflix','type':'udp','server':H,'server_port':upstream2.server_address[1],'detour':'NETFLIX'}],
              'rules':[{'domain_suffix':'alt.test','server':'dns_netflix'}]}}
    # Capture the first QUIC datagram only. No certificate is trusted here.
    quic=st.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
    quic.bind((H,0));quic.settimeout(3)
    client["dns"]["servers"].extend([
        {"type":"hosts","tag":"hosts","predefined":{"resolver.test":[H]}},
        {"tag":"via_quic","type":"quic","server":"resolver.test","server_port":quic.getsockname()[1],
         "domain_resolver":"hosts","detour":"NETFLIX"}])
    client["dns"]["rules"].insert(0,{"domain":"quic.test","server":"via_quic"})
    a=start(st,exe,server,'server.json')
    b=start(st,exe,client,'client.json')
    for _ in range(90):
        assert a.poll() is None and b.poll() is None
        try:
            with socket.create_connection((H,local),.2):break
        except OSError:time.sleep(.1)
    time.sleep(.3)
    assert str(query(listener,'before.test',1))=='192.0.2.36'
    assert str(query(listener,'before.alt.test',1,timeout=6))=='198.51.100.122'
    assert set(upstream2.queries)=={('before.alt.test',1)},upstream2.queries
    try:query(listener,'quic.test',1,timeout=1)
    except (AssertionError, OSError):pass
    first=quic.recv(4096)
    assert len(first)>=1200 and first[0]&0xc0==0xc0 and first[1:5]==bytes([0,0,0,1])
    print('PASS QUIC Initial at hosts-pinned local DoQ destination (no TLS or DNS result asserted)')
    a.kill();a.wait()
    try: ans=query(listener,'after.alt.test',1)
    except (AssertionError, OSError):pass
    else:assert ans is None,'failed proxy was bypassed'
    assert str(query(listener,'after.test',1))=='192.0.2.36'
    assert ('after.alt.test',1) not in upstream2.queries+upstream1.queries
    print('PASS UDP DNS over NETFLIX selector + HY2, proxy-down control, direct remains usable')

if __name__=='__main__':
    exe=str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        try:
            with contextlib.ExitStack() as st:run(exe,st)
        except Exception:
            for log in pathlib.Path('.').glob('*.log'): print(log.read_text(errors='replace')[-1600:])
            raise
