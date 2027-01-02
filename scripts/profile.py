"""Offline checks used before the build."""
import ast,pathlib,json,tomllib
root=pathlib.Path(__file__).resolve().parents[1]
for script in (root/'scripts').glob('*.py'):
    ast.parse(script.read_text('utf8'), filename=script.name)
for f in (root/'examples').glob('*.json'):
    json.loads(f.read_text(encoding="utf-8"))
for p in tomllib.loads((root/'Cargo.lock').read_text(encoding="utf-8"))['package']:
    assert not any(s in p['name'].lower() for s in ('naive','cronet')),p['name']
for p in ('go.mod','go.sum','go.work'):
    assert not (root/p).exists()
assert not [p for p in root.glob('**/*.go') if p.relative_to(root).parts[0]!='target']
assert (root/'yacd/index.html').exists()
# On loopback a second registration once requested /ui//sw.js, whose
# expected 404 caused the page to unregister, reload and register forever.
dashboard=root/'yacd'
assert b"register('./sw.js'" in (dashboard/'registerSW.js').read_bytes()
for script in (dashboard/'assets').glob('*.js'):
    js=script.read_bytes()
    assert b'.//sw.js' not in js, script.name
    assert b'navigator.serviceWorker.register(' not in js, script.name
assert 'net.sbx.rust' in (root/'android/AndroidManifest.xml').read_text(encoding="utf-8")
assert 'sb-direct' in (root/'src/config.rs').read_text(encoding="utf-8")
from xml.etree import ElementTree as ET
a='{http://schemas.android.com/apk/res/android}'
m=ET.parse(root/'android/AndroidManifest.xml').getroot()
app=m.find('application')
assert app.get(a+'icon')=='@mipmap/ic_launcher' and app.get(a+'label')=='@string/app_name'
assert ET.parse(root/'android/res/values/values.xml').find("string[@name='app_name']").text=='sb-rust'
assert any(item.get(a+"name")=="android.intent.category.LAUNCHER" for item in m.findall("queries/intent/category"))
for tag, name in [('activity', '.FilterActivity'), ('activity', '.HotspotActivity'), ('receiver', '.Vpn$StopReceiver'), ('service', '.Vpn')]:
    assert any(c.get(a+'name') == name and c.get(a+'exported') == 'false'
               for c in app.findall(tag)), name
assert app.find('service').get(a+'permission') == 'android.permission.BIND_VPN_SERVICE'
assert app.get(a+'allowBackup') == 'false'
launcher = next(c for c in app.findall('activity') if c.get(a+'name') == '.Main')
assert launcher.get(a+'exported') == 'true'
assert launcher.find('intent-filter/category').get(a+'name') == 'android.intent.category.LAUNCHER'
assert launcher.get(a+'label') == app.get(a+'label') and launcher.get(a+'icon') == app.get(a+'icon')
assert not any(x.get(a+'name')=='android.permission.QUERY_ALL_PACKAGES' for x in m.findall('uses-permission'))
for x in (root/'android/res').rglob('*.xml'): ET.parse(x)
assert '2.8.4' == tomllib.loads((root/'Cargo.toml').read_text(encoding='utf8'))['package']['version']
templates=root/'docs'/'cdn'
client=json.loads((templates/'client-outbound.template.json').read_text(encoding='utf8'))
origin=json.loads((templates/'kr-inbound.template.json').read_text(encoding='utf8'))
assert client['transport']['mode']==origin['transport']['mode']=='cdn'
assert client['transport']['path']==origin['transport']['path']
assert client['transport']['xmux'] and origin['transport']['xmux']
assert client['transport']['cdn_protocol']=='h2' and 'cdn_protocol' not in origin['transport']
assert client['uuid']==origin['users'][0]['uuid']
assert 'decryption' not in client and 'encryption' not in origin
assert client['tls']['enabled'] and not client['tls'].get('insecure')
assert origin['tls']['enabled'] and origin['tls']['alpn']==['h2']
assert (root/'vendor/sb-cdn/src/enc.rs').is_file()
assert (root/'android/src/net/sbx/rust/LinkFamily.java').is_file()
assert 'sb-rust R2.8.4' in (root/'Push-R2.ps1').read_text(encoding='utf8')
hop=json.loads((root/'examples/hy2-hop.json').read_text(encoding='utf8'))['outbounds'][1]
assert hop['type']=='hysteria2' and 'server_port' not in hop
assert hop['server_ports']==['30000:40000'] and hop['hop_interval']=='45s'
assert hop['obfs']['type']=='gecko' and hop['obfs']['password'].startswith('REPLACE_')
apk=(root/'scripts/android.sh').read_text(encoding='utf8')
assert 'Cargo.toml' in apk and '--version-name "$display"' in apk and "versionName='$display'" in apk
assert 'getPackageInfo(getPackageName(),0).versionName' in (root/'android/src/net/sbx/rust/Main.java').read_text('utf8')
ci=(root/'.github/workflows/rust-r2.yml').read_text(encoding='utf8')
assert 'test ! -e dist/yacd' in ci and 'sb-rust yacd examples' not in ci
assert ci.count('actions/download-artifact@') == ci.count('actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333') == 3
assert '"revision":"sb-2.8.4","url":"sb-transport.js"' in (dashboard/'sw.js').read_text('utf8')
transport=(dashboard/'sb-transport.js').read_text('utf8')
counters=(root/'vendor/sb-h2/src/mux_stats.rs').read_text('utf8')
for key in ('posted_tx','read_rx','tcp_opened','tcp_live','posts','in_flight','reused','pool_waits','header_timeouts'):
    assert key in transport and '"'+key+'"' in counters, key
assert ci.count('sb-rust-R284-lock')==4 and 'sb-rust-R270-lock' not in ci
for script in ('xmux_delivery.py','probe_loopback.py','check_mux_pair.py','transport_panel.cjs','single_probe.cjs','quic_family.py','quic_yacd.py',
               'node_ipv6.py','mux_loopback.py','remote_yacd.py','cdn_xmux.py','cdn_single.py','cdn_live.py','cdn_ws_edge.py','migrate_xmux.py','hy2_hop.py','linux_hy2_nft.py','window_rtt.py','linux_lan_dns.py',
               'dns_rules.py','dns_concurrent.py','dns_transport.py',
               'dns_deadline.py','linux_reply.py','sniff_records.py'):
    assert (root/'scripts'/script).is_file() and script in ci
for file,side in [('client','outbounds'),('server','inbounds')]:
    n=json.loads((root/'examples'/f'vision-{file}.json').read_text(encoding='utf8'))[side][0]
    account=n if file=='client' else n['users'][0]
    assert n['transport']['vision_inner_tls'] is True and account['flow']=='xtls-rprx-vision' and n['tls']['reality']['enabled']
for file,side in [('client','outbounds'),('server','inbounds')]:
    n=json.loads((root/'examples'/f'xmux-{file}.json').read_text(encoding='utf8'))[side][0]
    assert n['transport']['xmux'] is True and 'fec' not in n['transport'] and f'examples/xmux-{file}.json' in ci
assert 'scripts/loopback.py' in ci and 'sb-vision' in (root/'scripts'/'loopback.py').read_text(encoding='utf8')
# Fail before the platform matrix starts if the Java/native bridge diverges.
import re
mobile=root/'android/src/net/sbx/rust'
vpn=(mobile/'Vpn.java').read_text(encoding='utf-8')
jni=(root/'src/android.rs').read_text(encoding='utf-8')
declared=set(re.findall(r'\bnative\s+\w+\s+(\w+)\s*\(',vpn))
exported=set(re.findall(r'fn Java_net_sbx_rust_Vpn_(\w+)\s*\(',jni))
assert declared==exported and 'panelStatus' in exported and 'lastPeer' not in exported
for method in exported:
    assert method in apk
assert 'NET_CAPABILITY_NOT_VPN' in (mobile/'Monitor.java').read_text(encoding='utf-8')
families=(root/'vendor/clash-lib/src/proxy/utils/family_race.rs').read_text(encoding='utf-8')
assert 'pub(crate) async fn sequential<' in families and 'tokio::select!' not in families
assert (root/'tests/ipv6_order.rs').is_file() and (root/'docs/R2.6.4.md').is_file()
assert any(p['name']=='sb-rust' and p['version']=='2.8.4'
           for p in tomllib.loads((root/'Cargo.lock').read_text(encoding='utf8'))['package'])
for file in ('relay.rs','window.rs'):
    assert (root/'vendor/sb-h2/src'/file).is_file()
probe = (root/'vendor/clash-lib/src/proxy/vless/sb_vision_probe.rs').read_text('utf8')
assert 'pub(super) struct Records' in probe and 'fn consume(' in probe
assert 'probe::application_record(' not in (root/'tests/vision.rs').read_text('utf8')
reply=(root/'src/local_reply.rs').read_text('utf8').split('#[cfg(test)]')[0]
for term in ('type route hook output', 'ct direction reply', 'oifname @active_tun',
             'iifname @active_lan', 'ct status dnat ct mark 0', 'meta mark 0', 'meta mark set {mark:#x}', 'timeout {LEASE_SECONDS}'):
    assert term in reply, term
assert all(term not in reply for term in ('ct mark set', 'dport ', 'sport ', 'hook input', 'hook forward'))
assert '-p watfaq-netstack' in ci and 'SB-Rust 2.8.4 (' in ci
assert 'conf.tun.so_mark.map(u32::from)' in (root/'src/lib.rs').read_text('utf8')
assert 'sudo unshare --net python3 -B scripts/linux_reply.py' in ci
assert 'platforms;android-36' in ci and 'platforms/android-36/android.jar' in apk
assert 'HotspotPolicyTest' in apk and 'updateHotspot' in exported
assert 'scripts/mixed_smoke.py' in ci
assert 'scripts/dashboard_lifecycle.py' in ci
assert 'hotspotStats' in exported and (root/'scripts/Test-Hotspot.ps1').is_file()
assert (root/'docs/R2.8.4.md').is_file()
for file in ('websocket.rs', 'probe.rs', 'client/realtime.rs'):
    assert (root/'vendor/sb-cdn/src'/file).is_file()
assert "ws_opened" in transport and "独立复测" in transport
assert ci.count('--rtt 120 --faults') == 2
for js in ('index.171f553a.js','Proxies.16b46af4.js'):
    assert 'timeout=5000&sb_cdn_ms=9000&url=' in (dashboard/'assets'/js).read_text('utf8')
assert 'R280-lock' not in ci
assert not (root/'vendor/sb-cdn/src/stripe.rs').exists()
assert not (root/'vendor/clash-lib/src/proxy/vless/cdn/multi.rs').exists()
assert 'stripe_' not in transport and 'cdn_edges' not in transport
assert 'cdn_ips' not in client['transport']
assert 'cdn_xmux' in transport and 'CDN · XMUX' in transport
assert (root/'scripts/window_mix.py').is_file()
assert (root/'docs/R2.7.9-fix2-loopback.csv').is_file()
for retired in ('src/fec_group.rs','vendor/clash-lib/src/proxy/vless/fec.rs','vendor/sb-h2/src/fec.rs'):
    assert not (root/retired).exists()
assert not list((root/'vendor/sb-h2/src/fec').glob('*.rs'))
assert (root/'vendor/smoltcp/src/socket/tcp/congestion/bbr3.rs').is_file()
netstack = tomllib.loads((root/'vendor/clash-netstack/Cargo.toml').read_text('utf8'))
tun_features = netstack['dependencies']['smoltcp']['features']
assert 'socket-tcp-bbr3' in tun_features and 'socket-tcp-cubic' not in tun_features
assert not (root/'vendor/smoltcp/src/socket/tcp/congestion/cubic.rs').exists()
assert 'tun_bbr3' not in (root/'src/config.rs').read_text('utf8')
assert 'with_tcp_controller' not in (root/'vendor/clash-netstack/src/stack.rs').read_text('utf8')
for name in ('tun', 'android', 'r52-tun', 'r52-android'):
    profile=json.loads((root/'examples'/f'{name}.json').read_text(encoding='utf8'))
    tun = next(item for item in profile['inbounds'] if item['type']=='tun')
    assert 'tcp_congestion_control' not in tun
assert 'quic_attempts' in (root/'yacd/sb-transport.js').read_text('utf8')
assert '链路 · XMUX' in transport and 'FEC' not in transport
assert 'sb_remote_domain' in (root/'vendor/clash-lib/src/app/api/runner.rs').read_text('utf8')
assert any(p['name']=='bbr' and p['version']=='0.2.1' for p in
           tomllib.loads((root/'Cargo.lock').read_text('utf8'))['package'])
assert ci.index('cargo check --locked --release --bin sb-rust') < ci.index('cargo build --release --locked --bin sb-rust')
assert apk.index('cargo check -p sb-rust') < apk.index('cargo build -p sb-rust')
assert 'display+="-fix2"' not in apk
assert 'addr.ip().is_loopback()' in (root/'src/config.rs').read_text('utf8')
assert (root/'tests/hotspot.rs').is_file()
assert (root/'docs/R2.6.5.md').is_file()
assert ci.count('--test mtu_budget') == 3
assert ci.count('--test xmux_scope') == 3
assert ci.count('--test win_family') == 3
assert (root/'vendor/clash-lib/tests/win_family.rs').is_file()
assert (root/'vendor/clash-lib/tests/xmux_scope.rs').is_file()
# Catch the Linux-only conversion before scheduling the platform builds.
mux_path=root/'vendor/clash-lib/src/proxy/vless/xmux.rs'
assert not re.search(r'\bso_mark\s*\.\s*map\s*\(\s*u32\s*::\s*from\s*\)', mux_path.read_text('utf8')), \
    'XMUX must preserve the SocketMark; u32::from(SocketMark) is Linux-only'
hy=root/'vendor/clash-lib/src/proxy/hysteria2/outbound'
assert (hy/'mtu_budget.rs').is_file()
mtu_check = (root/'vendor/clash-lib/tests/mtu_budget.rs').read_text('utf8')
assert 'std::net::UdpSocket::bind(local)' in mtu_check and 'quinn::Endpoint::new(' in mtu_check
assert 'quinn::Endpoint::client(' not in mtu_check, 'Avoid Windows 10022 on ::1'
assert ci.index('Check Windows test entry points') < ci.index('Build CLI')
outbound=(hy/'mod.rs').read_text('utf8')
for term in ('cfg!(windows), server_socket_addr', 'mtu_budget::configure(', 'mtu_budget::padding('):
    assert term in outbound, term
h2=(root/'vendor/sb-h2/src/lib.rs').read_text('utf8')
assert 'lease.observe(' in h2 and 'monitor.quiet_gap(' in h2
assert 'SB-XHTTP active RTT' in h2 and 'SB-XHTTP active RTT' in (root/'scripts/window_rtt.py').read_text('utf8')
assert 'deliveryPanel(delivery)' in transport and 'gain_bps' in transport
for name in ['link.rs','link/wire.rs','link/tests.rs']:
    assert (root/'vendor/sb-h2/src'/name).is_file()
print('R2.8.4 source audit passed')
