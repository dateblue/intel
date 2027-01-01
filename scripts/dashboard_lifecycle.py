"""Local dashboard, authentication, cancellation and restart smoke tests."""
import base64
import contextlib
import gzip
import http.client
import json
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

H = "127.0.0.1"
ROOT = pathlib.Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as sock:
        sock.bind((H, 0))
        return sock.getsockname()[1]


def request(p, path, headers=None, host=H, method="GET"):
    conn = http.client.HTTPConnection(host, p, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response.headers
    finally:
        conn.close()


def fetch(p, path, headers=None, host=H):
    status, data, reply = request(p, path, headers, host)
    return status, data, reply.get("Content-Encoding")


HTML = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
NAV = {**HTML, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}


def check_root(ctl, auth, host=H):
    # http.client does not follow redirects. The fragment belongs in Location.
    for headers in (HTML, NAV, {"Accept": "TEXT/HTML; q=0.8"}):
        status, _, reply = request(ctl, "/", headers, host)
        assert status == 307 and reply.get("Location") == "/ui/#/proxies"
        assert reply.get("Cache-Control") == "no-store"
    for headers in ({}, {"Accept": "*/*"}, {"Accept": "application/json"},
                    {"Accept": "text/html;q=0.0,*/*"}, {"Accept": "text/htmlish"},
                    {**HTML, "Sec-Fetch-Mode": "cors"}, {**NAV, "Sec-Fetch-Dest": "iframe"},
                    {**NAV, "Authorization": "Bearer invalid"}):
        assert fetch(ctl, "/", headers, host)[0] == 401
    assert request(ctl, "/", NAV, host, "HEAD")[0] == 401
    assert fetch(ctl, "/?token=test", NAV, host)[0] == 401
    assert fetch(ctl, "/proxies", NAV, host)[0] == 401
    for headers in (auth, {**NAV, **auth}):
        code, payload, _ = fetch(ctl, "/", headers, host)
        assert code == 200 and json.loads(payload) == {"hello": "clash-rs"}


def check_idle_logs(ctl, auth):
    """An idle log stream must handle control frames without a new log."""
    def masked(op, payload):
        mask = secrets.token_bytes(4)
        body = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        return bytes([0x80 | op, 0x80 | len(payload)]) + mask + body

    with socket.create_connection((H, ctl), timeout=5) as sock, sock.makefile("rb") as f:
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        sock.sendall((
            f"GET /logs HTTP/1.1\r\nHost: {H}:{ctl}\r\n"
            f"Authorization: {auth['Authorization']}\r\n"
            "Connection: Upgrade\r\nUpgrade: websocket\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        ).encode("ascii"))
        assert f.readline().startswith(b"HTTP/1.1 101 ")
        http.client.parse_headers(f)
        for op, data, want in ((9, b"idle", 10), (8, b"\x03\xe8", 8)):
            sock.sendall(masked(op, data))
            deadline = time.monotonic() + 5
            while True:
                assert time.monotonic() < deadline, "idle /logs control frame timeout"
                header = f.read(2)
                assert len(header) == 2 and header[1] < 128, header
                kind, size = header[0] & 15, header[1]
                if size >= 126:
                    size = int.from_bytes(f.read(2 if size == 126 else 8), "big")
                assert size <= 1 << 20
                body = f.read(size)
                if kind == 1:  # unrelated log during startup
                    continue
                assert (kind, body) == (want, data), (kind, len(body))
                break
        assert f.read(1) == b"", "log socket still open after Close"
    print("PASS idle Yacd log Ping/Pong, Close and EOF", flush=True)


@contextlib.contextmanager
def launch(exe, cfg):
    config = pathlib.Path("cfg/profile.json")
    config.write_text(json.dumps(cfg), encoding="utf-8")
    subprocess.run([exe, "check", "-c", str(config)], check=True, timeout=25)
    with open("service.log", "wb") as log:
        p = subprocess.Popen([exe, "run", "-c", str(config)], stdout=log, stderr=log)
        try:
            yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=9)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                    raise
            if os.name != "nt":
                assert p.returncode == 0, ("unclean shutdown", p.returncode)


def wait_ui(p, ctl):
    for _ in range(150):
        if p.poll() is not None:
            raise RuntimeError("dashboard client exited")
        try:
            return fetch(ctl, "/ui/")
        except OSError:
            time.sleep(.08)
    raise RuntimeError("dashboard not ready")


def run(exe):
    base = pathlib.Path("cfg")
    base.mkdir()
    ctl = port()
    local = port()
    while local == ctl:
        local = port()
    secret = secrets.token_hex(16) + "!%^&$"
    api = dict(external_controller=f"{H}:{ctl}", external_ui="yacd", secret=secret)
    cfg = dict(inbounds=[dict(type="socks", listen=H, listen_port=local)],
               outbounds=[dict(type="direct", tag="local")], route=dict(final="local"),
               experimental=dict(clash_api=api))
    auth = {"Authorization": "Bearer " + secret}
    index = (ROOT / "yacd/index.html").read_bytes()
    # Config directory and working directory are different. No external files.
    with launch(exe, cfg) as p:
        status, body, _ = wait_ui(p, ctl)
        assert status == 200 and body == index
        check_root(ctl, auth)
        check_idle_logs(ctl, auth)
        assert fetch(ctl, "/ui")[0] in (301, 302, 303, 307, 308)
        assert fetch(ctl, "/version")[0] == 401
        assert fetch(ctl, "/proxies", auth)[0] == 200
        assert fetch(ctl, "/sb/transport")[0] == 401
        status, payload, _ = fetch(ctl, "/sb/transport", auth)
        assert status == 200 and json.loads(payload)["peers"] == []
        assert json.loads(payload)["quic_attempts"] == []
        assert "fec" not in json.loads(payload)
        assert all(v == 0 for v in json.loads(payload)["cdn_xmux"].values())
        stats = json.loads(payload)["xmux"]
        for key in ("tcp_opened","tcp_live","posts","in_flight","reused","expanded",
                    "busy_avoided","pool_waits","header_retries","first_checks","header_timeouts",
                    "stream_resets","posted_tx","read_rx","bulk_uploads","bulk_downloads"):
            assert stats[key] == 0, key
        assert b"sb-transport.js" in body
        manifest = ROOT/"vendor/clash-lib/src/app/api/yacd-files.txt"
        for name in manifest.read_text().splitlines():
            code, data, encoding = fetch(ctl, "/ui/"+name, {"Accept-Encoding": "gzip"})
            assert (code, encoding) == (200, "gzip"), name
            assert gzip.decompress(data) == (ROOT / "yacd" / name).read_bytes(), name
        probe = fetch(ctl, "/ui/assets/Proxies.16b46af4.js")[1]
        assert b"sbSingleProbe" in probe and b"sb-probe" in probe
        assert b".sb-probe" in fetch(ctl, "/ui/assets/Proxies.3fa3509d.css")[1]
        assert not (base/"yacd").exists()
        assert fetch(ctl, "/ui/unknown.js")[0] == 404
        print("PASS bundled Yacd, gzip assets, redirect and authentication", flush=True)

    # Reuse exactly the same port after clean shutdown. Simulate a partial copy.
    (base/"yacd").mkdir()
    (base/"yacd/index.html").write_text('<script src="./assets/lost.js"></script>')
    # TerminateProcess on Windows bypasses normal listener cleanup. Do not
    # depend on SO_REUSEADDR or an immediate port rebind on that platform.
    if os.name == "nt":
        ctl = port()
        api.update(external_controller=f"{H}:{ctl}")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[1] == index
        check_root(ctl, auth)
        print("PASS incomplete external UI fallback", flush=True)
    # An old complete stock copy alongside the config cannot mask a bundled fix.
    shutil.copytree(ROOT/"yacd", base/"yacd", dirs_exist_ok=True)
    legacy = base/"yacd/assets/Proxies.16b46af4.js"
    legacy.write_bytes(b"// previous release")
    if os.name == "nt":
        ctl = port()
        api.update(external_controller=f"{H}:{ctl}")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[1] == index
        assert fetch(ctl, "/ui/assets/Proxies.16b46af4.js")[1] == probe
        assert legacy.read_bytes() == b"// previous release"
        print("PASS bundled single probe takes priority over stock files without modifying them", flush=True)

    ui = pathlib.Path("ui")
    ui.mkdir()
    (ui/"index.html").write_bytes(b"<title>custom UI</title>")
    (ui/"private.json").write_bytes(b"not a public asset")
    if os.name == "nt":
        ctl = port()
    api.update(external_controller=f"[::]:{ctl}", external_ui="../ui")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[1] == b"<title>custom UI</title>"
        assert fetch(ctl, "/", NAV)[0] == 401
        assert fetch(ctl, "/ui/private.json")[0] == 404
        assert fetch(ctl, "/version")[0] == 401
        assert fetch(ctl, "/version", auth)[0] == 200
        assert fetch(ctl, "/ui/", {"Host": "untrusted.invalid"})[0] == 403
        assert fetch(ctl, "/version", dict(auth, Origin="https://untrusted.invalid"))[0] == 403
        assert fetch(ctl, "/version", dict(auth, Origin=f"http://{H}:{ctl}"))[0] == 200
        ipv6 = False
        try:
            test6 = socket.socket(socket.AF_INET6)
            with test6:
                test6.bind(("::1", 0))
        except OSError:
            print("SKIP IPv6 loopback not installed")
        else:
            assert fetch(ctl, "/version", auth, "::1")[0] == 200
            ipv6 = True
        print("PASS desktop [::] controller, ../ui, origin and private file guards", flush=True)

    # External Yacd can live in ../ui. Retain wildcard listener restrictions.
    (ui/"index.html").write_bytes(b"<title>Yacd</title>")
    if os.name == "nt":
        ctl = port()
        api.update(external_controller=f"[::]:{ctl}")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[1] == b"<title>Yacd</title>"
        check_root(ctl, auth)
        if ipv6:
            check_root(ctl, auth, "::1")
        assert fetch(ctl, "/", dict(NAV, Host="untrusted.invalid"))[0] == 403
        assert fetch(ctl, "/", dict(NAV, Origin="https://untrusted.invalid"))[0] == 403
        print("PASS Yacd browser entry with Host, Origin and API checks", flush=True)

    api.pop("external_ui")
    if os.name == "nt":
        ctl = port()
    api.update(external_controller=f"{H}:{ctl}")
    with launch(exe, cfg) as p:
        wait_ui(p, ctl)
        assert fetch(ctl, "/", NAV)[0] == 401
        assert json.loads(fetch(ctl, "/", auth)[1]) == {"hello": "clash-rs"}
        print("PASS controller without a dashboard retains API root", flush=True)

    if os.name == "nt":
        return
    # An old process still owns 9999 at restart. Force the overlap instead
    # of relying on timing or TIME_WAIT. The same PID must recover on release.
    with socket.socket() as held:
        held.bind((H, 0))
        held.listen(1)
        ctl = held.getsockname()[1]
        api.update(external_controller=f"[::]:{ctl}",external_ui="yacd")
        with launch(exe, cfg) as p:
            for _ in range(160):
                assert p.poll() is None
                if b"TCP API bind failed" in pathlib.Path("service.log").read_bytes():
                    break
                time.sleep(.05)
            else:
                raise AssertionError("transient failure not recorded")
            with socket.create_connection((H,local), timeout=3):
                pass
            held.close()
            assert wait_ui(p,ctl)[0] == 200
            assert fetch(ctl,"/version")[0] == 401 and fetch(ctl,"/version",auth)[0] == 200
            assert p.poll() is None
            print("PASS overlapping listener recovered in-process with auth intact",flush=True)
    # Simulate a rule server that accepts but never completes TLS. Cancellation
    # during bootstrap must finish without waiting for the provider timeout.
    with socket.socket() as server:
        server.bind((H, 0))
        server.listen(2)
        server.settimeout(12)
        target = server.getsockname()[1]
        api.update(external_controller=f"{H}:{ctl}",external_ui="yacd")
        cfg["dns"] = dict(servers=[dict(tag="local", type="udp", server=H)],final="local")
        cfg["route"].update(rule_set=[dict(tag="slow", type="remote", format="binary",
            url=f"https://{H}:{target}/test.srs")],
            rules=[dict(rule_set=["slow"], action="route", outbound="local")])
        with launch(exe, cfg) as p:
            peer, _ = server.accept()
            with peer:
                start = time.monotonic()
                p.terminate()
                assert p.wait(timeout=6) == 0
                print("PASS cancel during blocked SRS initialization (%.3fs)" %
                      (time.monotonic()-start), flush=True)


if __name__ == "__main__":
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        try:
            run(binary)
        except Exception:
            if pathlib.Path("service.log").exists():
                print(pathlib.Path("service.log").read_text(errors="replace")[-900:])
            raise
