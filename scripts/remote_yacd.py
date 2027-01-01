"""No public connections. Test direct domain TLS, same-origin WSS and LAN isolation."""
import base64
import contextlib
import http.client
import json
import subprocess
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile

from dashboard_lifecycle import H, NAV, launch, port, request, wait_ui

DOMAIN = "lab.example.org"
ALIAS = "backup.example.org"


def run(exe):
    base = Path("cfg")
    base.mkdir()
    ctl = port()
    local = port()
    while local == ctl:
        local = port()
    secret = secrets.token_hex(16)
    api = dict(external_controller=f"[::]:{ctl}", external_ui="yacd", secret=secret,
               remote_domain=DOMAIN)
    cfg = dict(inbounds=[dict(type="socks", listen=H, listen_port=local)],
               outbounds=[dict(type="direct", tag="local")], route=dict(final="local"),
               experimental=dict(clash_api=api))
    directory = base / ".sb-yacd" / DOMAIN
    host = f"{DOMAIN}:{ctl}"
    origin = {"Origin": "https://" + host}
    auth = {"Authorization": "Bearer " + secret}

    def get(path, headers=None, name=DOMAIN, tls=None):
        with socket.create_connection((H, ctl), timeout=5) as raw:
            with (tls or ctx).wrap_socket(raw, server_hostname=name) as sock:
                assert sock.version() == "TLSv1.3"
                fields = {"Host":f"{name}:{ctl}", "Connection":"close", **(headers or {})}
                data = "".join(f"{k}: {v}\r\n" for k, v in fields.items())
                sock.sendall(f"GET {path} HTTP/1.1\r\n{data}\r\n".encode("ascii"))
                with http.client.HTTPResponse(sock) as r:
                    r.begin()
                    if r.status != 101:
                        r.read()
                    return r.status, r.headers

    def reject_sni(name):
        # Trust all test CAs but disable the CLIENT hostname check. The
        # server must reject the handshake itself, even before HTTP routing.
        check = ssl.create_default_context(cafile=str(directory / "ca.crt"))
        other_ca = directory.parent / ALIAS / "ca.crt"
        if other_ca.is_file():
            check.load_verify_locations(cafile=str(other_ca))
        check.check_hostname = False
        with socket.create_connection((H, ctl), timeout=5) as raw:
            try:
                with check.wrap_socket(raw, server_hostname=name):
                    raise AssertionError("unexpected TLS handshake")
            except (ssl.SSLError, ConnectionResetError):
                pass

    for bad in ([], None, [DOMAIN, "bad:123"], [DOMAIN, "*.example.org"],
                [DOMAIN, 1], ["https://lab.example.org"], [DOMAIN, ""]):
        api["remote_domain"] = bad
        bad_cfg = base / "invalid.json"
        bad_cfg.write_text(json.dumps(cfg))
        checked = subprocess.run([exe, "check", "-c", str(bad_cfg)], capture_output=True, timeout=20)
        assert checked.returncode != 0 and b"remote_domain" in checked.stderr
    assert not directory.parent.exists()
    api["remote_domain"] = DOMAIN
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert set(f.name for f in directory.iterdir()) == {"server.key", "server.der", "ca.crt", "token"}
        for path in (directory, *directory.iterdir()):
            assert path.stat().st_mode & 0o077 == 0
        token = (directory / "token").read_text().strip()
        assert len(token) == 64 and token != secret
        remote = {"Authorization":"Bearer " + token}
        ctx = ssl.create_default_context(cafile=str(directory / "ca.crt"))
        status, reply = get("/", NAV)
        assert status == 307 and reply.get("Location") == "/ui/#/proxies"
        assert get("/ui/")[0] == 200
        assert get("/version")[0] == get("/version", auth)[0] == 401
        assert get("/version", remote)[0] == 200
        assert get("/sb/transport", {**remote, **origin})[0] == 200
        assert get("/proxies", {**remote, "Origin":"https://other.example"})[0] == 403
        assert get("/ui/", {"Host":f"localhost:{ctl}"})[0] == 403
        assert request(ctl, "/version", {"Host":host, **remote})[0] == 403
        assert request(ctl, "/version", auth)[0] == 200
        assert request(ctl, "/version", remote)[0] == 401
        ws = dict(origin, Connection="Upgrade", Upgrade="websocket")
        ws["Sec-WebSocket-Version"] = "13"
        ws["Sec-WebSocket-Key"] = base64.b64encode(os.urandom(16)).decode()
        assert get("/logs", ws)[0] == 401
        assert get("/logs?token="+token, {**ws, "Origin":"https://other.example"})[0] == 403
        assert get("/logs?token="+token, ws)[0] == 101
        reject_sni("another.example.org")
        reject_sni(None)

    # Upgrade a real single-domain state and preserve all of its credentials.
    original = {file.name: file.read_bytes() for file in directory.iterdir()}
    alias = directory.parent / ALIAS
    alias_host = f"{ALIAS}:{ctl}"
    api["remote_domain"] = [ALIAS.upper(), DOMAIN, ALIAS]
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert {d.name for d in directory.parent.iterdir()} == {DOMAIN, ALIAS}
        assert original == {file.name: file.read_bytes() for file in directory.iterdir()}
        second = (alias / "token").read_text().strip()
        assert len(second) == 64 and second not in (secret, token)
        assert (alias / "ca.crt").read_bytes() != original["ca.crt"]
        other = ssl.create_default_context(cafile=str(alias / "ca.crt"))
        second_auth = {"Authorization": "Bearer " + second}
        assert get("/version", remote)[0] == 200
        assert get("/", NAV, ALIAS, other)[0] == 307
        assert get("/version", second_auth, ALIAS, other)[0] == 200
        assert get("/version", remote, ALIAS, other)[0] == 401
        assert get("/version", second_auth)[0] == 401
        assert get("/version", dict(remote, Host=alias_host))[0] == 403
        assert get("/proxies", dict(second_auth, **origin), ALIAS, other)[0] == 403
        assert request(ctl, "/version", dict(second_auth, Host=alias_host))[0] == 403
        assert get("/logs?token="+token, dict(ws, Origin="https://"+alias_host), ALIAS, other)[0] == 401
        assert get("/logs?token="+second, dict(ws, Origin="https://"+alias_host), ALIAS, other)[0] == 101
        reject_sni(None)
        reject_sni("unlisted.example.org")

    api["remote_domain"] = [DOMAIN]
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert get("/version", remote)[0] == 200
        reject_sni(ALIAS)
        assert (alias / "token").read_text().strip() == second

    api["remote_domain"] = [DOMAIN, ALIAS]
    (alias / "token").write_text("")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert get("/version", remote)[0] == 200
        assert request(ctl, "/version", auth)[0] == 200
        reject_sni(ALIAS)
    print("PASS multi-domain SNI, credentials, WSS, legacy upgrade, removal and isolated failure")
    (directory / "token").write_text("")
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert request(ctl, "/ui/", {"Host":host})[0] == 403
        try:
            get("/version", remote)
        except (OSError, http.client.HTTPException):
            pass
        else:
            raise AssertionError("invalid credentials must disable HTTPS")
    print("PASS LAN HTTP, private CA, TLS 1.3, SNI, Host, Origin, auth isolation, WSS, restart and failure handling")


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="sb-remote-") as tmp, contextlib.chdir(tmp):
        try:
            run(binary)
        except Exception:
            if Path("service.log").exists():
                print(Path("service.log").read_text(errors="replace")[-1500:], file=sys.stderr)
            raise
