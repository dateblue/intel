"""No public connections. Test direct domain TLS, same-origin WSS and LAN isolation."""
import base64
import contextlib
import http.client
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile

from dashboard_lifecycle import H, NAV, launch, port, request, wait_ui

DOMAIN = "lab.example.org"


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

    def get(path, headers=None, name=DOMAIN):
        with socket.create_connection((H, ctl), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as sock:
                assert sock.version() == "TLSv1.3"
                fields = {"Host":host, "Connection":"close", **(headers or {})}
                data = "".join(f"{k}: {v}\r\n" for k, v in fields.items())
                sock.sendall(f"GET {path} HTTP/1.1\r\n{data}\r\n".encode("ascii"))
                with http.client.HTTPResponse(sock) as r:
                    r.begin()
                    if r.status != 101:
                        r.read()
                    return r.status, r.headers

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
        ctx.check_hostname = False  # Test server-side SNI denial with the trusted test CA.
        try:
            get("/ui/", name="another.example.org")
        except (OSError, http.client.HTTPException):
            pass
        else:
            raise AssertionError("wrong SNI accepted")
        ctx.check_hostname = True
    with launch(exe, cfg) as p:
        assert wait_ui(p, ctl)[0] == 200
        assert get("/version", remote)[0] == 200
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
