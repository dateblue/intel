"""Validate both public examples with an ephemeral key pair without starting a listener."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

exe, client, server = sys.argv[1:]
keys = dict(line.split(": ", 1) for line in subprocess.check_output(
    [exe, "generate", "reality-keypair"], text=True, timeout=10).strip().splitlines())
with tempfile.TemporaryDirectory() as tmp:
    for file, side, name, field in [(client, "outbounds", "PublicKey", "public_key"),
                                    (server, "inbounds", "PrivateKey", "private_key")]:
        obj = json.loads(Path(file).read_text(encoding="utf8"))
        node = obj[side][0]
        assert node["transport"]["fec"] == ("auto" if Path(client).name.startswith("auto-") else "xor-2+1")
        node["tls"]["reality"][field] = keys[name]
        cfg = Path(tmp) / Path(file).name
        cfg.write_text(json.dumps(obj), encoding="utf8")
        subprocess.run([exe, "check", "-c", str(cfg)], check=True, timeout=10)
