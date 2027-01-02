"""Create two private JSON fragments on Linux, leaving all installed profiles untouched."""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
PREFIX = 'mlkem768x25519plus.native.1rtt.'


def domain(value):
    name = value.rstrip('.').lower()
    labels = name.split('.')
    pattern = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if (len(name) > 253 or len(labels) < 2 or
            not all(re.fullmatch(pattern, part) for part in labels)):
        raise argparse.ArgumentTypeError('Use a DNS name only, without protocol, port or path.')
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise argparse.ArgumentTypeError('A DNS name matching the CDN certificate is required.')


def validate_key(text, first):
    if not text.startswith(PREFIX):
        raise ValueError('Unsupported ENC profile')
    fields = text[len(PREFIX):].split('.')
    if len(fields) != 2:
        raise ValueError('Invalid ENC field count')
    for part, size in zip(fields, (first, 32)):
        if not re.fullmatch(r'[A-Za-z0-9_-]+', part):
            raise ValueError('Invalid key encoding')
        data = base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
        if len(data) != size or not any(data):
            raise ValueError('Invalid key size')


def build(options, pair):
    validate_key(pair['decryption'], 64)
    validate_key(pair['encryption'], 1184)
    client = json.loads((HERE / 'client-outbound.template.json').read_text(encoding='utf8'))
    server = json.loads((HERE / 'kr-inbound.template.json').read_text(encoding='utf8'))
    client['server'] = client['tls']['server_name'] = options.domain
    client['server_port'] = server['listen_port'] = options.port
    client['uuid'] = server['users'][0]['uuid'] = str(uuid.uuid4())
    path = '/sbx-' + secrets.token_hex(12)
    client['transport']['path'] = server['transport']['path'] = path
    if getattr(options, 'ws', False):
        client['transport']['cdn_protocol'] = 'ws'
        server['tls']['alpn'] = ['h2', 'http/1.1']
    client['encryption'] = pair['encryption']
    server['decryption'] = pair['decryption']
    server['tls']['certificate_path'] = str(options.cert.resolve(strict=True))
    server['tls']['key_path'] = str(options.key.resolve(strict=True))
    return {'client-outbound.json': client, 'kr-inbound.json': server}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--exe', type=Path, default=Path('./sb-rust'))
    ap.add_argument('--domain', type=domain, required=True)
    ap.add_argument('--port', type=int, default=8443)
    ap.add_argument('--cert', type=Path, required=True)
    ap.add_argument('--key', type=Path, required=True)
    ap.add_argument('--ws', action='store_true',
                    help='Use WSS on the client and enable WSS alongside H2 on the origin')
    ap.add_argument('--out', type=Path, required=True, help='new private directory outside the source tree')
    args = ap.parse_args()
    if not sys.platform.startswith('linux'):
        ap.error('Run this tool on the Linux server.')
    if not 1 <= args.port <= 65535:
        ap.error('Invalid port.')
    if not args.cert.is_file() or not args.key.is_file():
        ap.error('Check the server certificate and private key paths.')
    if args.out.exists() or args.out.is_symlink():
        ap.error('Output already exists. Select a new directory.')
    os.umask(0o077)
    exe = str(args.exe.resolve(strict=True))
    raw = subprocess.check_output([exe, 'generate', 'enc-keypair'], text=True, timeout=30)
    pair = dict(line.split(': ', 1) for line in raw.strip().splitlines())
    files = build(args, pair)
    # Check certificate/key loading and the complete server-side profile in a
    # private directory. The check does not open a listening socket.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        test = Path(tmp) / 'check.json'
        test.write_text(json.dumps({'inbounds': [files['kr-inbound.json']],
                              'outbounds': [{'type': 'direct', 'tag': 'local'}]}), encoding='utf8')
        subprocess.run([exe, 'check', '-c', str(test)], check=True, timeout=30)
    args.out.mkdir(mode=0o700)
    for name, item in files.items():
        with (args.out / name).open('x', encoding='utf8') as handle:
            json.dump(item, handle, indent=2)
            handle.write('\n')
    print('Created private fragments in', args.out)
    print('Keep kr-inbound.json on the origin. Transfer only client-outbound.json securely.')


if __name__ == '__main__':
    main()
