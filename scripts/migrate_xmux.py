"""Offline migration for a single client, origin or mixed profile. Does not edit the input."""
import argparse
import json
import os
from pathlib import Path
import tempfile


def migrate(profile):
    changed = 0
    for side in ("inbounds", "outbounds"):
        for node in profile.get(side, []):
            t = node.get("transport")
            if not isinstance(t, dict) or t.get("type") != "sbxhttp" or t.get("mode", "direct") != "direct":
                continue
            if "fec" not in t:
                continue
            old = t.pop("fec")
            if old not in ("auto", "off", "xor-2+1"):
                raise ValueError("Unknown legacy transport.fec value. Check the original profile.")
            if old != "off":
                t.setdefault("xmux", True)
            changed += 1
    return changed


def distinct(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key. Check the original profile.")
    return obj


def convert(src, dst):
    data = json.loads(src.read_text(encoding="utf-8-sig"), object_pairs_hook=distinct)
    count = migrate(data)
    result = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                   encoding="utf-8", newline="\n") as f:
        f.write(result)
    return count


def test():
    def node(**kwargs):
        return dict(transport=dict(type="sbxhttp", **kwargs))
    before = dict(inbounds=[node(fec="auto"),node(fec="off")],
                  outbounds=[node(fec="xor-2+1",xmux=False),node(fec="auto"),node(mode="cdn"),
                             node(fec="off",xmux=True),dict(type="hysteria2", tag="untouched")])
    expected = dict(inbounds=[node(xmux=True),node()],
                    outbounds=[node(xmux=False),node(xmux=True),node(mode="cdn"),node(xmux=True),
                               dict(type="hysteria2", tag="untouched")])
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = Path(tmp)/"src.json", Path(tmp)/"dst.json"
        src.write_text(json.dumps(before))
        assert convert(src, dst) == 5
        assert json.loads(dst.read_text()) == expected
        assert json.loads(src.read_text()) == before
        try:
            convert(src, dst)
        except FileExistsError:
            pass
        else:
            raise AssertionError("destination overwritten")
    print("PASS migration, mixed profile, explicit XMUX, original and destination preserved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path)
    parser.add_argument("dest", nargs="?", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        test()
    elif args.source and args.dest:
        print("Migrated direct transports:", convert(args.source, args.dest))
    else:
        parser.error("provide input.json and a new output.json")
