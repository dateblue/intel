"""Compare XMUX, fixed 2+1 and promoted auto over one shared 48 -> 24 Mbps relay.

Counts the encrypted downstream TCP payload, including H2, parity, checksum
confirmation and stream teardown. Excludes connection setup, promotion,
warm-up, IP/TCP headers and upstream bytes. This is a loopback comparison,
with no pass/fail threshold for speed or overhead.
"""
import argparse
import contextlib
import hashlib
import os
from pathlib import Path
import re
import socket
import statistics
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import auto_loopback as auto
import fec_loopback as fec
import loopback as lb
import mux_loopback as mux


class Shared(auto.Control):
    def __init__(self):
        super().__init__()
        self.stall = False
        self.shared = True
        self.measured = 0

    def before_write(self, lane, n):
        # fec.transfer starts the common relay clock immediately before
        # asking for the first block. Both phases use the same clock.
        with self.lock:
            if self.active:
                self.measured += n
        super().before_write(lane, n)


def trial(exe, mode, payload):
    with contextlib.ExitStack() as stack:
        ctl = Shared()
        target = mux.Listener(stack, fec.Target, ctx=None, step=fec.MIB, **payload)
        echo = mux.Listener(stack, mux.Target, tls=None, closed=0, finished=threading.Condition())
        link = mux.Listener(stack, fec.Link, control=ctl, join_timeout=3)
        cover = lb.serve(stack, lb.Cover)
        link.origin = lb.port()
        socks = lb.port()
        while socks == link.origin:
            socks = lb.port()
        server, client = fec.pair(exe, link.origin, cover, link.port, socks, False, False, False)
        for node in (client["outbounds"][0], server["inbounds"][0]):
            node["transport"].update(fec=mode, xmux=True)
        with patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
            procs = [lb.start(stack, exe, server, "origin.json"),
                     lb.start(stack, exe, client, "client.json")]
        for _ in range(160):
            assert all(p.poll() is None for p in procs), "child exited on startup"
            try:
                with socket.create_connection((lb.H, socks), .1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("SOCKS did not start")

        # Keep the same number of idle siblings in every mode. Only auto
        # needs a delayed H2 response to promote the next business flow.
        stack.enter_context(mux.connect(socks, echo, None))
        time.sleep(.1)
        if mode == "auto":
            with ctl.lock:
                ctl.delay.add(0)
        stack.enter_context(mux.connect(socks, echo, None))
        assert not ctl.delay and len(echo.accepted) == 2
        sock = stack.enter_context(lb.proxy(socks))
        sock.settimeout(30)
        lb.request(sock, 1, target.port)
        rates = fec.transfer(sock, target, ctl)
        sock.shutdown(socket.SHUT_WR)
        assert sock.recv(1) == b"", "duplicate downstream data"
        # Let the redundant FIN and completion receipt pass the relay too.
        time.sleep(.1)
        with ctl.lock:
            wire = ctl.measured
        assert len(target.accepted) == 1, "unexpected target redial"
        assert all(p.poll() is None for p in procs), "child exited"
        if mode == "auto":
            choices = re.findall(r"SB-AUTO lanes=([13])\b", auto.trace())
            assert choices == ["1", "1", "3"], ("auto did not promote", choices)
        lanes = 1 if mode == "off" else 3
        assert len(link.accepted) == lanes, ("outer TCP count", len(link.accepted))
        print(f"  outer TCP={lanes} downstream={wire} bytes", flush=True)
        return (*rates, wire)


def compare(exe, count):
    payload = dict(upload=os.urandom(fec.MIB + 93), warmup=os.urandom(16391),
                   block=os.urandom(fec.MIB), tail=os.urandom(2 * fec.MIB + 17))
    total = len(payload["block"]) + len(payload["tail"])
    payload["expected"] = hashlib.sha256(
        payload["warmup"] + payload["block"] + payload["tail"]).digest()
    print(f"Matched {total} application bytes, SHA256 including warm-up "
          f"{payload['expected'].hex()}", flush=True)
    modes = ["off", fec.FEC, "auto"]
    rows = {mode: [] for mode in modes}
    for i in range(count):
        start = i % len(modes)
        for mode in modes[start:] + modes[:start]:
            print(f"Trial {i+1} XMUX fec={mode}", flush=True)
            rows[mode].append(trial(exe, mode, payload))
    for mode, samples in rows.items():
        first, second, wire = map(statistics.median, zip(*samples))
        print(f"median n={count} XMUX fec={mode} {first:.2f}->{second:.2f} Mbps, "
              f"{wire:,.0f} downstream bytes, {wire/total:.4f}x payload "
              f"({100*(wire/total-1):+.2f}%)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("--trials", type=int, default=3)
    args = ap.parse_args()
    if not 3 <= args.trials <= 100:
        ap.error("expected 3 to 100 rounds")
    exe = str(args.exe.resolve())
    with tempfile.TemporaryDirectory(prefix="sb-compare-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            compare(exe, args.trials)
        except Exception:
            for log in Path().glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-2600:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
