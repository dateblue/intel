"""Exercise SB-XHTTP auto on live, reused outer TCP sockets.

Delay downstream writes while opening a stream, then hold one data lane
until all challenge bytes have reached the client. The stand-in TCP relay
does not terminate TLS or inspect H2 traffic. All sockets are local.
"""
import argparse
import contextlib
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import fec_loopback as fec
import loopback as lb
import mux_loopback as mux


class Control(fec.PathControl):
    def __init__(self):
        super().__init__(True, False)
        self.delay = set()

    def before_write(self, lane, n):
        with self.lock:
            delay = lane in self.delay
            self.delay.discard(lane)
        if delay:
            # One relay thread per TCP socket. Only hold the first chunk
            # on each specified socket, allowing the others to run freely.
            time.sleep(.55)
        super().before_write(lane, n)


def trace():
    return Path("client.json.log").read_text(errors="replace")


def challenge(sock, ctl):
    size = 131109
    with ctl.lock:
        before = dict(ctl.bytes)
        ctl.active = True
    try:
        # Lockstep random echoes keep the test focused on the protected
        # burst, without overflowing the best-effort parity writer queue.
        for pos in range(0, size, 16384):
            data = os.urandom(min(16384, size - pos))
            sock.sendall(data)
            assert ctl.paused.wait(3), "first data lane did not stall"
            assert lb.read_exact(sock, len(data)) == data, "bad recovery before release"
        with ctl.lock:
            for lane in (1, 2):
                delta = ctl.bytes[lane] - before[lane]
                assert delta >= size // 2, ("insufficient traffic on surviving lane", lane, delta)
        assert not ctl.resumed.is_set() and fec.TRACE in trace(), "no XOR recovery under stall"
        # Allow the deterministic stall to exceed the late-piece threshold
        # even on fast hosts. Only then may the original bytes arrive.
        time.sleep(.1)
    finally:
        ctl.release.set()
    assert ctl.resumed.wait(3), "held TCP never resumed"
    for _ in range(150):
        if "SB-FEC auto verified late piece" in trace():
            break
        time.sleep(.02)
    else:
        raise AssertionError("no late original matched the repaired stripe")
    mux.roundtrip(sock, 4097)  # late originals must not reach the application twice
    print(f"  verified {size} bytes before data lane release, late original discarded", flush=True)


def run(exe):
    with contextlib.ExitStack() as stack:
        ctl = Control()
        target = mux.Listener(stack, mux.Target, tls=None, closed=0, finished=threading.Condition())
        link = mux.Listener(stack, fec.Link, control=ctl, join_timeout=3)
        cover = lb.serve(stack, lb.Cover)
        link.origin = lb.port()
        socks = lb.port()
        while socks == link.origin:
            socks = lb.port()
        server, client = fec.pair(exe, link.origin, cover, link.port, socks, False, False, False)
        for node in (client["outbounds"][0], server["inbounds"][0]):
            node["transport"].pop("xmux", None)
            node["transport"]["fec"] = "auto"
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

        expected = []

        def open_flow(lanes, delay=(), outer=None):
            # Keep all earlier streams alive. No re-dial or target retry is
            # allowed to mask a failed promotion, fallback or late repair.
            sock = stack.enter_context(lb.proxy(socks))
            if delay:
                time.sleep(.1)  # let control frames from the previous flow drain
                with ctl.lock:
                    ctl.delay = set(delay)
            lb.request(sock, 1, target.port)
            mux.roundtrip(sock, 16385)
            # An elastic flow may finish its echo before the auxiliaries
            # even return headers. Require traffic on both ahead of the
            # next decision, without serializing the primary in production.
            if lanes == 3 and delay:
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    with ctl.lock:
                        if not ctl.delay:
                            break
                    time.sleep(.01)
            with ctl.lock:
                assert not ctl.delay, ("missing downstream traffic", ctl.delay)
            expected.append(str(lanes))
            actual = re.findall(r"SB-AUTO lanes=([13])\b", trace())
            assert actual == expected, ("auto lane decisions", actual, expected)
            assert len(target.accepted) == len(expected), ("target count", len(target.accepted))
            if outer:
                deadline = time.monotonic()+4
                while len(link.accepted)<outer and time.monotonic()<deadline:
                    time.sleep(.02)
            assert len(link.accepted) == (outer or int(max(expected))), ("outer TCP count", len(link.accepted))
            assert all(p.poll() is None for p in procs), "child exited"
            print(f"  flow {len(expected)}: lanes={lanes}, delayed TCP={delay}", flush=True)
            return sock

        warm = open_flow(1)
        open_flow(1, delay=(0,), outer=3)
        # The ORIGINAL download, before a third flow is opened, must now
        # survive a held primary. Challenge checks late-duplicate disposal.
        for _ in range(150):
            mux.roundtrip(warm, 101)
            if "SB-FEC live wide=true" in trace():
                break
            time.sleep(.02)
        assert "SB-FEC live wide=true" in trace(), trace()
        challenge(warm, ctl)
        assert len(target.accepted) == 2, "live promotion redialed the target"
        protected = open_flow(3)
        open_flow(3, delay=(0, 1, 2))
        # The first echo no longer waits on delayed auxiliary headers.
        # Exercise the existing flow until the newly returned measurements
        # cause a real demotion before checking the next new session.
        deadline = time.monotonic() + 4
        while "SB-FEC live wide=false" not in trace() and time.monotonic() < deadline:
            mux.roundtrip(warm, 101)
            time.sleep(.02)
        assert "SB-FEC live wide=false" in trace(), "shared queue did not demote original flow"
        open_flow(1)
        mux.roundtrip(warm, 32769)
        mux.roundtrip(protected, 32769)
        print("PASS auto promotion, XOR recovery, shared slowdown and live siblings", flush=True)

        # Fill the impaired first group, then create a second, warm one.
        # Free a slot in the first group and prove the next flow actually
        # sent its payload on the healthy TCP, not simply the first free one.
        for _ in range(3):
            open_flow(1)
        open_flow(1, outer=4)
        mux.cancel(warm)
        with target.finished:
            assert target.finished.wait_for(lambda: target.closed >= 1, timeout=5)
        with ctl.lock:
            before = ctl.bytes[3]
        open_flow(1, outer=4)
        with ctl.lock:
            assert ctl.bytes[3] - before >= 16385, "new POST picked a degraded bundle"
        mux.roundtrip(protected, 32769)
        print("PASS preferred warm healthy group after earlier group had a free slot", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    args = ap.parse_args()
    exe = str(args.exe.resolve())
    with tempfile.TemporaryDirectory(prefix="sb-auto-") as tmp, contextlib.chdir(tmp):
        lb.certs()
        try:
            run(exe)
        except Exception:
            for log in Path().glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-2600:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
