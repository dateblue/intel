"""Real TCP, two SB-Rust processes, no external server or DNS.

Separate the transport count from coding. Hold both auxiliary replies
until a *new* business completes an echo on the warm primary.
"""
import contextlib
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import auto_loopback as auto
import fec_loopback as fec
import loopback as lb
import mux_loopback as mux
import repair_loopback as repair


def wait_log(marker, count=1):
    end = time.monotonic() + 7
    while time.monotonic() < end:
        if auto.trace().count(marker) >= count:
            return
        time.sleep(.02)
    raise AssertionError((marker, auto.trace()[-1800:]))


def check(exe, vision, warm):
    with contextlib.ExitStack() as st:
        ctl, link, socks = repair.boot(st, exe, exe, vision)
        target = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())
        first = st.enter_context(mux.connect(socks, target, None))
        assert len(link.accepted) == len(target.accepted) == 1
        if warm:
            mux.roundtrip(first, 700000)
            wait_log("SB-AUTO standby ready=true")
            assert len(link.accepted) == 3 and len(target.accepted) == 1
            assert "elastic feedback attached" not in auto.trace()
            assert "live wide=true" not in auto.trace()
            # Deliberate bulk isolation is a different test. Reuse the same
            # bundle after its short bulk marker has decayed.
            time.sleep(1)
        else:
            time.sleep(.15)

        block = [threading.Event(), threading.Event()]
        release = threading.Event()
        original = ctl.before_write

        def gated(lane, n):
            if lane in (1, 2):
                block[lane - 1].set()
                assert release.wait(12), "new business waited for auxiliary replies"
            original(lane, n)

        ctl.before_write = gated
        try:
            with ctl.lock:
                ctl.delay.add(0)
            second = st.enter_context(mux.connect(socks, target, None))
            assert all(gate.wait(4) for gate in block), auto.trace()[-1400:]
            start = time.monotonic()
            third = st.enter_context(mux.connect(socks, target, None))
            ms = (time.monotonic() - start) * 1000
            assert "SB-AUTO lanes=3 mode=" in auto.trace()
            assert "elastic feedback attached" not in auto.trace()
            assert len(target.accepted) == 3 and len(link.accepted) == 3
        finally:
            release.set()
        wait_log("elastic feedback attached", 3)
        for sock in [first, second, third]:
            mux.roundtrip(sock, 49157)
        # Two deliberately delayed POSTs on warmed lanes may have returned
        # after the common-queue threshold. In that case AUTO must be free to
        # conserve. Single-lane loss and XOR delivery are gated separately by
        # auto_loopback.py. The attachment and no-redial assertions apply to both.
        evidence = auto.trace()
        assert "live wide=true" in evidence or "shared backoff" in evidence, evidence[-1800:]
        assert evidence.count("elastic feedback attached") == 3
        assert "standby ready=false" not in evidence
        assert not warm or evidence.count("standby ready=true") == 1
        assert len(target.accepted) == 3 and len(link.accepted) == 3
        print(f"PASS primary-first with both sides held, warm={warm} Vision={vision}, "
              f"SOCKS plus 16385-byte echo {ms:.1f} ms, three targets on three TCP", flush=True)


if __name__ == "__main__":
    exe = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp), \
            patch.dict(os.environ, {"SB_TEST_TRACE": "1"}):
        lb.certs()
        for vision in (False, True):
            for warm in (False, True):
                check(exe, vision, warm)
