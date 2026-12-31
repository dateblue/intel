"""Test an XMUX group's feedback and pacing on loopback, including old peers."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import os
import statistics
from pathlib import Path
import tempfile
import threading
import time
from unittest.mock import patch

import auto_loopback as auto
import loopback as lb
import mux_loopback as mux
import repair_loopback as repair


def exercise(client, server, coordinated, vision, timed=None):
    if timed is None:
        timed = coordinated
    with contextlib.ExitStack() as st:
        ctl, link, socks = repair.boot(st, client, server, vision)
        echo = mux.Listener(st, mux.Target, tls=None, closed=0, finished=threading.Condition())

        def open_stream(delay=()):
            if delay:
                time.sleep(.1)
                with ctl.lock:
                    ctl.delay = set(delay)
            return st.enter_context(mux.connect(socks, echo, None))

        def logs():
            return auto.trace(), Path('origin.json.log').read_text(errors='replace')

        warm = open_stream()
        second = open_stream([0])
        for _ in range(150):
            mux.roundtrip(warm, 101)
            if 'SB-FEC live wide=true' in auto.trace():
                break
            time.sleep(.02)
        assert 'SB-FEC live wide=true' in auto.trace()
        third = open_stream()
        # Open before bulk traffic, which deliberately diverts new POSTs
        # into an independent group in production.
        fourth = open_stream()
        # Let all data flows deliver a few reports while three lanes are active.
        with ctl.lock:
            ctl.stall, ctl.shared, ctl.active, ctl.mbps = False, True, True, 48

        def echo_bulk(sock):
            for _ in range(12):
                mux.roundtrip(sock, 65537)

        def measure():
            with ctl.lock:
                before = sum(ctl.bytes.values())
            start = time.monotonic()
            list(pool.map(echo_bulk, streams))
            elapsed = time.monotonic() - start
            with ctl.lock:
                wire = sum(ctl.bytes.values()) - before
            size = len(streams) * 12 * 65537
            return (size * 8 / elapsed / 1e6, (wire/size - 1)*100)

        with ThreadPoolExecutor(3) as pool:
            streams = [warm, second, third]
            high = measure()
            # Hold one write per outer connection at the same time, then
            # halve their aggregate downstream capacity, including overhead.
            time.sleep(.1)
            with ctl.lock:
                ctl.delay = {0, 1, 2}
            mux.roundtrip(fourth, 65537)
            with ctl.lock:
                ctl.mbps = 24
            low = measure()
        mux.roundtrip(fourth, 32771)
        assert (len(link.accepted), len(echo.accepted)) == (3, 4), (len(link.accepted), len(echo.accepted))
        both = logs()
        for output in both:
            assert ('SB-CC arrival-v1 attached' in output) == timed, output[-1500:]
            assert ('SB-CC delivery-v1 attached' in output) == coordinated, output[-1500:]
            assert ('SB-CC sampled' in output) == coordinated, output[-1500:]
        if coordinated:
            assert any('SB-CC paced' in log for log in both), [s[-1500:] for s in both]
            assert any('SB-CC shared backoff' in log for log in both)
        else:
            assert all('SB-CC ' not in log for log in both)
        print('PASS 4 business flows / 3 TCP, 48 -> 24 Mbps, delivery-v1', coordinated,
              'arrival-v1', timed, 'vision', vision, 'client/server pacing', ['SB-CC paced' in s for s in both],
              'Mbps and downstream extra %', tuple(round(n, 2) for n in high + low), flush=True)
        return high + low


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    parser.add_argument('--previous', type=Path, help='R2.7.3 binary')
    parser.add_argument('--legacy-275', type=Path, help='Optional R2.7.5 binary with delivery-v1 only')
    parser.add_argument('--compare', type=int, choices=range(1, 21),
                        help='Alternate matched-version runs with --previous, without Vision')
    args = parser.parse_args()
    exe = str(args.exe.resolve())
    old = args.previous and str(args.previous.resolve())
    legacy = args.legacy_275 and str(args.legacy_275.resolve())
    with tempfile.TemporaryDirectory(prefix='sb-cc-') as tmp, contextlib.chdir(tmp), \
            patch.dict(os.environ, {'SB_TEST_TRACE': '1'}):
        lb.certs()
        if args.compare:
            if not old:
                parser.error('--compare requires --previous')
            rows = {'previous': [], 'current': []}
            variants = [('previous', old), ('current', exe)]
            for _ in range(args.compare):
                for tag, binary in variants:
                    rows[tag].append(exercise(binary, binary, tag == 'current', False))
                variants.reverse()
            for name, runs in rows.items():
                m = [statistics.median(col) for col in zip(*runs)]
                print(f'median {name} 48->24, {m[0]:.2f}->{m[2]:.2f} Mbps, '
                      f'downstream extra {m[1]:.2f}%->{m[3]:.2f}%')
            return
        for vision in (False, True):
            exercise(exe, exe, True, vision)
        if legacy:
            exercise(exe, legacy, True, True, False)
            exercise(legacy, exe, True, False, False)
        if old:
            exercise(exe, old, False, False)
            exercise(old, exe, False, True)


if __name__ == '__main__':
    main()
