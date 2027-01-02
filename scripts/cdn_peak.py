"""Controlled H2 congestion/recovery tests with real client and origin binaries.
Traffic never leaves loopback. Throughput includes setup, final EOF and SHA-256.
No timing threshold in CI. Use --compare /path/to/2.8.0 to alternate versions.
"""
import argparse
import csv
import os
from pathlib import Path
import statistics
import threading
import time

import cdn_stripe as cdn

M = cdn.M


class Schedule:
    def __init__(self, kind, rtt_ms):
        self.rtt_ms = rtt_ms
        self.kind = kind
        self.stats = {}
        self.views = []
        self.lock = threading.Lock()
        self.start = None
        self.delayed = False
        self.warm = cdn.Budget(4*M)
        self.shared = cdn.Budget(2*M)
        self.restored = [cdn.Budget(4*M) for _ in range(3)]
        self.wire = [[0]*3 for _ in range(3)]

    def edge(self, slot):
        profile = self

        class Shaper:
            def pause(self, n):
                with profile.lock:
                    now = time.monotonic()
                    if profile.start is None:
                        profile.start = now
                    elapsed = now - profile.start
                    stage = 0 if elapsed < .9 else 1 if elapsed < 5 else 2
                    profile.wire[stage][slot] += n
                    pause = not profile.delayed and (
                        (profile.kind == "slow-join" and slot == 1) or
                        (profile.kind == "pause-primary" and slot == 0 and elapsed > 1.6))
                    if pause:
                        profile.delayed = True
                if pause:
                    time.sleep(3.2 if slot == 1 else 1.3)
                budget = [profile.warm, profile.shared, profile.restored[slot]][stage]
                if profile.kind == "shared":
                    budget = profile.warm
                if profile.kind in ("slow-join", "pause-primary"):
                    budget = profile.restored[slot]
                if profile.kind == "slow-primary" and elapsed >= .9:
                    budget = profile.shared if slot == 0 else profile.restored[slot]
                budget.pause(n)
        return Shaper()


def trial(exe, kind, payload, check, origin=None, rtt_ms=(0, 0, 0)):
    profile = Schedule(kind, rtt_ms)
    missing = kind == "substitute"
    count = 3 if missing or kind == "slow-join" else 2
    dt = cdn.run(exe, count, first=True, missing=missing, payload=payload,
                 profile=profile, origin_exe=origin)
    m = profile.stats
    if check:
        assert m["stripe_feedback_sessions"] > 0, m
        assert {v["slot"] for v in profile.views} == set(range(1, count+1)), profile.views
        assert sum(v["down"] for v in profile.views) == sum(m[f"stripe_down_{i}"] for i in (1,2,3))
        assert sum(v["up"] for v in profile.views) == sum(m[f"stripe_up_{i}"] for i in (1,2,3))
        if missing:
            assert m["stripe_substitute"] == m["stripe_triple"] == 1, m
            assert m["stripe_dual"] == m["stripe_down_2"] == 0, m
            assert m["stripe_open_failed"] == 1 and m["stripe_down_3"] > 0, m
            assert next(v for v in profile.views if v["slot"] == 2)["failures"] == 1
    if origin:
        assert m["stripe_dual"] and m["stripe_down_2"] > 0
        assert not m.get("stripe_feedback_sessions")
    return dict(scenario=kind, seconds=round(dt, 4), Mbps=round(8*len(payload)/dt/1e6, 3),
                after_aux_wire_MiB=round(sum(profile.wire[2][1:])/M, 3),
                down_1=m["stripe_down_1"], down_2=m["stripe_down_2"], down_3=m["stripe_down_3"],
                hedge=m.get("stripe_hedge", ""),
                remote_rescue=m.get("stripe_remote_rescue_bytes", ""),
                remote_parks=m.get("stripe_remote_narrow", ""),
                remote_probes=m.get("stripe_remote_reprobe", ""),
                remote_switches=m.get("stripe_remote_switch", ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", type=Path)
    ap.add_argument("--compare", type=Path, help="original 2.8.0 binary")
    ap.add_argument("--mixed", action="store_true")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--size", type=int, default=52, help="payload MiB")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--rtt-ms", nargs=3, type=int, default=(0, 0, 0), metavar=("IP1","IP2","IP3"),
                    help="add pipelined TCP proxy delays on each edge, in milliseconds (RTT)")
    ap.add_argument("--cases", nargs="+", choices=["recovery","substitute","slow-primary","shared","slow-join","pause-primary"],
                    default=["substitute"])
    args = ap.parse_args()
    if args.size <= 0 or args.rounds < 1:
        ap.error("positive size and rounds required")
    if any(r < 0 for r in args.rtt_ms):
        ap.error("negative delay")
    exe = str(args.exe.resolve())
    if args.mixed:
        if not args.compare:
            ap.error("--mixed requires --compare")
        previous = str(args.compare.resolve())
        for client, origin in ((exe, previous), (previous, exe)):
            trial(client, "recovery", os.urandom(12*M), False, origin, args.rtt_ms)
        print("PASS both directions of 2.8.0 / 2.8.1-fix1 SBX4 interoperability")
        return
    builds = [("2.8.1-fix1", exe)]
    if args.compare:
        builds.insert(0, ("2.8.0", str(args.compare.resolve())))
    payload = os.urandom(args.size*M)
    rows = []
    for kind in args.cases:
        for i in range(args.rounds):
            for name, binary in builds[::1 if i%2 == 0 else -1]:
                result = trial(binary, kind, payload, name=="2.8.1-fix1", rtt_ms=args.rtt_ms)
                row = dict(version=name, trial=i+1, MiB=args.size, **result)
                if any(args.rtt_ms):
                    row.update({f"rtt_{i+1}_ms": r for i, r in enumerate(args.rtt_ms)})
                rows.append(row)
                print("PEAK", row, flush=True)
                if args.output:
                    with args.output.open("w", newline="") as f:
                        writer = csv.DictWriter(f, fieldnames=list(row), lineterminator="\n")
                        writer.writeheader()
                        writer.writerows(rows)
        for name, _ in builds:
            values = [r["Mbps"] for r in rows if r["scenario"] == kind and r["version"] == name]
            print("MEDIAN", kind, name, statistics.median(values), flush=True)


if __name__ == "__main__":
    main()
