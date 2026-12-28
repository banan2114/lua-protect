#!/usr/bin/env python3
"""Cost of one activation against a big store, before and after the log split.

The activation handler touches the store twice: `note_request` records the
request, `accept` prunes the replay window, remembers the nonce and bumps the
machine's counter. Before the split both calls rewrote the whole snapshot
(tmp + fsync, `.bak` copy + fsync, two renames, two directory fsyncs), so one
activation cost two full rewrites and the price grew with the store -- ~2 ms at
100 machines, ~37 ms at 10k. After the split the nonce is one appended line and
the snapshot rides a batch, so the per-activation cost stops following the
store size.

`--mode legacy` reproduces the old write pattern on the current code: the
`every-event` flush knob writes the snapshot after each mutation, exactly what
`note_request`/`accept` used to do (the log append it also performs is ~0.1 ms,
i.e. under 1% of the legacy cost at 10k, and its file is truncated by the next
snapshot anyway).

    python3 server/bench_store.py                    # 1k and 10k, both modes
    python3 server/bench_store.py --sizes 100 --events 500
"""

import argparse
import json
import os
import shutil
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import activate_server as server  # noqa: E402

HWID = bytes.fromhex("ab" * 16)
FP = bytes.fromhex("cd" * 16)
TAG = bytes.fromhex("ef" * 16)


def fill(store, machines):
    """A store that has seen `machines` machines, as a live one would.

    Same shape the handlers build: `machines` is a lifetime-distinct counter
    (the quota reads it), `requests` a per-machine log, so the snapshot is
    realistic rather than a single big map.
    """
    now = int(time.time())
    for index in range(machines):
        machine = "%032x" % index
        store.machines[machine] = 1
        store.requests[machine] = {"first": now, "last": now, "count": 1,
                                   "fp": FP.hex(), "tag": TAG.hex()}
    store._save()


def run(mode, machines, events, folder):
    path = os.path.join(folder, "store-%s-%d.json" % (mode, machines))
    flush = "every-event" if mode == "legacy" else "batch"
    store = server.Store(path, window=600, flush=flush)
    fill(store, machines)
    before = os.path.getsize(path)
    saves = store._saves
    timings = []
    now = int(time.time())
    for index in range(events):
        nonce = index.to_bytes(8, "big")
        start = time.perf_counter()
        store.note_request(HWID, FP, TAG, now)
        assert store.accept(nonce, HWID, 0, now) is None
        timings.append((time.perf_counter() - start) * 1000.0)
    # What the batch still owes at this point is the loss window a kill would
    # leave: the log, unabsorbed by any snapshot.
    log_size = os.path.getsize(store.log_path) if os.path.exists(store.log_path) else 0
    store.close()
    after = os.path.getsize(path)
    saved = store._saves - saves
    # Recovery cost of the state the run left behind.
    start = time.perf_counter()
    server.Store(path, window=600)
    load_ms = (time.perf_counter() - start) * 1000.0
    return {
        "mode": mode,
        "machines": machines,
        "events": events,
        "p50": statistics.median(timings),
        "p99": sorted(timings)[max(0, int(len(timings) * 0.99) - 1)],
        "total": sum(timings),
        "saves": saved,
        "bytes_before": before,
        "bytes_after": after,
        "log_bytes": log_size,
        "load_ms": load_ms,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sizes", default="1000,10000",
                        help="machine counts, comma separated (default 1000,10000)")
    parser.add_argument("--events", type=int, default=200,
                        help="activations per run (default 200)")
    parser.add_argument("--mode", choices=("legacy", "batch", "both"), default="both")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON")
    args = parser.parse_args(argv)
    sizes = [int(piece) for piece in args.sizes.split(",") if piece.strip()]
    modes = ("legacy", "batch") if args.mode == "both" else (args.mode,)
    folder = tempfile.mkdtemp(prefix="bench-store-")
    rows = []
    try:
        for machines in sizes:
            for mode in modes:
                rows.append(run(mode, machines, args.events, folder))
    finally:
        shutil.rmtree(folder, True)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print("%7s %8s %9s %9s %10s %7s %10s %10s %8s"
          % ("machines", "mode", "p50 ms", "p99 ms", "total ms", "saves",
             "store B", "log B", "load ms"))
    for row in rows:
        print("%7d %8s %9.2f %9.2f %10.1f %7d %10d %10d %8.1f"
              % (row["machines"], row["mode"], row["p50"], row["p99"],
                 row["total"], row["saves"], row["bytes_after"],
                 row["log_bytes"], row["load_ms"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
