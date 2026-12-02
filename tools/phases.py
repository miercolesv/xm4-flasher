#!/usr/bin/env python3
"""Group a race_trace.py --json dump into phases (consecutive frames with the same
command ID, both directions), so pipelined writes read as one line.
Usage: python3 -I tools/phases.py frames.jsonl
"""
import collections, json, sys

frames = [json.loads(l) for l in open(sys.argv[1])]
phases = []
for f in frames:
    if phases and phases[-1][0]["id"] == f["id"] and phases[-1][0]["head"] == f["head"]:
        phases[-1].append(f)
    else:
        phases.append([f])
for g in phases:
    c = collections.Counter((f["dir"], f["type"]) for f in g)
    desc = " ".join(f"{d}{t}x{n}" for (d, t), n in c.items())
    print(f"{g[0]['t']:8.2f}-{g[-1]['t']:8.2f}s id 0x{g[0]['id']:04x} head 0x{g[0]['head']:02x}  {desc}")
    if len(g) <= 8:
        for f in g:
            print(f"      {f['dir']}{f['type']:<10} {f['payload'][:80]}")
    else:
        cm = [f for f in g if f["dir"] == ">"]
        rs = [f for f in g if f["dir"] == "<"]
        print(f"      first {cm[0]['payload'][:40]}  last {cm[-1]['payload'][:40]}")
        print(f"      sizes {collections.Counter(len(f['payload']) // 2 for f in cm)}  "
              f"resp status {collections.Counter(f['payload'][:2] for f in rs)}")
