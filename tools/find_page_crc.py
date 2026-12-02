#!/usr/bin/env python3
"""Search for the page check byte formula in a capture's 0x0402 page writes.

For fixed-length messages any CRC init/xorout reduces to a constant XOR, so this
only tries polynomial x input/output reflection x message range. It found
CRC-8 poly 0x31 over the 256 data bytes, output bit-reversed, constant 0.
Usage: python3 -I tools/find_page_crc.py frames.jsonl
"""
import json, sys

w = [bytes.fromhex(f["payload"]) for f in map(json.loads, open(sys.argv[1]))
     if f["dir"] == ">" and f["id"] == 0x0402]
rev = [int(f"{i:08b}"[::-1], 2) for i in range(256)]
ranges = {"data": lambda p: p[7:], "addr+data": lambda p: p[3:],
          "hdr+addr+data": lambda p: p[:2] + p[3:], "data+addr": lambda p: p[7:] + p[3:7]}
sample = w[:10]
for poly in range(1, 256):
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        t.append(c)
    for name, fn in ranges.items():
        for refin in (0, 1):
            for refout in (0, 1):
                ks = set()
                for p in sample:
                    c = 0
                    for b in fn(p):
                        c = t[c ^ (rev[b] if refin else b)]
                    ks.add((rev[c] if refout else c) ^ p[2])
                    if len(ks) > 1:
                        break
                if len(ks) == 1:
                    k = ks.pop()
                    ok = 0
                    for p in w:
                        c = 0
                        for b in fn(p):
                            c = t[c ^ (rev[b] if refin else b)]
                        ok += ((rev[c] if refout else c) ^ k) == p[2]
                    print(f"poly 0x{poly:02x} {name} refin={refin} refout={refout} xor 0x{k:02x}: {ok}/{len(w)} pages")
