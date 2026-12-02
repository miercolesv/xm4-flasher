#!/usr/bin/env python3
"""Rebuild the exact voice pack an install wrote, from a Bluetooth capture.

Pages the app skipped are all 0xFF, so the rebuilt image is byte-exact.
Usage: python3 -I tools/rebuild_pack.py CAPTURE.btsnoop OUT.bin [--size N]
(--size trims the 0xFF padding of the last page to the original file length.)
"""
import argparse, os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import race_trace as rt

ap = argparse.ArgumentParser()
ap.add_argument("capture"); ap.add_argument("out"); ap.add_argument("--size", type=int)
a = ap.parse_args()
args = argparse.Namespace(write_handle=0x53, notify_handle=0x55)
frames = rt.analyse(a.capture, args)["frames"]
erase = [f for f in frames if f.direction == ">" and f.rid == 0x0433]
if not erase:
    sys.exit("no erase command (0x0433) in this capture")
base, size = struct.unpack_from("<II", erase[0].payload, 2)
pages = {struct.unpack_from("<I", f.payload, 3)[0]: f.payload[7:]
         for f in frames if f.direction == ">" and f.rid == 0x0402}
img = bytearray(b"\xff" * (max(pages) + 0x100 - base))
for addr, data in pages.items():
    img[addr - base:addr - base + 0x100] = data
if a.size:
    img = img[:a.size]
open(a.out, "wb").write(img)
print(f"erase 0x{base:x} +0x{size:x}; {len(pages)} pages; wrote {len(img):,} bytes to {a.out}")
