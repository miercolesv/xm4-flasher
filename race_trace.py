#!/usr/bin/env python3
"""Summarise what the Sony app sends to the WH-1000XM4 during a voice-pack install.

Reads a Bluetooth capture in BTSnoop format (PacketLogger "Export as BTSnoop",
Android btsnoop_hci.log, or BlueZ `btmon -w`), pulls out the Airoha RACE frames
carried over BLE GATT, and prints them as a compact timeline. Long runs of the
same command (the page writes) are collapsed into one line, with the field that
counts up (the flash address) reported as first..last.

Read-only: it never talks to a device. Its output is the reference for a
computer-side installer that sends only the commands the app itself sends.

Usage:
    python3 -I race_trace.py CAPTURE.btsnoop [--write-handle 0x53] [--notify-handle 0x55]
                             [--json frames.jsonl] [--all]
    python3 -I race_trace.py A.btsnoop --compare B.btsnoop

Command IDs are printed as numbers only. Nothing here assumes what an ID means.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field

# Sony MDR frame decoder (used for the language check, 0x46/0x47).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from sony_mdr import FrameDecoder as SonyDecoder
except Exception:  # pragma: no cover - script still works without it
    SonyDecoder = None

BTSNOOP_MAGIC = b"btsnoop\x00"
EPOCH_DELTA_US = 0x00DCDDB30F2F8000  # btsnoop epoch (year 0) -> Unix epoch

APP_TO_HP = ">"   # sent by the capturing host (phone or computer)
HP_TO_APP = "<"   # received from the headphones

RACE_TYPES = {0x5A: "cmd", 0x5B: "resp", 0x5C: "cmd-noresp", 0x5D: "ind"}


# ---------------------------------------------------------------- progress

def progress(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- btsnoop

@dataclass
class Packet:
    t: float          # seconds since first record
    direction: str    # APP_TO_HP / HP_TO_APP
    acl: bytes        # HCI ACL packet without H4 type byte


def read_btsnoop(path: str) -> list[Packet]:
    with open(path, "rb") as f:
        data = f.read()
    # A capture that went through a UTF-8 text conversion has every byte >= 0x80
    # replaced by EF BF BD (U+FFFD). Random binary has very few of those triplets.
    bad = data.count(b"\xef\xbf\xbd")
    if bad > max(50, len(data) // 1000):
        raise SystemExit(f"{path}: damaged by a text conversion ({bad:,} U+FFFD replacement "
                         "characters); bytes >= 0x80 are lost. Zip the original capture and send that.")
    if data[:8] != BTSNOOP_MAGIC:
        raise SystemExit(f"{path}: not a BTSnoop file (PacketLogger: File > Export > BTSnoop)")
    _version, datalink = struct.unpack(">II", data[8:16])
    if datalink not in (1001, 1002, 2001):
        raise SystemExit(f"{path}: unsupported datalink {datalink}")
    progress(f"[read] {path}: {len(data):,} bytes, datalink {datalink}")

    packets: list[Packet] = []
    off, n, t0 = 16, 0, None
    while off + 24 <= len(data):
        _orig, incl, flags, _drops, ts = struct.unpack(">IIIIq", data[off:off + 24])
        body = data[off + 24: off + 24 + incl]
        off += 24 + incl
        n += 1
        if n % 20000 == 0:
            progress(f"[read] {n:,} records...")
        t = (ts - EPOCH_DELTA_US) / 1e6
        if t0 is None:
            t0 = t

        if datalink == 1002:            # H4: first byte is the packet type
            if not body or body[0] != 0x02:
                continue
            acl, direction = body[1:], HP_TO_APP if flags & 1 else APP_TO_HP
        elif datalink == 1001:          # un-encapsulated HCI; bit 1 set = cmd/event
            if flags & 2:
                continue
            acl, direction = body, HP_TO_APP if flags & 1 else APP_TO_HP
        else:                           # 2001: Linux monitor, opcode in low 16 bits
            opcode = flags & 0xFFFF
            if opcode not in (2, 3):    # 2 = ACL TX, 3 = ACL RX
                continue
            acl, direction = body, APP_TO_HP if opcode == 2 else HP_TO_APP
        packets.append(Packet(t - t0, direction, acl))
    progress(f"[read] {n:,} records, {len(packets):,} ACL packets")
    return packets


# ---------------------------------------------------------------- L2CAP / ATT

@dataclass
class L2capPdu:
    t: float
    direction: str
    handle: int
    cid: int
    payload: bytes


def reassemble_l2cap(packets: list[Packet]) -> list[L2capPdu]:
    bufs: dict[tuple, tuple[float, bytearray]] = {}
    out: list[L2capPdu] = []
    for p in packets:
        if len(p.acl) < 4:
            continue
        hdr, length = struct.unpack("<HH", p.acl[:4])
        handle, pb = hdr & 0x0FFF, (hdr >> 12) & 0x3
        frag = p.acl[4:4 + length]
        key = (p.direction, handle)
        if pb in (0b00, 0b10):          # start of a new L2CAP PDU
            bufs[key] = (p.t, bytearray(frag))
        elif key in bufs:               # continuation
            bufs[key][1].extend(frag)
        else:
            continue
        t, buf = bufs[key]
        if len(buf) >= 4:
            l2len, cid = struct.unpack("<HH", buf[:4])
            if len(buf) >= 4 + l2len:
                out.append(L2capPdu(t, p.direction, handle, cid, bytes(buf[4:4 + l2len])))
                del bufs[key]
    return out


@dataclass
class AttValue:
    t: float
    direction: str
    kind: str        # "write" or "notify"
    handle: int
    value: bytes


def extract_att(pdus: list[L2capPdu]) -> list[AttValue]:
    out: list[AttValue] = []
    prepared: dict[tuple, list] = defaultdict(list)
    for p in pdus:
        if p.cid != 0x0004 or not p.payload:
            continue
        op, rest = p.payload[0], p.payload[1:]
        if op in (0x12, 0x52) and len(rest) >= 2:            # write request / command
            out.append(AttValue(p.t, p.direction, "write", rest[0] | rest[1] << 8, rest[2:]))
        elif op == 0xD2 and len(rest) >= 14:                 # signed write command
            out.append(AttValue(p.t, p.direction, "write", rest[0] | rest[1] << 8, rest[2:-12]))
        elif op in (0x1B, 0x1D) and len(rest) >= 2:          # notification / indication
            out.append(AttValue(p.t, p.direction, "notify", rest[0] | rest[1] << 8, rest[2:]))
        elif op == 0x16 and len(rest) >= 4:                  # prepare write
            h, o = struct.unpack("<HH", rest[:4])
            prepared[(p.direction, p.handle)].append((p.t, h, o, rest[4:]))
        elif op == 0x18:                                     # execute write
            parts = prepared.pop((p.direction, p.handle), [])
            if rest[:1] == b"\x01" and parts:
                h = parts[0][1]
                val = bytearray()
                for _t, _h, o, v in sorted(parts, key=lambda x: x[2]):
                    val[o:o + len(v)] = v
                out.append(AttValue(parts[0][0], p.direction, "write", h, bytes(val)))
    return out


# ---------------------------------------------------------------- RACE

@dataclass
class RaceFrame:
    t: float
    direction: str
    head: int
    rtype: int
    rid: int
    payload: bytes
    raw: bytes = field(repr=False, default=b"")

    @property
    def tname(self) -> str:
        return RACE_TYPES.get(self.rtype, f"0x{self.rtype:02x}")


def parse_race(values: list[AttValue], write_handle: int, notify_handle: int) -> tuple[list[RaceFrame], int]:
    frames: list[RaceFrame] = []
    bufs: dict[str, bytearray] = {APP_TO_HP: bytearray(), HP_TO_APP: bytearray()}
    junk = 0
    for v in values:
        if not ((v.kind == "write" and v.handle == write_handle) or
                (v.kind == "notify" and v.handle == notify_handle)):
            continue
        buf = bufs[v.direction]
        buf.extend(v.value)
        while len(buf) >= 6:
            if buf[1] not in RACE_TYPES:
                del buf[0]                   # resync on garbage
                junk += 1
                continue
            length = buf[2] | buf[3] << 8     # covers id (2) + payload
            if length < 2:
                del buf[0]
                junk += 1
                continue
            if len(buf) < 4 + length:
                break
            raw = bytes(buf[:4 + length])
            del buf[:4 + length]
            frames.append(RaceFrame(v.t, v.direction, raw[0], raw[1],
                                    raw[4] | raw[5] << 8, raw[6:], raw))
    return frames, junk


def counting_field(payloads: list[bytes]) -> str:
    """Find a little-endian uint32 that strictly increases across a run (the address)."""
    if len(payloads) < 3:
        return ""
    # Neighbouring offsets of the real field also count up (shifted by a byte), so
    # every candidate is listed; the known address range tells which one is real.
    width = min(len(p) for p in payloads)
    found = []
    for off in range(0, min(width - 3, 16)):
        vals = [struct.unpack_from("<I", p, off)[0] for p in payloads]
        if all(b > a for a, b in zip(vals, vals[1:])):
            step = Counter(b - a for a, b in zip(vals, vals[1:])).most_common(1)[0][0]
            found.append(f"u32le@{off}: 0x{vals[0]:x}..0x{vals[-1]:x} step 0x{step:x}")
    return "; ".join(found)


def pair_key(f: RaceFrame) -> tuple:
    return (f.direction, f.rtype, f.rid)


def collapse_pairs(frames: list[RaceFrame]) -> list[tuple[list[RaceFrame], list[RaceFrame]]]:
    """Group into (commands, responses) blocks where a cmd/resp pattern repeats."""
    blocks: list[tuple[list[RaceFrame], list[RaceFrame]]] = []
    i = 0
    while i < len(frames):
        a = frames[i]
        b = frames[i + 1] if i + 1 < len(frames) else None
        if b and a.direction == APP_TO_HP and b.direction == HP_TO_APP and b.rid == a.rid:
            ka, kb = pair_key(a), pair_key(b)
            if blocks and blocks[-1][1] and pair_key(blocks[-1][0][0]) == ka and pair_key(blocks[-1][1][0]) == kb:
                blocks[-1][0].append(a)
                blocks[-1][1].append(b)
            else:
                blocks.append(([a], [b]))
            i += 2
        else:
            if blocks and not blocks[-1][1] and pair_key(blocks[-1][0][0]) == pair_key(a):
                blocks[-1][0].append(a)
            else:
                blocks.append(([a], []))
            i += 1
    return blocks


def short(b: bytes, n: int = 24) -> str:
    return b[:n].hex(" ") + (" …" if len(b) > n else "")


def describe(frame_list: list[RaceFrame]) -> str:
    f = frame_list[0]
    sizes = Counter(len(x.payload) for x in frame_list)
    size = (f"{len(f.payload)} B" if len(sizes) == 1
            else f"{min(sizes)}–{max(sizes)} B")
    return f"{f.direction} {f.tname:<10} id 0x{f.rid:04x} head 0x{f.head:02x}  payload {size}"


def print_timeline(frames: list[RaceFrame], show_all: bool) -> list[str]:
    lines: list[str] = []
    for cmds, resps in collapse_pairs(frames):
        n = len(cmds)
        t = f"{cmds[0].t:8.2f}s" + (f"–{cmds[-1].t:.2f}s" if n > 1 else "")
        count = f"x{n:<5}" if n > 1 else "      "
        line = f"{t:<20} {count} {describe(cmds)}"
        if n > 1:
            cf = counting_field([c.payload for c in cmds])
            if cf:
                line += f"  [{cf}]"
        lines.append(line)
        if n == 1 or show_all:
            for c in cmds:
                lines.append(f"{'':28}{short(c.payload, 32)}")
        else:
            lines.append(f"{'':28}first: {short(cmds[0].payload)}")
            lines.append(f"{'':28}last:  {short(cmds[-1].payload)}")
        if resps:
            st = Counter(r.payload[:1].hex() or "-" for r in resps)
            stat = ", ".join(f"{k}×{v}" for k, v in st.most_common())
            lines.append(f"{'':22}{describe(resps)}  first byte: {stat}")
            if len(resps) == 1:
                lines.append(f"{'':28}{short(resps[0].payload, 32)}")
    for l in lines:
        print(l)
    return lines


# ---------------------------------------------------------------- Sony MDR (RFCOMM)

def sony_frames(pdus: list[L2capPdu]) -> list[tuple[float, str, str]]:
    """Heuristic: look for checksum-valid Sony frames in non-ATT L2CAP channels."""
    if SonyDecoder is None:
        return []
    decoders: dict[tuple, SonyDecoder] = {}
    out = []
    for p in pdus:
        if p.cid < 0x0040:
            continue
        dec = decoders.setdefault((p.direction, p.handle, p.cid), SonyDecoder())
        for m in dec.feed(p.payload):
            if m.payload:
                kind = {0x01: "ACK", 0x0C: "COMMAND_1", 0x0E: "COMMAND_2"}.get(m.type, hex(m.type))
                out.append((p.t, p.direction, f"{kind} seq {m.seq}: {m.payload.hex(' ')}"))
    return out


# ---------------------------------------------------------------- main

def analyse(path: str, args) -> dict:
    packets = read_btsnoop(path)
    pdus = reassemble_l2cap(packets)
    values = extract_att(pdus)
    handles = Counter((v.kind, v.handle) for v in values)
    progress(f"[att] {len(values):,} ATT values; busiest handles: " +
             ", ".join(f"{k} 0x{h:04x}×{c}" for (k, h), c in handles.most_common(6)))
    frames, junk = parse_race(values, args.write_handle, args.notify_handle)
    progress(f"[race] {len(frames):,} RACE frames on write 0x{args.write_handle:04x} / "
             f"notify 0x{args.notify_handle:04x}" + (f", {junk} unparsed bytes skipped" if junk else ""))
    if not frames:
        progress("[race] none found: check the handles above and pass --write-handle/--notify-handle")
    return {"frames": frames, "sony": sony_frames(pdus)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("--compare", metavar="CAPTURE2", help="second capture: print both timelines' command sequences side by side")
    ap.add_argument("--write-handle", type=lambda s: int(s, 0), default=0x0053)
    ap.add_argument("--notify-handle", type=lambda s: int(s, 0), default=0x0055)
    ap.add_argument("--json", metavar="FILE", help="write every RACE frame as JSON lines")
    ap.add_argument("--all", action="store_true", help="print every frame of collapsed runs")
    args = ap.parse_args()

    a = analyse(args.capture, args)
    print(f"\n=== RACE timeline: {os.path.basename(args.capture)} ===")
    print_timeline(a["frames"], args.all)

    ids = Counter((f.direction, f.tname, f.rid) for f in a["frames"])
    print("\n=== Command IDs ===")
    for (d, tn, rid), c in sorted(ids.items(), key=lambda x: (x[0][2], x[0][0])):
        print(f"  {d} {tn:<10} 0x{rid:04x}  ×{c}")

    if a["sony"]:
        print("\n=== Sony MDR frames (RFCOMM, heuristic; 0x46/0x47 = language query/reply) ===")
        for t, d, s in a["sony"]:
            print(f"  {t:8.2f}s {d} {s}")

    if args.json:
        with open(args.json, "w") as f:
            for fr in a["frames"]:
                f.write(json.dumps({"t": round(fr.t, 4), "dir": fr.direction, "type": fr.tname,
                                    "id": fr.rid, "head": fr.head, "payload": fr.payload.hex()}) + "\n")
        progress(f"[json] {len(a['frames']):,} frames -> {args.json}")

    if args.compare:
        b = analyse(args.compare, args)
        sa = [f"{c[0].direction} {c[0].tname} 0x{c[0].rid:04x} x{len(c)}" for c, _ in collapse_pairs(a["frames"])]
        sb = [f"{c[0].direction} {c[0].tname} 0x{c[0].rid:04x} x{len(c)}" for c, _ in collapse_pairs(b["frames"])]
        print(f"\n=== Compare: {os.path.basename(args.capture)}  |  {os.path.basename(args.compare)} ===")
        for i in range(max(len(sa), len(sb))):
            l = sa[i] if i < len(sa) else ""
            r = sb[i] if i < len(sb) else ""
            mark = " " if l.rsplit(" x", 1)[0] == r.rsplit(" x", 1)[0] else "*"
            print(f"{mark} {l:<40} | {r}")
        print("(* = different command at this step)")


if __name__ == "__main__":
    main()
