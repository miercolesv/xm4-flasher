"""Tests for research/scripts/race_trace.py against a synthetic capture.

The RACE command IDs used here are arbitrary test values, not real ones.
"""
from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sony_mdr import COMMAND_1, Message, encode

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("race_trace", ROOT / "race_trace.py")
rt = importlib.util.module_from_spec(spec)
sys.modules["race_trace"] = rt
spec.loader.exec_module(rt)

T0 = 0x00E03AB44A676000  # some btsnoop timestamp


def race(rtype: int, rid: int, payload: bytes) -> bytes:
    return bytes((0x05, rtype)) + struct.pack("<HH", 2 + len(payload), rid) + payload


def acl(handle: int, l2cap: bytes, max_frag: int = 27) -> list[bytes]:
    """Split an L2CAP PDU into ACL fragments (start + continuations)."""
    out, first = [], True
    for i in range(0, len(l2cap), max_frag):
        frag = l2cap[i:i + max_frag]
        pb = 0b10 if first else 0b01
        out.append(struct.pack("<HH", handle | pb << 12, len(frag)) + frag)
        first = False
    return out


def att(op: int, handle: int, value: bytes, cid: int = 4) -> bytes:
    pdu = bytes((op,)) + struct.pack("<H", handle) + value
    return struct.pack("<HH", len(pdu), cid) + pdu


def btsnoop(records: list[tuple[int, bytes]], datalink: int = 1002) -> bytes:
    out = bytearray(b"btsnoop\x00" + struct.pack(">II", 1, datalink))
    for i, (flags, body) in enumerate(records):
        if datalink == 1002:
            body = b"\x02" + body
        out += struct.pack(">IIIIq", len(body), len(body), flags, 0, T0 + i * 1000) + body
    return bytes(out)


def build_capture(tmp_path, datalink=1002) -> Path:
    recs: list[tuple[int, bytes]] = []
    sent, recv = 0, 1
    # one query + reply
    recs += [(sent, f) for f in acl(0x40, att(0x52, 0x53, race(0x5A, 0x0A01, b"\x00")))]
    recs += [(recv, f) for f in acl(0x40, att(0x1B, 0x55, race(0x5B, 0x0A01, b"\x00\x00\x00\x51\x00")))]
    # five page writes with an increasing address at offset 1, fragmented over ACL
    for k in range(5):
        addr = 0x510000 + k * 0x100
        recs += [(sent, f) for f in acl(0x40, att(0x52, 0x53, race(0x5A, 0x0B02, b"\x00" + struct.pack("<I", addr) + bytes(64))))]
        recs += [(recv, f) for f in acl(0x40, att(0x1B, 0x55, race(0x5B, 0x0B02, b"\x00")))]
    # a Sony MDR frame on an RFCOMM-like dynamic channel
    sony = encode(Message(COMMAND_1, 0, bytes.fromhex("46 02")))
    recs += [(sent, f) for f in acl(0x41, struct.pack("<HH", len(sony), 0x0041) + sony)]
    path = tmp_path / "cap.btsnoop"
    path.write_bytes(btsnoop(recs, datalink))
    return path


ARGS = SimpleNamespace(write_handle=0x53, notify_handle=0x55)


def test_frames_and_collapse(tmp_path):
    a = rt.analyse(str(build_capture(tmp_path)), ARGS)
    frames = a["frames"]
    assert len(frames) == 12
    blocks = rt.collapse_pairs(frames)
    assert [(len(c), len(r)) for c, r in blocks] == [(1, 1), (5, 5)]
    cmds = blocks[1][0]
    assert "u32le@1: 0x510000..0x510400 step 0x100" in rt.counting_field([c.payload for c in cmds])


def test_sony_frame_found(tmp_path):
    a = rt.analyse(str(build_capture(tmp_path)), ARGS)
    assert any("46 02" in s for _, _, s in a["sony"])


def test_unencapsulated_datalink(tmp_path):
    a = rt.analyse(str(build_capture(tmp_path, datalink=1001)), ARGS)
    assert len(a["frames"]) == 12


def test_prepare_execute_write(tmp_path):
    frame = race(0x5A, 0x0C03, bytes(range(40)))
    recs = [(0, f) for f in acl(0x40, struct.pack("<HH", 5 + 20, 4) + b"\x16" + struct.pack("<HH", 0x53, 0) + frame[:20])]
    recs += [(0, f) for f in acl(0x40, struct.pack("<HH", 5 + len(frame) - 20, 4) + b"\x16" + struct.pack("<HH", 0x53, 20) + frame[20:])]
    recs += [(0, f) for f in acl(0x40, struct.pack("<HH", 2, 4) + b"\x18\x01")]
    path = tmp_path / "long.btsnoop"
    path.write_bytes(btsnoop(recs))
    a = rt.analyse(str(path), ARGS)
    assert len(a["frames"]) == 1 and a["frames"][0].payload == bytes(range(40))


def test_text_converted_capture_rejected(tmp_path):
    import pytest
    good = build_capture(tmp_path).read_bytes()
    damaged = good.decode("utf-8", errors="replace").encode("utf-8") + "�".encode() * 100
    path = tmp_path / "damaged.btsnoop"
    path.write_bytes(damaged)
    with pytest.raises(SystemExit, match="text conversion"):
        rt.analyse(str(path), ARGS)
