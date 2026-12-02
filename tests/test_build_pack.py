"""Tests for build_pack.py on synthetic packs (the real-pack check is in the README)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_pack as bp  # noqa: E402

MP3 = b"\xff\xfb\x90\x00" + bytes(200)


def synthetic_pack(version=8, base=0x380000, n=6) -> bytes:
    header = bytearray(b"\xff" * bp.HEADER)
    pos = 0x100
    for tag, val in [(0x11, bytes(10)), (0x13, b"verion_string\x00".ljust(28, b"\xff")),
                     (0x12, struct.pack("<IIII", 1, 0x1000, 0, 0x0C380000)),
                     (0x14, b"\x01\x00\x00\x00" + bytes(32))]:
        header[pos:pos + 4] = struct.pack("<HH", tag, len(val))
        header[pos + 4:pos + 4 + len(val)] = val
        pos += 4 + len(val)
    slots = [MP3[:4] + bytes([i]) * (50 + i) for i in range(n)]
    props = bytes([0x5D]) + struct.pack("<I", 0x10000)
    raw = bp.Image(version, base, slots).serialize()
    return bp.Pack(bytes(header), props, bp.Image(version, base, slots), raw).build({})


def test_roundtrip_and_replace():
    p = bp.Pack.load(synthetic_pack())
    assert len(p.image.slots) == 6 and p.image.version == 8
    out = p.build({2: MP3})
    q = bp.Pack.load(out)                          # hashes verified on load
    assert q.image.slots[2] == MP3
    assert q.image.slots[:2] == p.image.slots[:2] and q.image.slots[3:] == p.image.slots[3:]
    assert len(q.raw_image) == bp.IMAGE_SIZE


def test_damaged_pack_rejected():
    data = bytearray(synthetic_pack())
    data[-1] ^= 1
    with pytest.raises(bp.PackError, match="offset 0"):
        bp.Pack.load(bytes(data))


def test_english_base_refused():
    p = bp.Pack.load(synthetic_pack(version=1, base=0x80000))
    with pytest.raises(bp.PackError, match="English"):
        p.check_installable()


def test_unknown_slot_and_oversize():
    p = bp.Pack.load(synthetic_pack())
    with pytest.raises(bp.PackError):
        p.build({99: MP3})
    with pytest.raises(bp.PackError, match="too long"):
        p.build({0: MP3 * 6000})


def _write_map(tmp_path, slots, sound=MP3):
    (tmp_path / "sounds").mkdir(exist_ok=True)
    (tmp_path / "sounds" / "beep.mp3").write_bytes(sound)
    m = {"sounds": {"beep": "sounds/beep.mp3"}, "slots": {str(s): "beep" for s in slots}}
    path = tmp_path / "map.json"
    path.write_text(json.dumps(m))
    return path


def test_build_from_map(tmp_path):
    out = bp.build_from_map(synthetic_pack(), str(_write_map(tmp_path, [0, 4])))
    q = bp.Pack.load(out)
    assert q.image.slots[0] == MP3 and q.image.slots[4] == MP3


def test_map_rejects_non_mp3(tmp_path):
    with pytest.raises(bp.PackError, match="MP3"):
        bp.build_from_map(synthetic_pack(), str(_write_map(tmp_path, [0], sound=b"RIFF....WAVE")))


def test_export_then_build_reproduces(tmp_path):
    built = bp.build_from_map(synthetic_pack(), str(_write_map(tmp_path, [1, 3])))
    built_path = tmp_path / "built.bin"
    built_path.write_bytes(built)
    (tmp_path / "sounds" / "beep.mp3").unlink()
    bp.export_sounds(str(built_path), str(tmp_path / "map.json"))
    assert (tmp_path / "sounds" / "beep.mp3").read_bytes() == MP3
    assert bp.build_from_map(synthetic_pack(), str(tmp_path / "map.json")) == built


def test_repo_map_is_consistent():
    files = bp.load_map(str(ROOT / "chimes.json"))
    assert len(files) == 35 and set(files) <= set(range(54))
