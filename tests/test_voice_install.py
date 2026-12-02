"""Tests for research/scripts/xm4_voice_install.py against a simulated headset."""
from __future__ import annotations

import asyncio
import importlib.util
import random
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("xm4_voice_install", ROOT / "xm4_voice_install.py")
vi = importlib.util.module_from_spec(spec)
sys.modules["xm4_voice_install"] = vi
spec.loader.exec_module(vi)


def make_pack(n=0x3000 + 0x40, seed=1) -> bytes:
    rnd = random.Random(seed)
    b = bytearray(rnd.randbytes(n))
    b[0x200:0x1000] = b"\xff" * (0x1000 - 0x200)    # all-0xFF pages, like the real header
    return bytes(b)


# ---------------------------------------------------------------- plan

def test_crc_matches_bitwise_definition():
    # The table version must equal a plain bitwise CRC-8 (poly 0x31, init 0,
    # input not reflected, output bit-reversed). That definition was checked
    # against all 5,829 pages in three captures; the page data itself is Sony
    # audio, so it is not stored here.
    def bitwise(data):
        c = 0
        for b in data:
            c ^= b
            for _ in range(8):
                c = ((c << 1) ^ 0x31) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        return int(f"{c:08b}"[::-1], 2)
    rnd = random.Random(7)
    for _ in range(50):
        d = rnd.randbytes(256)
        assert vi.page_crc(d) == bitwise(d)
    assert vi.page_crc(b"\x00" * 256) == 0


def test_plan_skips_ff_pages_and_pads():
    pack = make_pack()
    p = vi.build_plan(pack)
    addrs = [a for a, _ in p.pages]
    assert 0x510200 not in addrs and 0x510100 in addrs
    assert p.erase_size == 0x4000
    last = p.pages[-1][1]
    assert last[-(256 - 0x40):] == b"\xff" * (256 - 0x40)


def test_refuses_big_pack_and_unknown_ids():
    with pytest.raises(vi.InstallError):
        vi.build_plan(b"\x00" * (vi.MAX_PACK + 1))
    vi.build_plan(b"\x00" * vi.MAX_PACK)            # stock-size packs are fine
    with pytest.raises(vi.InstallError):
        vi.race_frame(0x05, 0x5A, 0x0403, b"")      # not in the app's sequence


def test_partition_guard():
    p = vi.build_plan(make_pack())
    with pytest.raises(vi.InstallError):
        vi.check_plan(p, partition_len=0x1000)


# ---------------------------------------------------------------- simulated headset

class FakeChar:
    def __init__(self, uuid, handle, props):
        self.uuid, self.handle, self.properties, self.descriptors = uuid, handle, props, []


class FakeHeadset:
    """Answers like the captured headset and records flash writes."""

    def __init__(self, fail_page=None, bluez_handles=True, missed_blocks=()):
        off = 1 if bluez_handles else 0      # BlueZ numbers chars by declaration handle
        self.services = [
            SimpleNamespace(uuid="5b833e05-6bc7-4802-8e9a-723ceca4bd8f", characteristics=[
                FakeChar("other", 0x61, ["write", "notify"])]),
            SimpleNamespace(uuid="race-service", characteristics=[
                FakeChar("w", 0x53 - off, ["write-without-response", "write"]),
                FakeChar("n", 0x55 - off, ["notify"])])]
        self.mtu_size = 242
        self.stream = vi.RaceStream()
        self.cb = None
        self.flash = {}
        self.erased = None
        self.restarted = False
        self.fail_page = fail_page
        self.cmds = []
        self.missed = set(missed_blocks)   # blocks the bulk erase leaves unerased
        self.erased_blocks = set()
        self.block_erases = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def start_notify(self, char, cb):
        self.cb = cb

    def _reply(self, head, rtype, rid, payload):
        frame = bytes((head, rtype)) + struct.pack("<HH", 2 + len(payload), rid) + payload
        for i in range(0, len(frame), 20):    # deliver in odd chunks
            asyncio.get_running_loop().call_soon(self.cb, None, bytearray(frame[i:i + 20]))

    async def write_gatt_char(self, char, data, response=False):
        assert len(data) <= 239 and not response
        for m in self.stream.feed(bytes(data)):
            self.cmds.append(m.rid)
            p = m.payload
            if m.rid == 0x1C00 and p == b"\x01":   # second partition: 02, as in every capture
                self._reply(m.head, 0x5B, m.rid, bytes.fromhex("02010000a5662208b76c22"))
            elif m.rid == 0x1C00:
                self._reply(m.head, 0x5B, m.rid, bytes.fromhex("0000010000510000f05f00"))
            elif m.rid == 0x0433:
                self.erased = struct.unpack_from("<II", p, 2)
                base, size = self.erased
                nblk = size // 0x1000
                bitmap = bytearray(b"\xff" * ((nblk + 7) // 8))
                for i in range(nblk):
                    a = base + i * 0x1000
                    if a in self.missed:
                        bitmap[i // 8] &= ~(0x80 >> (i % 8))
                    else:
                        self.erased_blocks.add(a)
                self._reply(m.head, 0x5B, m.rid, b"\x00")
                self._reply(m.head, 0x5D, m.rid, b"\x00" + p[:2] + p[2:10]
                            + struct.pack("<H", len(bitmap)) + bytes(bitmap))
            elif m.rid == 0x0404:
                ln, a = struct.unpack_from("<II", p, 1)
                assert ln == 0x1000 and a % 0x1000 == 0
                self.block_erases.append(a)
                self.erased_blocks.add(a)
                self._reply(m.head, 0x5B, m.rid, b"\x00")
                self._reply(m.head, 0x5D, m.rid, b"\x00" + p)
            elif m.rid == 0x0402:
                addr = struct.unpack_from("<I", p, 3)[0]
                data_ = p[7:]
                assert vi.page_crc(data_) == p[2]
                block = addr - addr % 0x1000
                status = 1 if addr == self.fail_page or block not in self.erased_blocks else 0
                self.flash[addr] = data_
                self._reply(m.head, 0x5B, m.rid, bytes((status,)) + b"\x01\x01" + p[3:7])
            elif m.rid == 0x1C02:
                self.restarted = True
                self._reply(m.head, 0x5B, m.rid, b"\x00")
            else:
                self._reply(m.head, 0x5B, m.rid, b"\x00")
                if m.rid in (0x1C08, 0x1C1C, 0x0430, 0x1C01):
                    self._reply(m.head, 0x5D, m.rid, b"\x00")


def run(plan, hs, probe=False, list_gatt=False):
    args = SimpleNamespace(le_address="AA", debug=False, probe=probe, list_gatt=list_gatt)
    asyncio.run(vi.run_ble(args, plan, client_factory=lambda a: hs))


def test_full_install_writes_exact_image():
    pack = make_pack()
    hs = FakeHeadset()
    run(vi.build_plan(pack), hs)
    assert hs.erased == (0x510000, 0x4000)
    image = bytearray(b"\xff" * hs.erased[1])
    for a, d in hs.flash.items():
        image[a - 0x510000:a - 0x510000 + 256] = d
    assert bytes(image[:len(pack)]) == pack
    assert hs.restarted
    assert set(hs.cmds) <= vi.ALLOWED_IDS


def test_probe_changes_nothing():
    hs = FakeHeadset()
    run(None, hs, probe=True)
    assert hs.cmds == [0x1C00] and not hs.flash and hs.erased is None


def test_page_error_stops_before_restart():
    hs = FakeHeadset(fail_page=0x511000)
    with pytest.raises(vi.InstallError):
        run(vi.build_plan(make_pack()), hs)
    assert not hs.restarted


def test_value_handles_also_accepted():
    hs = FakeHeadset(bluez_handles=False)
    run(None, hs, probe=True)
    assert hs.cmds == [0x1C00]


def test_missing_chars_prints_table_and_stops(capsys):
    hs = FakeHeadset()
    hs.services = hs.services[:1]
    with pytest.raises(vi.InstallError):
        run(None, hs, probe=True)
    assert "5b833e05" in capsys.readouterr().out and hs.cmds == []


def test_list_gatt_sends_nothing(capsys):
    hs = FakeHeadset()
    run(None, hs, list_gatt=True)
    assert hs.cmds == [] and "race-service" in capsys.readouterr().out


def test_unexpected_status_still_stops():
    hs = FakeHeadset()
    orig = hs._reply
    def bad(head, rtype, rid, payload):
        if rid == 0x1C08 and rtype == 0x5B:
            payload = b"\x02"
        orig(head, rtype, rid, payload)
    hs._reply = bad
    with pytest.raises(vi.InstallError, match="start 1c08"):
        run(vi.build_plan(make_pack()), hs)
    assert hs.erased is None


def test_disconnect_error_after_restart_is_expected():
    class DropsLink(FakeHeadset):
        async def __aexit__(self, *a):
            raise EOFError("headset gone")
    hs = DropsLink()
    run(vi.build_plan(make_pack()), hs)          # must not raise
    assert hs.restarted


def test_disconnect_error_before_restart_still_raises():
    class DropsLink(FakeHeadset):
        async def __aexit__(self, *a):
            raise EOFError("headset gone")
    hs = DropsLink(fail_page=0x511000)
    with pytest.raises(vi.InstallError):
        run(vi.build_plan(make_pack()), hs)


def test_mdr_command_end_to_end(monkeypatch):
    """The installer's Sony-protocol call path, with a fake RFCOMM link."""
    sys.path.insert(0, str(ROOT))
    import sony_mdr as m
    sent = []

    class FakeLink:
        def __init__(self, address, channel):
            sent.append(("open", address, channel))

        def request(self, mtype, payload, reply):
            sent.append((mtype, payload.hex()))
            return m.Message(mtype, 0, b"\x01\x00\x70\x00" if payload == b"\x00\x00"
                             else b"\x45" + payload[1:])

        def close(self):
            sent.append("close")

    monkeypatch.setattr(m, "find_paired_xm4", lambda: "00:11:22:33:44:55")
    monkeypatch.setattr(m, "find_channel", lambda a: 9)
    real = m.send_command2
    monkeypatch.setattr(m, "send_command2", lambda *a, **k: real(*a, link_factory=FakeLink, **k))
    r = vi.mdr_command("44010200", 0x45)
    assert r == bytes.fromhex("45010200")
    assert sent[0] == ("open", "00:11:22:33:44:55", 9) and sent[-1] == "close"
    assert (m.COMMAND_2, "44010200") in sent


def test_missed_blocks_are_erased_again_before_writing():
    pack = make_pack()
    hs = FakeHeadset(missed_blocks={0x512000})
    run(vi.build_plan(pack), hs)
    assert hs.block_erases == [0x512000]
    order = hs.cmds
    assert order.index(0x0404) < order.index(0x0402)      # before any page write
    image = bytearray(b"\xff" * hs.erased[1])
    for a, d in hs.flash.items():
        image[a - 0x510000:a - 0x510000 + 256] = d
    assert bytes(image[:len(pack)]) == pack


def test_unerased_blocks_parser():
    # the French capture's erase reply: block 73 (0x559000) clear
    ind = bytes.fromhex("0001000000510000f00d001c00" + "ff" * 9 + "bf" + "ff" * 18)
    assert vi.unerased_blocks(ind, 0xDF000) == [0x559000]
    with pytest.raises(vi.InstallError):
        vi.unerased_blocks(ind, 0x48000)                  # reply for a different range


def test_block_erase_guard():
    with pytest.raises(vi.InstallError):
        vi.block_erase_step(0x500000, 0x48000)
    with pytest.raises(vi.InstallError):
        vi.block_erase_step(0x510800, 0x48000)            # not 4 KB aligned
