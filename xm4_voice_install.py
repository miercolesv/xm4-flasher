#!/usr/bin/env python3
"""Install a voice-guidance pack on a WH-1000XM4 from a computer, the way the Sony app does.

The command sequence is copied from a Bluetooth capture of the Sony app (iOS, app
on firmware 2.5.0) installing a voice pack that then worked. Nothing else is sent:

  * Only the RACE command IDs seen in that capture are allowed (ALLOWED_IDS);
    there are no flash reads, RAM access or other debug commands.
  * Erase and page writes are refused outside the voice partition the headset
    reports (0x510000), and packs larger than the largest one seen installing
    with this exact sequence (0x49000 bytes) are refused.
  * Each 256-byte page carries the same CRC-8 the app sends; pages that are all
    0xFF are skipped, as the app does (erased flash is already 0xFF).

Like the app, it talks to the headset over Bluetooth LE, writing RACE commands
to the characteristic with value handle 0x53 and reading answers from 0x55. The
app does not pair or encrypt that link, and neither does this script.

Steps (all optional ones are off unless asked):
    --dry-run           build the command plan from the pack, print it, no Bluetooth
    --scan              list nearby WH-1000XM4 LE advertisements
    --list-gatt         connect and print the GATT table only
    --probe             connect and ask for the voice partition info only (read-only)
    (default)           full install

Typical use on Linux (BlueZ):
    python3 -I xm4_voice_install.py patched.bin --dry-run
    python3 -I xm4_voice_install.py --scan
    python3 -I xm4_voice_install.py patched.bin --le-address XX:XX:XX:XX:XX:XX --probe
    python3 -I xm4_voice_install.py patched.bin --le-address XX:XX:XX:XX:XX:XX

Needs: pip install bleak. The Sony-protocol step (sony_mdr.py) uses RFCOMM sockets,
Linux only; on macOS add --no-mdr.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import struct
import sys
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------- constants (from the capture)

WRITE_VALUE_HANDLE = 0x53     # app writes RACE commands here (write without response)
NOTIFY_VALUE_HANDLE = 0x55    # headset answers here (notifications)

VOICE_BASE = 0x510000          # voice partition start, as reported by the headset
PAGE = 0x100
ERASE_UNIT = 0x1000
MAX_PACK = 0xDF000             # largest pack seen installing with this sequence (stock French)
APP_CHUNK = 239                # app's ATT write size (MTU 242 - 3)
PAGES_IN_FLIGHT = 3            # app sends 3 page frames, then waits for 3 answers

HEAD_INIT, HEAD_FOTA = 0x05, 0x15
T_CMD, T_RESP, T_CMD_NORESP, T_IND = 0x5A, 0x5B, 0x5C, 0x5D

# Every RACE command ID the app sent during the working install. Nothing else is sent.
ALLOWED_IDS = {0x0A00, 0x020D, 0x1C00, 0x1C04, 0x1C08, 0x1C1C, 0x0433, 0x0404,
               0x1C0A, 0x0430, 0x1C06, 0x0402, 0x1C01, 0x1C02}


class InstallError(Exception):
    pass


# ---------------------------------------------------------------- RACE framing

def race_frame(head: int, rtype: int, rid: int, payload: bytes = b"") -> bytes:
    if rid not in ALLOWED_IDS:
        raise InstallError(f"refusing RACE id 0x{rid:04x}: not in the app's install sequence")
    return bytes((head, rtype)) + struct.pack("<HH", 2 + len(payload), rid) + payload


@dataclass
class RaceMsg:
    head: int
    rtype: int
    rid: int
    payload: bytes


class RaceStream:
    """Reassembles RACE frames from notification chunks."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[RaceMsg]:
        self.buf += data
        out = []
        while len(self.buf) >= 6:
            if self.buf[1] not in (T_RESP, T_IND, T_CMD, T_CMD_NORESP):
                del self.buf[0]
                continue
            length = self.buf[2] | self.buf[3] << 8
            if len(self.buf) < 4 + length:
                break
            f = bytes(self.buf[:4 + length])
            del self.buf[:4 + length]
            out.append(RaceMsg(f[0], f[1], f[4] | f[5] << 8, f[6:]))
        return out


# ---------------------------------------------------------------- page CRC

def _crc8_table(poly: int = 0x31) -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        t.append(c)
    return t


_CRC = _crc8_table()
_REV = [int(f"{i:08b}"[::-1], 2) for i in range(256)]


def page_crc(data: bytes) -> int:
    """CRC-8 (poly 0x31, init 0, output bit-reversed): matches all 5,829 pages captured."""
    c = 0
    for b in data:
        c = _CRC[c ^ b]
    return _REV[c]


# ---------------------------------------------------------------- the plan

@dataclass
class Step:
    name: str
    frame: bytes
    rid: int
    expect_ind: bool = False
    wait_resp: bool = True
    ok_status: frozenset = frozenset({0})   # first answer byte(s) the app got in the captures
    then_block_erases: bool = False         # after this step, re-erase blocks the bulk erase missed


@dataclass
class Plan:
    pack_len: int
    erase_size: int
    pages: list[tuple[int, bytes]] = field(default_factory=list)   # (address, frame)
    before: list[Step] = field(default_factory=list)
    after: list[Step] = field(default_factory=list)


def build_plan(pack: bytes) -> Plan:
    if not pack:
        raise InstallError("empty pack")
    if len(pack) > MAX_PACK:
        raise InstallError(f"pack is {len(pack):,} bytes; only packs up to {MAX_PACK:,} bytes "
                           "have been seen installing with this sequence")
    erase = -(-len(pack) // ERASE_UNIT) * ERASE_UNIT

    def cmd(name, rid, payload=b"", ind=False, head=HEAD_FOTA, rtype=T_CMD, wait=True, ok=(0,)):
        return Step(name, race_frame(head, rtype, rid, payload), rid, ind, wait, frozenset(ok))

    p = Plan(len(pack), erase)
    p.before = [
        cmd("hello", 0x0A00, bytes.fromhex("0210e803"), head=HEAD_INIT),
        cmd("query 020d", 0x020D, b"\x00", head=HEAD_INIT),
        cmd("partition info", 0x1C00, b"\x00", head=HEAD_INIT),
        cmd("partition info 2", 0x1C00, b"\x01", head=HEAD_INIT, ok=(0, 2)),
        cmd("query 1c04", 0x1C04, b"", head=HEAD_INIT),
        cmd("start 1c08", 0x1C08, b"\x01\x00", ind=True),
        cmd("start 1c1c", 0x1C1C, b"\x01\x00", ind=True),
        cmd("query 020d", 0x020D, b"\x00"),
        cmd("partition info", 0x1C00, b"\x00"),
        cmd("partition info 2", 0x1C00, b"\x01", ok=(0, 2)),
        cmd(f"erase 0x{VOICE_BASE:x} +0x{erase:x}", 0x0433,
            b"\x01\x00" + struct.pack("<II", VOICE_BASE, erase), ind=True),
        cmd("step 1c0a", 0x1C0A),
        cmd("step 0430", 0x0430, b"\x01\x00\x00", ind=True),
        Step("state 00", race_frame(HEAD_FOTA, T_CMD, 0x1C06, b"\x00\x02"), 0x1C06,
             then_block_erases=True),
        cmd("state 01", 0x1C06, b"\x01\x02"),
        cmd("state 10", 0x1C06, b"\x10\x02"),
    ]
    for off in range(0, len(pack), PAGE):
        data = pack[off:off + PAGE].ljust(PAGE, b"\xff")
        if data == b"\xff" * PAGE:
            continue
        addr = VOICE_BASE + off
        p.pages.append((addr, race_frame(HEAD_FOTA, T_CMD, 0x0402,
                                         b"\x01\x01" + bytes((page_crc(data),)) + struct.pack("<I", addr) + data)))
    p.after = [
        cmd("finish 1c01", 0x1C01, b"\x01\x00\x01", ind=True),
        cmd("state 11", 0x1C06, b"\x11\x02"),
        cmd("apply + restart", 0x1C02, b"", rtype=T_CMD_NORESP, wait=False),
    ]
    check_plan(p)
    return p


def check_plan(p: Plan, partition_len: int | None = None) -> None:
    """Address guard: nothing outside [VOICE_BASE, VOICE_BASE + erase)."""
    end = VOICE_BASE + p.erase_size
    if partition_len is not None and p.erase_size > partition_len:
        raise InstallError(f"erase size 0x{p.erase_size:x} exceeds partition 0x{partition_len:x}")
    for addr, f in p.pages:
        if not (VOICE_BASE <= addr and addr + PAGE <= end):
            raise InstallError(f"page 0x{addr:x} outside 0x{VOICE_BASE:x}..0x{end:x}")
        if struct.unpack_from("<I", f, 9)[0] != addr:
            raise InstallError("page frame address mismatch")


def unerased_blocks(ind: bytes, erase_size: int) -> list[int]:
    """Blocks the bulk erase (0x0433) reports as not erased.

    Its indication is: status, 01 00, addr u32, size u32, bitmap length u16, then
    one bit per 4 KB block, most significant bit first; a clear bit means the
    block was not erased. In the French capture block 73 was clear and the app
    erased exactly 0x559000 with 0x0404 before writing.
    """
    if len(ind) < 13:
        raise InstallError(f"erase reply too short: {ind.hex(' ')}")
    addr, size = struct.unpack_from("<II", ind, 3)
    if (addr, size) != (VOICE_BASE, erase_size):
        raise InstallError(f"erase reply is for 0x{addr:x}+0x{size:x}, not 0x{VOICE_BASE:x}+0x{erase_size:x}")
    nblk = erase_size // ERASE_UNIT
    (blen,) = struct.unpack_from("<H", ind, 11)
    bitmap = ind[13:13 + blen]
    if len(bitmap) * 8 < nblk:
        raise InstallError(f"erase bitmap covers {len(bitmap) * 8} blocks, need {nblk}")
    return [VOICE_BASE + i * ERASE_UNIT for i in range(nblk) if not (bitmap[i // 8] >> (7 - i % 8)) & 1]


def block_erase_step(addr: int, erase_size: int) -> Step:
    if addr % ERASE_UNIT or not (VOICE_BASE <= addr < VOICE_BASE + erase_size):
        raise InstallError(f"refusing block erase at 0x{addr:x}: outside the voice range")
    return Step(f"erase block 0x{addr:x}",
                race_frame(HEAD_FOTA, T_CMD, 0x0404, b"\x01" + struct.pack("<II", ERASE_UNIT, addr)),
                0x0404, expect_ind=True)


def print_plan(p: Plan, pack: bytes) -> None:
    print(f"pack: {len(pack):,} bytes, sha256 {hashlib.sha256(pack).hexdigest()}")
    print(f"erase: 0x{VOICE_BASE:x} + 0x{p.erase_size:x}; pages to write: {len(p.pages)} "
          f"(skipping {-(-len(pack) // PAGE) - len(p.pages)} all-0xFF pages)")
    for s in p.before:
        print(f"  before  {s.name:<28} {s.frame.hex(' ')}")
    print(f"  pages   0x{p.pages[0][0]:x} .. 0x{p.pages[-1][0]:x}, {PAGES_IN_FLIGHT} in flight, "
          f"first frame {p.pages[0][1][:16].hex(' ')} …")
    for s in p.after:
        print(f"  after   {s.name:<28} {s.frame.hex(' ')}")


# ---------------------------------------------------------------- BLE side

def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class RaceLink:
    def __init__(self, client, write_char, notify_char, chunk: int, debug: bool) -> None:
        self.client, self.wc, self.nc = client, write_char, notify_char
        self.chunk, self.debug = chunk, debug
        self.stream = RaceStream()
        self.inbox: list[RaceMsg] = []
        self.event = asyncio.Event()

    def _on_notify(self, _char, data: bytearray) -> None:
        for m in self.stream.feed(bytes(data)):
            if self.debug:
                log(f"  < 0x{m.head:02x} 0x{m.rtype:02x} id 0x{m.rid:04x} {m.payload[:24].hex(' ')}")
            self.inbox.append(m)
        self.event.set()

    async def start(self) -> None:
        await self.client.start_notify(self.nc, self._on_notify)

    async def send_bytes(self, data: bytes) -> None:
        for i in range(0, len(data), self.chunk):
            await self.client.write_gatt_char(self.wc, data[i:i + self.chunk], response=False)

    async def wait_for(self, rid: int, rtype: int, timeout: float, match=None) -> RaceMsg:
        deadline = time.monotonic() + timeout
        while True:
            for m in self.inbox:
                if m.rid == rid and m.rtype == rtype and (match is None or match(m)):
                    self.inbox.remove(m)
                    return m
            left = deadline - time.monotonic()
            if left <= 0:
                kind = "indication" if rtype == T_IND else "response"
                raise InstallError(f"no {kind} to 0x{rid:04x} within {timeout:.0f}s")
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), left)
            except asyncio.TimeoutError:
                pass

    async def step(self, s: Step, timeout: float = 10.0) -> RaceMsg | None:
        if self.debug:
            log(f"  > {s.frame.hex(' ')}")
        await self.send_bytes(s.frame)
        if not s.wait_resp:
            return None
        r = await self.wait_for(s.rid, T_RESP, timeout)
        if not r.payload or r.payload[0] not in s.ok_status:
            raise InstallError(f"{s.name}: headset answered status {r.payload[:1].hex() or '-'} "
                               f"(the app got {', '.join(f'{x:02x}' for x in sorted(s.ok_status))})")
        if s.expect_ind:
            i = await self.wait_for(s.rid, T_IND, timeout)
            if not i.payload or i.payload[0] != 0:
                raise InstallError(f"{s.name}: headset reported status {i.payload[:1].hex() or '-'}")
            return i
        return r


def parse_partition(r: RaceMsg) -> tuple[int, int]:
    """1c00 answer: status, ?, ?, addr u32, length u32 (e.g. 00 00 01 | 00 00 51 00 | 00 f0 5f 00)."""
    if len(r.payload) < 11:
        raise InstallError(f"unexpected partition answer {r.payload.hex(' ')}")
    return struct.unpack_from("<II", r.payload, 3)


def print_gatt(client) -> None:
    for svc in client.services:
        print(f"  service {svc.uuid}")
        for c in svc.characteristics:
            print(f"    char 0x{c.handle:04x} {c.uuid}  {','.join(c.properties)}")
            for d in c.descriptors:
                print(f"      desc 0x{d.handle:04x} {d.uuid}")


async def find_chars(client):
    """Find the app's write (value handle 0x53) and notify (0x55) characteristics.

    The capture only shows handles: the iPhone had the GATT table cached, so the
    service UUID never went over the air. BlueZ numbers characteristics by their
    declaration handle (value handle - 1), CoreBluetooth by value handle, so both
    are accepted.
    """
    w = n = None
    for svc in client.services:
        for c in svc.characteristics:
            if c.handle in (WRITE_VALUE_HANDLE, WRITE_VALUE_HANDLE - 1) and "write-without-response" in c.properties:
                w = (svc, c)
            if c.handle in (NOTIFY_VALUE_HANDLE, NOTIFY_VALUE_HANDLE - 1) and "notify" in c.properties:
                n = (svc, c)
    if not (w and n):
        print_gatt(client)
        raise InstallError("could not find the app's write (0x53) / notify (0x55) characteristics; "
                           "the GATT table is printed above, send it to me")
    if w[0] is not n[0]:
        raise InstallError(f"write and notify characteristics are in different services "
                           f"({w[0].uuid} / {n[0].uuid}); stopping")
    log(f"service {w[0].uuid}")
    log(f"  write  0x{w[1].handle:04x} {w[1].uuid}")
    log(f"  notify 0x{n[1].handle:04x} {n[1].uuid}")
    return w[1], n[1]


async def scan() -> None:
    from bleak import BleakScanner
    log("scanning 10 s for WH-1000XM4 LE advertisements...")
    found = await BleakScanner.discover(timeout=10.0, return_adv=True)
    hits = 0
    for addr, (dev, adv) in found.items():
        uuids = [u.lower() for u in adv.service_uuids]
        name = adv.local_name or dev.name or ""
        if "1000XM4" in name:
            hits += 1
            print(f"  {addr}  rssi {adv.rssi}  {name or '(no name)'}  services {', '.join(uuids) or '-'}")
    if not hits:
        log("none found. Open the headphones' Bluetooth (power on, not just in the case) and retry.")


async def mtu_chunk(client) -> int:
    backend = getattr(client, "_backend", None)
    if backend is not None and hasattr(backend, "_acquire_mtu"):
        try:
            await backend._acquire_mtu()
        except Exception as e:  # pragma: no cover - depends on BlueZ version
            log(f"could not read MTU ({e}); using 20-byte writes")
    return max(20, min(client.mtu_size - 3, APP_CHUNK))


async def run_ble(args, plan: Plan | None, client_factory=None) -> None:
    if client_factory is None:
        from bleak import BleakClient
        client_factory = lambda addr: BleakClient(addr, timeout=20.0)

    log(f"connecting to {args.le_address} over LE...")
    state = {"restart_sent": False}
    try:
        await _session(args, plan, client_factory, state)
    except Exception as e:
        if isinstance(e.__context__, InstallError) and not isinstance(e, InstallError):
            raise e.__context__ from None    # keep the real reason, not the disconnect error
        if not state["restart_sent"] or isinstance(e, InstallError):
            raise
        # The headset drops the link as it restarts, so disconnecting can fail.
        log(f"link closed by the headset while restarting ({type(e).__name__}); this is expected")


async def _session(args, plan, client_factory, state) -> None:
    async with client_factory(args.le_address) as client:
        chunk = await mtu_chunk(client)
        log(f"connected; MTU {client.mtu_size}, write size {chunk} bytes (app uses {APP_CHUNK})")
        if args.list_gatt:
            print_gatt(client)
            return
        w, n = await find_chars(client)
        link = RaceLink(client, w, n, chunk, args.debug)
        await link.start()

        if args.probe:
            r = await link.step(Step("partition info", race_frame(HEAD_INIT, T_CMD, 0x1C00, b"\x00"), 0x1C00))
            addr, length = parse_partition(r)
            log(f"voice partition 0x{addr:x}, length 0x{length:x} ({length:,} bytes)")
            log("probe OK: the update channel answers. Nothing was changed.")
            return

        assert plan is not None
        t0 = time.monotonic()
        missed: list[int] = []
        for s in plan.before:
            log(f"{s.name}...")
            r = await link.step(s)
            if s.rid == 0x0433:
                missed = unerased_blocks(r.payload, plan.erase_size)
                log(f"  bulk erase done; {len(missed)} block(s) to erase again"
                    + (f": {', '.join(hex(a) for a in missed)}" if missed else ""))
            if s.then_block_erases:
                for addr in missed:
                    b = block_erase_step(addr, plan.erase_size)
                    log(f"{b.name}...")
                    await link.step(b)
            if s.rid == 0x1C00 and s.frame[6:7] == b"\x00":
                addr, length = parse_partition(r)
                if addr != VOICE_BASE:
                    raise InstallError(f"partition starts at 0x{addr:x}, expected 0x{VOICE_BASE:x}; stopping")
                check_plan(plan, length)
                log(f"  voice partition 0x{addr:x} +0x{length:x}: pack fits")

        total = len(plan.pages)
        done, sent_bytes = 0, 0
        log(f"writing {total} pages...")
        for i in range(0, total, PAGES_IN_FLIGHT):
            batch = plan.pages[i:i + PAGES_IN_FLIGHT]
            await link.send_bytes(b"".join(f for _, f in batch))
            for addr, _ in batch:
                want = struct.pack("<I", addr)
                r = await link.wait_for(0x0402, T_RESP, 10.0, match=lambda m, w=want: m.payload[3:7] == w)
                if r.payload[0] != 0:
                    raise InstallError(f"page 0x{addr:x}: status {r.payload[0]:02x}; stopping "
                                       "(running the install again starts with a fresh erase)")
            done += len(batch)
            sent_bytes += PAGE * len(batch)
            el = time.monotonic() - t0
            rate = sent_bytes / max(el, 0.001)
            eta = (total - done) * PAGE / max(rate, 1)
            print(f"\r  {done}/{total} pages ({100 * done / total:5.1f}%)  at 0x{batch[-1][0]:x}  "
                  f"{rate / 1024:5.2f} KB/s  ETA {eta:4.0f}s ", end="", flush=True)
        print()

        for s in plan.after:
            log(f"{s.name}...")
            if s.rid == 0x1C02:
                state["restart_sent"] = True
            await link.step(s, timeout=20.0)
        log(f"transfer done in {time.monotonic() - t0:.0f}s; the headphones restart to apply the pack")


# ---------------------------------------------------------------- Sony protocol (RFCOMM) step

def mdr_command(payload_hex: str, reply: int, channel: int | None = None,
                address: str | None = None) -> bytes:
    """Send one Sony-protocol COMMAND_2 message over RFCOMM (Linux); returns the reply payload."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import sony_mdr
    try:
        return sony_mdr.send_command2(bytes.fromhex(payload_hex), reply, address=address,
                                      channel=channel, log=log)
    except sony_mdr.MdrError as e:
        raise InstallError(f"Sony-protocol step: {e} (or use --no-mdr)") from e


# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pack", nargs="?", help="voice pack to install (e.g. patched.bin)")
    ap.add_argument("--build", nargs=2, metavar=("STOCK", "MAP"),
                    help="build the pack first: STOCK language pack + slot map (e.g. "
                         "stock/VP_swedish_UPG_03.bin chimes.json), then install it")
    ap.add_argument("--le-address", help="headset LE address (from --scan)")
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--probe", action="store_true", help="read-only: query the voice partition and stop")
    ap.add_argument("--list-gatt", action="store_true", help="connect, print the GATT table, disconnect")
    ap.add_argument("--dry-run", action="store_true", help="print the plan; no Bluetooth")
    ap.add_argument("--no-mdr", action="store_true",
                    help="skip the Sony-protocol message 44 01 02 00 (not recommended: without it "
                         "the headset discards the pack at restart)")
    ap.add_argument("--mdr-address", help="Classic (BR/EDR) address of the headset, if auto-detect picks the wrong one")
    ap.add_argument("--mdr-channel", type=int, help="RFCOMM channel of the Sony service, if SDP lookup fails")
    ap.add_argument("--debug", action="store_true", help="print every RACE frame")
    args = ap.parse_args()

    try:
        if args.scan:
            asyncio.run(scan())
            return 0
        plan = None
        if not (args.probe or args.list_gatt):
            if args.build:
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                import build_pack
                log(f"building on {args.build[0]} with {args.build[1]}...")
                try:
                    pack = build_pack.build_from_map(open(args.build[0], "rb").read(), args.build[1])
                except (build_pack.PackError, OSError) as e:
                    raise InstallError(f"build: {e}") from e
                if args.pack:
                    with open(args.pack, "wb") as f:
                        f.write(pack)
                    log(f"saved the built pack as {args.pack}")
            elif args.pack:
                pack = open(args.pack, "rb").read()
            else:
                ap.error("pack file (or --build STOCK MAP) required")
            plan = build_plan(pack)
            print_plan(plan, pack)
            if args.dry_run:
                return 0
        if not args.le_address:
            ap.error("--le-address required (find it with --scan)")
        if plan:
            ok = input("Erase the voice partition and install this pack? Type 'install': ")
            if ok.strip() != "install":
                log("cancelled; nothing changed")
                return 1
        if plan and args.no_mdr:
            log("WARNING: --no-mdr: in testing, the headset discarded the pack at restart without 44 01 02 00")
        if plan and not args.no_mdr:
            log("Sony protocol: 44 01 02 00 (sent by the app right before every transfer)...")
            r = mdr_command("44010200", 0x45, args.mdr_channel, args.mdr_address)
            log(f"  reply {r.hex(' ') if r else '-'}")
        asyncio.run(run_ble(args, plan))
        if plan:
            log("wait for the restart and reconnect (about 30 s), then check the prompts. "
                "Keep that language selected in the Sony app.")
        return 0
    except InstallError as e:
        log(f"STOPPED: {e}")
        return 2
    except KeyboardInterrupt:
        log("interrupted. If pages were being written, run the install again: it starts with a fresh erase.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
