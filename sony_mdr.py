"""Minimal Sony headphones protocol ("MDR") over Bluetooth Classic RFCOMM, Linux/BlueZ.

Only what the installer needs: send one message and wait for its reply. The
framing is the one the Sony app uses:

    0x3e | escape( type | seq | len (4B BE) | payload | checksum ) | 0x3c

Bytes 0x3c/0x3d/0x3e inside the body are sent as 0x3d, byte & 0xef. Every
message is ACKed (type 0x01) with seq = 1 - its seq.
"""
from __future__ import annotations

import re
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass

START, END, ESC = 0x3E, 0x3C, 0x3D
ACK, COMMAND_1, COMMAND_2 = 0x01, 0x0C, 0x0E
SERVICE_UUID = "96cc203e-5068-46ad-b32d-e316f5e069ba"


class MdrError(Exception):
    pass


@dataclass(frozen=True)
class Message:
    type: int
    seq: int
    payload: bytes = b""


def encode(m: Message) -> bytes:
    body = bytes((m.type, m.seq)) + struct.pack(">I", len(m.payload)) + m.payload
    body += bytes((sum(body) & 0xFF,))
    out = bytearray((START,))
    for b in body:
        out += bytes((ESC, b & 0xEF)) if b in (START, END, ESC) else bytes((b,))
    return bytes(out + bytes((END,)))


def decode_body(escaped: bytes) -> Message | None:
    raw, it = bytearray(), iter(escaped)
    for b in it:
        raw.append((next(it, 0) | 0x10) if b == ESC else b)
    if len(raw) < 7 or sum(raw[:-1]) & 0xFF != raw[-1]:
        return None
    (n,) = struct.unpack(">I", raw[2:6])
    if n != len(raw) - 7:
        return None
    return Message(raw[0], raw[1], bytes(raw[6:-1]))


class FrameDecoder:
    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[Message]:
        self.buf += data
        out = []
        while True:
            s = self.buf.find(START)
            if s < 0:
                self.buf.clear()
                return out
            e = self.buf.find(END, s + 1)
            if e < 0:
                del self.buf[:s]
                return out
            m = decode_body(bytes(self.buf[s + 1:e]))
            del self.buf[:e + 1]
            if m:
                out.append(m)


def find_paired_xm4() -> str | None:
    """Classic (BR/EDR) address of a paired WH-1000XM4.

    The headset also has an LE identity named "LE_WH-1000XM4" with a different,
    random address; SDP and RFCOMM only work on the Classic one, so skip it.
    """
    if not shutil.which("bluetoothctl"):
        return None
    for args in (["bluetoothctl", "devices", "Paired"], ["bluetoothctl", "devices"]):
        out = subprocess.run(args, capture_output=True, text=True).stdout
        for line in out.splitlines():
            m = re.match(r"Device ([0-9A-F:]{17}) (.*)", line.strip(), re.I)
            if m and "WH-1000XM4" in m.group(2) and not m.group(2).startswith("LE_"):
                return m.group(1)
    return None


# ---------------------------------------------------------------- SDP (no sdptool needed)

def _de_header(buf: bytes, i: int) -> tuple[int, int, int]:
    """Data element at buf[i]: returns (type, value start, value length)."""
    h = buf[i]
    t, sz = h >> 3, h & 7
    if t == 0:
        return t, i + 1, 0
    if sz < 5:
        return t, i + 1, (1, 2, 4, 8, 16)[sz]
    n = (1, 2, 4)[sz - 5]
    return t, i + 1 + n, int.from_bytes(buf[i + 1:i + 1 + n], "big")


def parse_de(buf: bytes, i: int = 0):
    """Parse one SDP data element; returns (value, next index).
    Sequences become lists, UUIDs ('uuid', int), unsigned ints int."""
    t, start, n = _de_header(buf, i)
    end = start + n
    v = buf[start:end]
    if t in (6, 7):
        items, j = [], start
        while j < end:
            item, j = parse_de(buf, j)
            items.append(item)
        return items, end
    if t == 1:
        return int.from_bytes(v, "big"), end
    if t == 3:
        return ("uuid", int.from_bytes(v, "big")), end
    return v, end


def rfcomm_channel_from_attrs(attr_lists) -> int | None:
    """Find the RFCOMM channel (UUID 0x0003) in ProtocolDescriptorList attributes."""
    def walk(x):
        if isinstance(x, list):
            if len(x) >= 2 and x[0] == ("uuid", 0x0003) and isinstance(x[1], int):
                return x[1]
            for y in x:
                r = walk(y)
                if r is not None:
                    return r
        return None
    return walk(attr_lists)


def sdp_request(uuid: str, cont: bytes = b"\x00", tid: int = 1) -> bytes:
    u = bytes.fromhex(uuid.replace("-", ""))
    params = (b"\x35\x11\x1c" + u            # search pattern: one UUID128
              + b"\xff\xff"                   # max attribute bytes
              + b"\x35\x03\x09\x00\x04"       # attribute 0x0004 ProtocolDescriptorList
              + cont)
    return b"\x06" + struct.pack(">HH", tid, len(params)) + params


def find_channel_sdp(address: str, uuid: str = SERVICE_UUID, sock=None) -> int:
    """Ask the headset's SDP server directly (L2CAP PSM 1), read-only."""
    own = sock is None
    if own:
        if not hasattr(socket, "BTPROTO_L2CAP"):
            raise MdrError("no L2CAP socket support for SDP")
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
        sock.settimeout(10.0)
        try:
            sock.connect((address, 1))
        except OSError as e:
            sock.close()
            raise MdrError(f"SDP connect to {address} failed: {e}") from e
    try:
        data, cont, tid = b"", b"\x00", 1
        for _ in range(16):
            sock.send(sdp_request(uuid, cont, tid))
            r = sock.recv(4096)
            if len(r) < 7 or r[0] != 0x07:
                raise MdrError(f"unexpected SDP reply {r[:8].hex(' ')}")
            n = struct.unpack(">H", r[5:7])[0]
            data += r[7:7 + n]
            cont = r[7 + n:]
            if not cont or cont[0] == 0:
                break
            tid += 1
        if not data:
            raise MdrError("empty SDP answer")
        attrs, _ = parse_de(data)
        ch = rfcomm_channel_from_attrs(attrs)
        if ch is None:
            raise MdrError("Sony service not in the headset's SDP records")
        return ch
    finally:
        if own:
            sock.close()


def find_channel(address: str) -> int:
    """RFCOMM channel of the Sony service: sdptool if it works, else direct SDP."""
    if shutil.which("sdptool"):
        out = subprocess.run(["sdptool", "search", "--bdaddr", address, SERVICE_UUID],
                             capture_output=True, text=True).stdout
        m = re.search(r"Channel:\s*(\d+)", out)
        if m:
            return int(m.group(1))
    return find_channel_sdp(address)


class Link:
    def __init__(self, address: str, channel: int | None = None, timeout: float = 5.0) -> None:
        if not hasattr(socket, "AF_BLUETOOTH"):
            raise MdrError("no Bluetooth socket support in this Python (Linux/BlueZ needed)")
        self.timeout = timeout
        self.seq = 0
        self.dec = FrameDecoder()
        self.inbox: list[Message] = []
        self.sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        self.sock.settimeout(10.0)
        ch = channel if channel is not None else find_channel(address)
        try:
            self.sock.connect((address, ch))
        except OSError as e:
            self.sock.close()
            raise MdrError(f"could not connect to {address} channel {ch}: {e}") from e

    def close(self) -> None:
        self.sock.close()

    def _pump(self, wait: float) -> bool:
        """Read once; ACK commands; return True if an ACK arrived."""
        self.sock.settimeout(wait)
        try:
            data = self.sock.recv(4096)
        except socket.timeout:
            return False
        got_ack = False
        for m in self.dec.feed(data):
            if m.type == ACK:
                self.seq = m.seq
                got_ack = True
            else:
                self.sock.send(encode(Message(ACK, (1 - m.seq) & 0xFF)))
                self.inbox.append(m)
        return got_ack

    def request(self, mtype: int, payload: bytes, reply_code: int | None) -> Message | None:
        self.sock.send(encode(Message(mtype, self.seq, payload)))
        deadline = time.monotonic() + self.timeout
        acked = False
        while time.monotonic() < deadline:
            acked |= self._pump(max(0.05, deadline - time.monotonic()))
            if acked and reply_code is None:
                return None
            for m in self.inbox:
                if acked and m.payload[:1] == bytes((reply_code,)):
                    self.inbox.remove(m)
                    return m
        raise MdrError(f"no {'reply' if acked else 'ACK'} to {payload.hex(' ')}")


def send_command2(payload: bytes, reply_code: int, address: str | None = None,
                  channel: int | None = None, log=print, link_factory=None) -> bytes:
    """Connect, do the app's init exchange (00 00 -> 01), send one COMMAND_2 message."""
    address = address or find_paired_xm4()
    if not address:
        raise MdrError("no paired WH-1000XM4 found over Classic (bluetoothctl devices Paired); "
                       "pair it, or pass --mdr-address")
    if channel is None:
        log(f"  looking up the Sony service channel on {address}...")
        channel = find_channel(address)
    log(f"  RFCOMM {address} channel {channel}")
    link = (link_factory or Link)(address, channel)
    try:
        link.request(COMMAND_1, b"\x00\x00", 0x01)
        r = link.request(COMMAND_2, payload, reply_code)
        return r.payload if r else b""
    finally:
        link.close()
