"""Tests for sony_mdr.py framing and request/ACK handling (no Bluetooth)."""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sony_mdr as m  # noqa: E402


def test_known_ack_bytes():
    assert m.encode(m.Message(m.ACK, 1)) == bytes.fromhex("3e 01 01 00000000 02 3c")


def test_roundtrip_escaped():
    msg = m.Message(m.COMMAND_2, 1, bytes([0x3C, 0x3D, 0x3E, 0x44, 0xFF]))
    f = m.encode(msg)
    assert 0x3C not in f[1:-1] and 0x3E not in f[1:-1]
    assert m.FrameDecoder().feed(b"junk" + f[:5]) == []


def test_decoder_split_stream():
    a = m.encode(m.Message(m.COMMAND_2, 0, bytes.fromhex("45 01 02 00")))
    d = m.FrameDecoder()
    assert d.feed(a[:4]) == [] and d.feed(a[4:]) == [m.Message(m.COMMAND_2, 0, bytes.fromhex("45 01 02 00"))]


def test_bad_checksum_dropped():
    f = bytearray(m.encode(m.Message(m.COMMAND_1, 0, b"\x10\x00")))
    f[-2] ^= 0x55
    assert m.FrameDecoder().feed(bytes(f)) == []


class FakeSock:
    """Headset side: ACKs every command and answers 44 -> 45, 00 00 -> 01."""

    def __init__(self):
        self.out = bytearray()
        self.dec = m.FrameDecoder()
        self.sent = []

    def settimeout(self, t):
        pass

    def send(self, data):
        for msg in self.dec.feed(data):
            self.sent.append(msg)
            if msg.type == m.ACK:
                continue
            self.out += m.encode(m.Message(m.ACK, (1 - msg.seq) & 0xFF))
            code = msg.payload[0]
            reply = {0x00: b"\x01\x00\x70\x00", 0x44: b"\x45" + msg.payload[1:]}[code]
            self.out += m.encode(m.Message(msg.type, 0, reply))
        return len(data)

    def recv(self, n):
        if not self.out:
            raise socket.timeout
        d, self.out = bytes(self.out[:n]), self.out[n:]
        return d

    def close(self):
        pass


def test_request_flow():
    link = m.Link.__new__(m.Link)
    link.timeout, link.seq, link.dec, link.inbox = 1.0, 0, m.FrameDecoder(), []
    link.sock = FakeSock()
    assert link.request(m.COMMAND_1, b"\x00\x00", 0x01).payload == b"\x01\x00\x70\x00"
    r = link.request(m.COMMAND_2, bytes.fromhex("44 01 02 00"), 0x45)
    assert r.payload == bytes.fromhex("45 01 02 00")
    acks = [x for x in link.sock.sent if x.type == m.ACK]
    assert len(acks) == 2            # we ACKed both replies


def test_no_reply_times_out():
    link = m.Link.__new__(m.Link)
    link.timeout, link.seq, link.dec, link.inbox = 0.2, 0, m.FrameDecoder(), []
    s = FakeSock()
    s.send = lambda data: len(data)  # headset says nothing
    link.sock = s
    with pytest.raises(m.MdrError):
        link.request(m.COMMAND_2, b"\x44\x01\x02\x00", 0x45)


# ---------------------------------------------------------------- SDP

def _de_seq(*items):
    body = b"".join(items)
    return b"\x35" + bytes((len(body),)) + body


def _uuid16(u):
    return b"\x19" + u.to_bytes(2, "big")


def _uint8(v):
    return b"\x08" + bytes((v,))


def _attr_list(channel):
    # [ [0x0004, [[L2CAP], [RFCOMM, ch]]] ] as one service record
    pdl = _de_seq(_de_seq(_uuid16(0x0100)), _de_seq(_uuid16(0x0003), _uint8(channel)))
    record = _de_seq(b"\x09\x00\x04" + pdl)
    return _de_seq(record)


class FakeSdpSock:
    def __init__(self, payload, split=None):
        self.chunks = [payload[:split], payload[split:]] if split else [payload]
        self.reqs = []

    def send(self, d):
        self.reqs.append(d)

    def recv(self, n):
        i = len(self.reqs) - 1
        part = self.chunks[i]
        cont = b"\x02\x00\x01" if i < len(self.chunks) - 1 else b"\x00"
        return b"\x07" + d16(i + 1) + d16(2 + len(part) + len(cont)) + d16(len(part)) + part + cont


def d16(v):
    return v.to_bytes(2, "big")


def test_sdp_finds_channel():
    assert m.find_channel_sdp("x", sock=FakeSdpSock(_attr_list(9))) == 9


def test_sdp_continuation():
    s = FakeSdpSock(_attr_list(15), split=5)
    assert m.find_channel_sdp("x", sock=s) == 15
    assert s.reqs[1].endswith(b"\x02\x00\x01")       # continuation state echoed


def test_sdp_request_layout():
    r = m.sdp_request(m.SERVICE_UUID)
    assert r[0] == 0x06 and r[5:8] == b"\x35\x11\x1c"
    assert r[8:24] == bytes.fromhex(m.SERVICE_UUID.replace("-", ""))


def test_sdp_service_missing():
    with pytest.raises(m.MdrError):
        m.find_channel_sdp("x", sock=FakeSdpSock(_de_seq()))


def test_skips_le_identity(monkeypatch):
    out = ("Device C0:11:22:33:44:66 LE_WH-1000XM4\n"
           "Device 00:11:22:33:44:55 WH-1000XM4\n")
    monkeypatch.setattr(m.shutil, "which", lambda x: "/usr/bin/bluetoothctl")
    monkeypatch.setattr(m.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": out})())
    assert m.find_paired_xm4() == "00:11:22:33:44:55"
