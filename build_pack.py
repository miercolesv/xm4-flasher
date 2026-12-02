#!/usr/bin/env python3
"""Build a WH-1000XM4 voice pack with replaced prompts, or take one apart.

A voice pack (VP_<language>_UPG_03.bin) is:

    0x000  SHA-256 of file[0x100:]                  (checked by the headset)
    0x100  TLV fields: 0x11 body size, 0x12 image size, 0x14 SHA-256 of image
    0x1000 body: AES-128-CBC( 13-byte LZMA1 header + raw LZMA1 stream + 0xFF padding )

The body decompresses to a 1 MiB image: version u32, slot count u32, a table of
(size u32, address u32) per slot, then the slots (MP3 files), zero-padded.

Format facts from public research (HelgeSverre/sony-vp-extract,
SantiMoncada/sony-xm4-voice-mod); this is an independent implementation.

Commands:
    info    PACK                       language and slot table
    extract PACK DIR                   write every slot as DIR/slot_NN.mp3
    export  PACK MAP                   write the map's named sounds from PACK
    build   STOCK MAP OUT              STOCK pack + slot map (JSON) -> OUT

Build on the stock pack of the language you will install (e.g. Swedish): the
language comes from the pack, and same-language installs fall back to stock.

Needs: python3-cryptography (Debian) or pycryptodome.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import struct
import sys
from dataclasses import dataclass

KEY = b"eibohjeCh6uegahf"     # same for every WH-1000XM4 pack (public)
IV = b"miefeinuShu9eilo"
HEADER = 0x1000
IMAGE_SIZE = 0x100000
TAG_BODY, TAG_IMAGE, TAG_DIGEST = 0x0011, 0x0012, 0x0014

# Image version = language ID. English (1) is the factory pack at 0x80000; every
# downloadable language lives at 0x380000 with its own ID.
LANGUAGES = {1: "English", 2: "French", 4: "Spanish", 5: "Italian", 6: "Portuguese",
             8: "Swedish", 9: "Finnish", 16: "Turkish"}
FACTORY_BASE, DOWNLOAD_BASE = 0x80000, 0x380000


def language(img: "Image") -> str:
    return LANGUAGES.get(img.version, f"language ID {img.version}")


class PackError(Exception):
    pass


def log(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------- AES

def _aes(encrypt: bool, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        c = Cipher(algorithms.AES(KEY), modes.CBC(IV))
        op = c.encryptor() if encrypt else c.decryptor()
        return op.update(data) + op.finalize()
    except ImportError:
        pass
    try:
        from Crypto.Cipher import AES
    except ImportError:
        try:
            from Cryptodome.Cipher import AES
        except ImportError:
            raise PackError("no AES library: install python3-cryptography (apt) or pycryptodome") from None
    a = AES.new(KEY, AES.MODE_CBC, IV)
    return a.encrypt(data) if encrypt else a.decrypt(data)


# ---------------------------------------------------------------- header TLVs

def tlvs(header: bytes) -> dict[int, tuple[int, bytes]]:
    """tag -> (offset of value, value). Stops at a 0 / 0xFFFF tag."""
    out, pos = {}, 0x100
    while pos + 4 <= HEADER:
        tag, ln = struct.unpack_from("<HH", header, pos)
        if tag in (0, 0xFFFF) or pos + 4 + ln > HEADER:
            break
        out[tag] = (pos + 4, bytes(header[pos + 4:pos + 4 + ln]))
        pos += 4 + ln
    for t in (TAG_BODY, TAG_IMAGE, TAG_DIGEST):
        if t not in out:
            raise PackError(f"header field 0x{t:04x} missing: not a WH-1000XM4 voice pack?")
    return out


# ---------------------------------------------------------------- image

@dataclass
class Image:
    version: int
    base: int            # address of image byte 0 (table addresses are absolute)
    slots: list[bytes]

    @classmethod
    def parse(cls, img: bytes) -> "Image":
        version, n = struct.unpack_from("<II", img, 0)
        if not 0 < n <= 256:
            raise PackError(f"implausible slot count {n}")
        table_end = 8 + 8 * n
        first_addr = struct.unpack_from("<I", img, 12)[0]
        base = first_addr - table_end
        slots = []
        for i in range(n):
            size, addr = struct.unpack_from("<II", img, 8 + 8 * i)
            off = addr - base
            if not table_end <= off <= len(img) - size:
                raise PackError(f"slot {i} points outside the image")
            slots.append(img[off:off + size])
        return cls(version, base, slots)

    def serialize(self) -> bytes:
        n = len(self.slots)
        out = bytearray(struct.pack("<II", self.version, n) + bytes(8 * n))
        while len(out) % 4:
            out += b"\x00"
        for i, data in enumerate(self.slots):
            struct.pack_into("<II", out, 8 + 8 * i, len(data), self.base + len(out))
            out += data
        if len(out) > IMAGE_SIZE:
            raise PackError(f"sounds too long: image is {len(out):,} bytes, limit {IMAGE_SIZE:,}")
        return bytes(out + bytes(IMAGE_SIZE - len(out)))


# ---------------------------------------------------------------- pack

@dataclass
class Pack:
    header: bytes
    lzma_props: bytes     # 5 bytes: props byte + dict size
    image: Image
    raw_image: bytes

    @classmethod
    def load(cls, data: bytes) -> "Pack":
        if len(data) < HEADER + 32 or (len(data) - HEADER) % 16:
            raise PackError("file size does not fit a voice pack")
        if hashlib.sha256(data[0x100:]).digest() != data[:32]:
            raise PackError("SHA-256 at offset 0 does not match: damaged or not a voice pack")
        header = data[:HEADER]
        t = tlvs(header)
        body = _aes(False, data[HEADER:])
        props = body[:5]
        p = props[0]
        lc, lp, pb = p % 9, (p // 9) % 5, p // 45
        dict_size = struct.unpack_from("<I", props, 1)[0]
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}])
        raw = dec.decompress(body[13:], max_length=IMAGE_SIZE)
        if hashlib.sha256(raw).digest() != t[TAG_DIGEST][1][4:36]:
            raise PackError("image SHA-256 does not match the header")
        return cls(header, props, Image.parse(raw), raw)

    def check_installable(self) -> None:
        """The headset discards a download whose image says English/factory slot."""
        if self.image.version == 1 or self.image.base != DOWNLOAD_BASE:
            raise PackError(f"this is the {language(self.image)} pack (base 0x{self.image.base:x}); "
                            "build on a downloadable language's stock pack instead, e.g. Swedish: "
                            "English-based packs are discarded at restart")

    def build(self, slots: dict[int, bytes]) -> bytes:
        img = Image(self.image.version, self.image.base, list(self.image.slots))
        for i, data in slots.items():
            if not 0 <= i < len(img.slots):
                raise PackError(f"slot {i} does not exist (pack has {len(img.slots)})")
            img.slots[i] = data
        raw = img.serialize()
        p = self.lzma_props[0]
        filters = [{"id": lzma.FILTER_LZMA1, "lc": p % 9, "lp": (p // 9) % 5, "pb": p // 45,
                    "dict_size": struct.unpack_from("<I", self.lzma_props, 1)[0], "preset": 0}]
        stream = self.lzma_props + struct.pack("<Q", len(raw)) + \
            lzma.compress(raw, format=lzma.FORMAT_RAW, filters=filters)
        stream += b"\xff" * (-len(stream) % 16)
        body = _aes(True, stream)
        h = bytearray(self.header)
        t = tlvs(h)
        struct.pack_into("<I", h, t[TAG_BODY][0] + 6, len(body))
        struct.pack_into("<I", h, t[TAG_IMAGE][0] + 8, len(raw))
        h[t[TAG_DIGEST][0] + 4:t[TAG_DIGEST][0] + 36] = hashlib.sha256(raw).digest()
        full = bytes(h) + body
        return hashlib.sha256(full[0x100:]).digest() + full[32:]


# ---------------------------------------------------------------- slot map

def load_map(path: str) -> dict[int, str]:
    """JSON: {"sounds": {"name": "file.mp3", ...}, "slots": {"0": "name", ...}}.
    File paths are relative to the map file."""
    with open(path) as f:
        m = json.load(f)
    root = os.path.dirname(os.path.abspath(path))
    sounds = {k: os.path.join(root, v) for k, v in m["sounds"].items()}
    out = {}
    for slot, name in m["slots"].items():
        if name not in sounds:
            raise PackError(f"slot {slot}: sound {name!r} not defined in the map")
        out[int(slot)] = sounds[name]
    return out


def check_mp3(data: bytes, path: str) -> None:
    if not (data[:3] == b"ID3" or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0)):
        raise PackError(f"{path} does not look like an MP3 (convert with: "
                        "ffmpeg -i in.wav -ar 48000 -ac 1 -b:a 64k out.mp3)")


def build_from_map(stock: bytes, map_path: str) -> bytes:
    pack = Pack.load(stock)
    pack.check_installable()
    log(f"  base: stock {language(pack.image)} pack, {len(pack.image.slots)} slots")
    files = load_map(map_path)
    slots = {}
    for slot, path in sorted(files.items()):
        try:
            data = open(path, "rb").read()
        except OSError as e:
            raise PackError(f"slot {slot}: {e}") from e
        check_mp3(data, path)
        slots[slot] = data
        log(f"  slot {slot:2d} <- {os.path.relpath(path)} ({len(data):,} B)")
    out = pack.build(slots)
    Pack.load(out)                     # re-read: hashes and image must check out
    return out


def export_sounds(pack_path: str, map_path: str) -> None:
    """Write each named sound in the map from the first slot that uses it."""
    pack = Pack.load(open(pack_path, "rb").read())
    files = load_map(map_path)
    done = set()
    for slot, path in sorted(files.items()):
        if path in done:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(pack.image.slots[slot])
        done.add(path)
        log(f"  slot {slot:2d} -> {os.path.relpath(path)} ({len(pack.image.slots[slot]):,} B)")
    log(f"wrote {len(done)} sounds")


# ---------------------------------------------------------------- CLI

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("info"); a.add_argument("pack")
    a = sub.add_parser("extract"); a.add_argument("pack"); a.add_argument("dir")
    a = sub.add_parser("build"); a.add_argument("stock"); a.add_argument("map"); a.add_argument("out")
    a = sub.add_parser("export", help="fill a map's sound files from an existing pack")
    a.add_argument("pack"); a.add_argument("map")
    args = ap.parse_args()
    try:
        if args.cmd == "info":
            data = open(args.pack, "rb").read()
            p = Pack.load(data)
            log(f"{args.pack}: {len(data):,} B, sha256 {hashlib.sha256(data).hexdigest()[:16]}…")
            log(f"{language(p.image)} (image version {p.image.version}), base 0x{p.image.base:x}, "
                f"{len(p.image.slots)} slots")
            for i, s in enumerate(p.image.slots):
                log(f"  slot {i:2d}: {len(s):6,} B")
        elif args.cmd == "extract":
            p = Pack.load(open(args.pack, "rb").read())
            os.makedirs(args.dir, exist_ok=True)
            for i, s in enumerate(p.image.slots):
                with open(os.path.join(args.dir, f"slot_{i:02d}.mp3"), "wb") as f:
                    f.write(s)
            log(f"wrote {len(p.image.slots)} slots to {args.dir}/")
        elif args.cmd == "export":
            export_sounds(args.pack, args.map)
        else:
            log(f"building on {args.stock} with {args.map}...")
            out = build_from_map(open(args.stock, "rb").read(), args.map)
            with open(args.out, "wb") as f:
                f.write(out)
            log(f"wrote {args.out}: {len(out):,} B, sha256 {hashlib.sha256(out).hexdigest()}")
        return 0
    except PackError as e:
        log(f"STOPPED: {e}")
        return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
