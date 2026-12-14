#!/usr/bin/env python3
"""Generate synthetic UnityFS bundles for demos and manual testing.

No game assets involved: every byte is constructed here. Produces:
  examples/healthy.bundle       valid bundle, uncompressed block table
  examples/lz4-info.bundle      valid bundle, LZ4 block table
  examples/fake-header.bundle   healthy bundle behind a junk prefix
  examples/truncated.bundle     healthy bundle cut short
"""
import os
import struct

OUT = os.path.join(os.path.dirname(__file__), "..", "examples")


def cstr(s: str) -> bytes:
    return s.encode() + b"\x00"


def blocks_info(node_size_override: int | None = None) -> bytes:
    out = b"\x00" * 16
    out += struct.pack(">I", 1)          # block count
    out += struct.pack(">I", 22)         # uncompressed size
    out += struct.pack(">I", 22)         # compressed size
    out += struct.pack(">H", 0)          # block flags: none
    out += struct.pack(">I", 2)          # node count
    out += struct.pack(">q", 0)
    out += struct.pack(">q", node_size_override or 14)
    out += struct.pack(">I", 4)          # serialized
    out += cstr("CAB-0123456789abcdef0123456789abcdef")
    out += struct.pack(">q", 14)
    out += struct.pack(">q", 8)
    out += struct.pack(">I", 0)
    out += cstr("CAB-0123456789abcdef0123456789abcdef.resS")
    return out


def lz4_literals(data: bytes) -> bytes:
    n = len(data)
    if n < 15:
        return bytes([n << 4]) + data
    out = bytearray([0xF0])
    rest = n - 15
    while rest >= 255:
        out.append(255)
        rest -= 255
    out.append(rest)
    return bytes(out) + data


def bundle(lz4_info: bool = False) -> bytes:
    info = blocks_info()
    stored = lz4_literals(info) if lz4_info else info
    stream = b"HELLO-CAB-DATA" + b"RESSDATA"
    header = cstr("UnityFS")
    header += struct.pack(">I", 6)
    header += cstr("5.x.x")
    header += cstr("2019.4.9f1")
    total = len(header) + 8 + 4 + 4 + 4 + len(stored) + len(stream)
    header += struct.pack(">q", total)
    header += struct.pack(">I", len(stored))
    header += struct.pack(">I", len(info))
    header += struct.pack(">I", 0x42 if lz4_info else 0x40)
    return header + stored + stream


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    healthy = bundle()
    files = {
        "healthy.bundle": healthy,
        "lz4-info.bundle": bundle(lz4_info=True),
        "fake-header.bundle": b"JUNKJUNK" + healthy,
        "truncated.bundle": healthy[:-5],
    }
    for name, data in files.items():
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(data)
        print(f"{path}: {len(data)} bytes")


if __name__ == "__main__":
    main()
