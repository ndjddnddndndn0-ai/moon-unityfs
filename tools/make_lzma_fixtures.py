#!/usr/bin/env python3
"""Generate synthetic LZMA UnityFS bundles for demos and testing.

No game assets involved: every byte is constructed here. LZMA
streams are produced with Python's `lzma` module in FORMAT_ALONE
(the `.lzma` alone header Unity uses: properties byte, dictionary
size, uncompressed-size field). Produces:

  examples/lzma-info.bundle    LZMA block table, plain data block
  examples/lzma-data.bundle    plain block table, LZMA data block
  examples/lzma-mixed.bundle   LZMA table; LZMA + LZ4 + plain blocks
  examples/lzma-zero-flag.bundle LZMA table; zero-flag block whose
                               bytes are an LZMA stream (zero bits
                               mean stored uncompressed, so doctor
                               reports it failed, never decoded)

The same constructions back the in-code fixtures in lzma_test.mbt
(the compressed bytes are embedded there as hex). The .bundle
files themselves are regenerable and not committed.

With --vectors, print the FORMAT_ALONE hex vectors embedded in
lzma_test.mbt so they can be regenerated and checked.
"""
import lzma
import os
import struct
import sys

OUT = os.path.join(os.path.dirname(__file__), "..", "examples")
PAYLOAD = b"The quick brown fox jumps over the lazy dog. " * 30


def cstr(s: str) -> bytes:
    return s.encode() + b"\x00"


def lzma_alone(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE, preset=6)


def blocks_info(blocks, node_size: int) -> bytes:
    out = b"\x00" * 16
    out += struct.pack(">I", len(blocks))
    for uncompressed, compressed, flags in blocks:
        out += struct.pack(">IIH", uncompressed, compressed, flags)
    out += struct.pack(">I", 1)          # node count
    out += struct.pack(">q", 0)          # node offset
    out += struct.pack(">q", node_size)  # node size
    out += struct.pack(">I", 4)          # serialized
    out += cstr("CAB-0123456789abcdef0123456789abcdef")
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


def bundle(header_flags: int, stored_info: bytes, info_size: int,
           stored_blocks) -> bytes:
    header = cstr("UnityFS")
    header += struct.pack(">I", 6)
    header += cstr("5.x.x")
    header += cstr("2019.4.9f1")
    total = (len(header) + 8 + 4 + 4 + 4 + len(stored_info)
             + sum(len(b) for b in stored_blocks))
    header += struct.pack(">q", total)
    header += struct.pack(">I", len(stored_info))
    header += struct.pack(">I", info_size)
    header += struct.pack(">I", header_flags)
    return header + stored_info + b"".join(stored_blocks)


def build_all():
    payload = PAYLOAD
    comp_payload = lzma_alone(payload)

    info_a = blocks_info([(len(payload), len(payload), 0)], len(payload))
    lzma_info = bundle(0x41, lzma_alone(info_a), len(info_a), [payload])

    info_b = blocks_info([(len(payload), len(comp_payload), 1)], len(payload))
    lzma_data = bundle(0x40, info_b, len(info_b), [comp_payload])

    chunks = [payload[:450], payload[450:900], payload[900:]]
    stored = [lzma_alone(chunks[0]), lz4_literals(chunks[1]), chunks[2]]
    info_c = blocks_info(
        [(450, len(stored[0]), 1), (450, len(stored[1]), 2), (450, 450, 0)],
        len(payload),
    )
    lzma_mixed = bundle(0x41, lzma_alone(info_c), len(info_c), stored)

    info_d = blocks_info([(len(payload), len(comp_payload), 0)], len(payload))
    lzma_zero_flag = bundle(0x41, lzma_alone(info_d), len(info_d),
                          [comp_payload])

    return {
        "lzma-info.bundle": lzma_info,
        "lzma-data.bundle": lzma_data,
        "lzma-mixed.bundle": lzma_mixed,
        "lzma-zero-flag.bundle": lzma_zero_flag,
    }


def vectors():
    cases = {
        "hello x4 (88)": b"HELLO-CAB-DATARESSDATA" * 4,
        "fox text (1350)": PAYLOAD,
        "runs (8000)": b"\x00" * 5000 + b"A" * 3000,
    }
    for name, data in cases.items():
        print(name, lzma_alone(data).hex())


def main() -> None:
    if "--vectors" in sys.argv:
        vectors()
        return
    os.makedirs(OUT, exist_ok=True)
    for name, data in build_all().items():
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(data)
        print(f"{path}: {len(data)} bytes")


if __name__ == "__main__":
    main()
