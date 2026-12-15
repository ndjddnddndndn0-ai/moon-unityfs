#!/usr/bin/env python3
"""Fuzz/stress harness for the pure-MoonBit LZMA1 decoder.

Valid streams (Python `lzma`, FORMAT_ALONE, varied lc/lp/pb,
dictionary sizes, presets and payload shapes) are wrapped as
LZMA data blocks in synthetic UnityFS bundles; `extract` must
reproduce the payload byte-for-byte and `doctor` must report ok.
Corrupt streams (every truncation of a sample, byte flips,
random garbage behind a plausible header) must never crash or
hang the CLI: exit code 0/1/2 and no panic text.

Usage: python3 tools/fuzz_lzma.py [path-to-cli]
Default CLI: _build/native/debug/build/cmd/main/main.exe
"""
import lzma
import os
import random
import struct
import subprocess
import sys
import tempfile

CLI = sys.argv[1] if len(sys.argv) > 1 else \
    "_build/native/debug/build/cmd/main/main.exe"
NODE = "CAB-0123456789abcdef0123456789abcdef"


def cstr(s):
    return s.encode() + b"\x00"


def bundle_lzma_block(stored: bytes, uncompressed: int) -> bytes:
    info = b"\x00" * 16 + struct.pack(">I", 1)
    info += struct.pack(">IIH", uncompressed, len(stored), 1)
    info += struct.pack(">I", 1) + struct.pack(">q", 0)
    info += struct.pack(">q", uncompressed) + struct.pack(">I", 4)
    info += cstr(NODE)
    header = cstr("UnityFS") + struct.pack(">I", 6)
    header += cstr("5.x.x") + cstr("2019.4.9f1")
    total = len(header) + 8 + 4 + 4 + 4 + len(info) + len(stored)
    header += struct.pack(">q", total)
    header += struct.pack(">I", len(info))
    header += struct.pack(">I", len(info))
    header += struct.pack(">I", 0x40)
    return header + info + stored


def run_cli(args, timeout=20):
    return subprocess.run([CLI] + args, capture_output=True,
                          text=True, timeout=timeout)


def payloads(rng):
    yield b"A"
    yield b"AB" * 500
    yield bytes(rng.randrange(256) for _ in range(5000))
    yield b"".join(b"line %d some repeated text here\n" % i
                   for i in range(400))
    seg = bytes(rng.randrange(256) for _ in range(6000))
    yield seg + b"---" + seg[:3000]          # far-distance match
    yield bytes((i * i + i // 7) % 256 for i in range(20000))
    yield b"\x00" * 100000                    # long repeat matches
    yield bytes(rng.choice(b"abcd") for _ in range(30000))


def valid_cases(rng):
    filter_sets = [
        None,
        [dict(id=lzma.FILTER_LZMA1, lc=0, lp=2, pb=0)],
        [dict(id=lzma.FILTER_LZMA1, lc=4, lp=0, pb=4)],
        [dict(id=lzma.FILTER_LZMA1, lc=2, lp=2, pb=2, dict_size=4096)],
        [dict(id=lzma.FILTER_LZMA1, dict_size=1 << 20, mode=lzma.MODE_FAST)],
        [dict(id=lzma.FILTER_LZMA1, dict_size=8192, mf=lzma.MF_HC3,
              nice_len=16)],
    ]
    for data in payloads(rng):
        for filters in filter_sets:
            if filters:
                comp = lzma.compress(data, format=lzma.FORMAT_ALONE,
                                     filters=filters)
            else:
                comp = lzma.compress(data, format=lzma.FORMAT_ALONE,
                                     preset=9)
            yield data, comp
            # size-field-less variant (properties + dict only)
            yield data, comp[:5] + comp[13:]


def main():
    rng = random.Random(20261215)
    failures = []
    valid = corrupt = 0
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path = os.path.join(tmp, "case.bundle")
        out_dir = os.path.join(tmp, "out")
        for data, comp in valid_cases(rng):
            valid += 1
            with open(bundle_path, "wb") as f:
                f.write(bundle_lzma_block(comp, len(data)))
            r = run_cli(["doctor", bundle_path])
            if "pattern: none" not in r.stdout:
                failures.append(f"valid case {valid}: doctor: {r.stdout}")
                continue
            r = run_cli(["extract", bundle_path, out_dir])
            got = open(os.path.join(out_dir, NODE), "rb").read()
            if got != data:
                failures.append(f"valid case {valid}: extract mismatch")
        # Corrupt streams: truncations, flips, garbage.
        sample_data = b"The quick brown fox. " * 100
        sample = lzma.compress(sample_data, format=lzma.FORMAT_ALONE)
        corrupt_streams = [sample[:cut] for cut in range(len(sample))]
        for _ in range(300):
            mutated = bytearray(sample)
            for _ in range(rng.randrange(1, 8)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            corrupt_streams.append(bytes(mutated))
        for _ in range(300):
            garbage = bytes([0x5D, 0, 0, 0x80, 0]) + bytes(
                rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            corrupt_streams.append(garbage)
        for stream in corrupt_streams:
            corrupt += 1
            with open(bundle_path, "wb") as f:
                f.write(bundle_lzma_block(stream, len(sample_data)))
            for cmd in (["doctor", bundle_path],
                        ["extract", bundle_path, out_dir],
                        ["probe", bundle_path],
                        ["verify", bundle_path]):
                try:
                    r = run_cli(cmd, timeout=10)
                except subprocess.TimeoutExpired:
                    failures.append(f"corrupt case {corrupt}: timeout {cmd}")
                    continue
                if r.returncode not in (0, 1, 2) or "panic" in (
                        r.stdout + r.stderr).lower():
                    failures.append(
                        f"corrupt case {corrupt}: rc={r.returncode} {cmd} "
                        f"{r.stdout[:200]} {r.stderr[:200]}")
    print(f"valid: {valid}, corrupt: {corrupt}, failures: {len(failures)}")
    for failure in failures[:20]:
        print("FAIL", failure)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
