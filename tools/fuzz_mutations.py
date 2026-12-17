#!/usr/bin/env python3
"""Mutation/fuzz harness for the moon-unityfs CLI.

Generates synthetic UnityFS seeds in code (format v6 packed blocks
and format v9 explicit block offsets), then applies deterministic
mutations: random bytes, per-length truncation, header/block-table
field extremes, fake-header prefixes of 1..128 bytes, and block-table
byte flips. Every case runs `verify` (and a subset runs `doctor` /
`extract`) and asserts: no crash signal, no timeout, exit code in
{0, 1}, and a verdict from the known set.

Usage:
    python3 tools/fuzz_mutations.py [path-to-cli-binary] [case-budget]

The binary defaults to the native debug build. Exit code 0 means
every case behaved; failures are printed with their mutation recipe
so they can be reproduced from the fixed RNG seed.
"""

import json
import os
import random
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

VERDICTS = {
    "ok",
    "ok-with-warnings",
    "repairable-fake-header",
    "damaged",
    "legacy-format",
    "not-unityfs",
}
PATTERNS = {"none", "first-only", "last-only", "all", "scattered", "unknown", "unsupported"}
# Stable-code prefixes; E_UNKNOWN means a finding escaped the registry.
CODE_PREFIXES = ("E_", "I_", "OK_")


def align16(n):
    return (n + 15) // 16 * 16


def build_v6():
    """One uncompressed block, two nodes, head-placed table."""
    info = bytearray(16)
    info += struct.pack(">IIIH", 1, 22, 22, 0)
    info += struct.pack(">I", 2)
    info += struct.pack(">qqI", 0, 14, 4) + b"CAB-0123456789abcdef0123456789abcdef\x00"
    info += struct.pack(">qqI", 14, 8, 0) + b"CAB-0123456789abcdef0123456789abcdef.resS\x00"
    stream = b"HELLO-CAB-DATARESSDATA"
    header = b"UnityFS\x00" + struct.pack(">I", 6) + b"5.x.x\x002019.4.9f1\x00"
    total = len(header) + 20 + len(info) + len(stream)
    header += struct.pack(">qIII", total, len(info), len(info), 0x40)
    return header + bytes(info) + stream


def build_v9():
    """Two uncompressed blocks at explicit aligned offsets."""
    block0, block1 = b"HELLO-CAB-DATA", b"RESSDATA"
    info = bytearray(16)
    info += struct.pack(">I", 2)
    info += struct.pack(">IIHq", len(block0), len(block0), 0, 0)
    info += struct.pack(">IIHq", len(block1), len(block1), 0, 16)
    info += struct.pack(">I", 2)
    info += struct.pack(">qqI", 0, 14, 4) + b"CAB-0123456789abcdef0123456789abcdef\x00"
    info += struct.pack(">qqI", 14, 8, 0) + b"CAB-0123456789abcdef0123456789abcdef.resS\x00"
    header = b"UnityFS\x00" + struct.pack(">I", 9) + b"5.x.x\x006000.7.0f1\x00"
    header_end = len(header) + 20
    table_start = align16(header_end)
    data_start = align16(table_start + len(info))
    total = data_start + 16 + len(block1)
    header += struct.pack(">qIII", total, len(info), len(info), 0x240)
    out = bytearray(header)
    out += b"\x00" * (table_start - header_end)
    out += info
    out += b"\x00" * (data_start - table_start - len(info))
    out += block0
    out += b"\x00" * (16 - len(block0))
    out += block1
    return bytes(out)


def build_webdata():
    """v6 bundle inside a UnityWebData1.0 container + trailing entry."""
    bundle = build_v6()
    meta = b"{}"
    header_size = 20 + (12 + len("data.unity3d")) + (12 + len("boot.config"))
    out = bytearray(b"UnityWebData1.0\x00")
    out += struct.pack("<I", header_size)
    out += struct.pack("<III", header_size, len(bundle), 12) + b"data.unity3d"
    out += struct.pack("<III", header_size + len(bundle), len(meta), 11)
    out += b"boot.config" + bundle + meta
    return bytes(out)



def build_v8_scrubbed():
    """Format v8, version string scrubbed to 0.0.0, flag 0x200
    padding before the data stream (version stamping disabled)."""
    info = bytearray(16)
    info += struct.pack(">IIIH", 1, 22, 22, 0)
    info += struct.pack(">I", 2)
    info += struct.pack(">qqI", 0, 14, 4) + b"CAB-0123456789abcdef0123456789abcdef\x00"
    info += struct.pack(">qqI", 14, 8, 0) + b"CAB-0123456789abcdef0123456789abcdef.resS\x00"
    stream = b"HELLO-CAB-DATARESSDATA"
    header = b"UnityFS\x00" + struct.pack(">I", 8) + b"5.x.x\x000.0.0\x00"
    header_end = len(header) + 20
    table_start = align16(header_end)
    data_start = align16(table_start + len(info))
    total = data_start + len(stream)
    header += struct.pack(">qIII", total, len(info), len(info), 0x240)
    out = bytearray(header)
    out += b"\x00" * (table_start - header_end)
    out += info
    out += b"\x00" * (data_start - table_start - len(info))
    out += stream
    return bytes(out)


SEEDS = {"v6": build_v6(), "v9": build_v9(), "v8scrubbed": build_v8_scrubbed(), "webdata": build_webdata()}

# (seed, offset, width) fields worth hammering with extreme values.
# Offsets follow the layouts built above.
FIELDS = [
    ("v6", 8, 4),    # format version
    ("v6", 29, 8),   # declared size
    ("v6", 37, 4),   # blocks-info compressed size
    ("v6", 41, 4),   # blocks-info uncompressed size
    ("v6", 45, 4),   # flags
    ("v9", 8, 4),
    ("v9", 29, 8),
    ("v9", 37, 4),
    ("v9", 41, 4),
    ("v9", 45, 4),
    ("v8scrubbed", 8, 4),   # format version (padding-rule boundary)
    ("v8scrubbed", 24, 8),  # declared size
    ("v8scrubbed", 40, 4),  # flags
]
EXTREMES_4 = [0, 1, 2, 5, 6, 9, 10, 0x3F, 0x40, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
EXTREMES_8 = [0, 1, -1, 2**31 - 1, 2**32 - 1, 2**62, 2**63 - 1, -(2**63)]


def cases(budget, rng):
    """Yield (recipe, bytes) mutation cases, deterministic per seed."""
    made = 0
    # Per-length truncation of both seeds.
    for name, seed in SEEDS.items():
        for cut in range(len(seed) + 1):
            yield (f"truncate {name}@{cut}", seed[:cut])
            made += 1
    # Fake-header prefixes 1..128.
    for name, seed in SEEDS.items():
        for n in range(1, 129):
            yield (f"fake-header {name} prefix={n}", b"J" * n + seed)
            made += 1
    # Field extremes.
    for name, off, width in FIELDS:
        values = EXTREMES_4 if width == 4 else EXTREMES_8
        for v in values:
            data = bytearray(SEEDS[name])
            data[off:off + width] = v.to_bytes(width, "big", signed=(width == 8))
            yield (f"field {name}@{off}={v}", bytes(data))
            made += 1
    # WebData directory fields are little-endian: hammer them too.
    for off in (16, 20, 24, 28, 44, 48, 52):
        for v in EXTREMES_4:
            data = bytearray(SEEDS["webdata"])
            data[off:off + 4] = v.to_bytes(4, "little")
            yield (f"webdata-field @{off}={v}", bytes(data))
            made += 1
    # Single-byte flips across header + block table region.
    for name, seed in SEEDS.items():
        for off in range(min(len(seed), 220)):
            for mask in (0x01, 0x80, 0xFF):
                data = bytearray(seed)
                data[off] ^= mask
                yield (f"flip {name}@{off}^{mask:#x}", bytes(data))
                made += 1
    # Random garbage and random multi-byte mutations fill the budget.
    while made < budget:
        if rng.random() < 0.3:
            n = rng.randrange(0, 600)
            yield (f"random len={n}", bytes(rng.randrange(256) for _ in range(n)))
        else:
            name = rng.choice(list(SEEDS))
            data = bytearray(SEEDS[name])
            for _ in range(rng.randrange(1, 24)):
                if data:
                    data[rng.randrange(len(data))] = rng.randrange(256)
            if rng.random() < 0.3 and data:
                data = data[:rng.randrange(len(data) + 1)]
            yield (f"mutate {name}", bytes(data))
        made += 1


def run_case(binary, recipe, data, deep):
    """Return a failure string, or None when the case behaves."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bundle") as fh:
        fh.write(data)
        path = fh.name
    try:
        proc = subprocess.run(
            [binary, "verify", path],
            capture_output=True, text=True, timeout=10,
        )
        verdict = proc.stdout.strip()
        if proc.returncode not in (0, 1):
            return f"{recipe}: verify exit {proc.returncode} out={verdict!r}"
        if verdict not in VERDICTS:
            return f"{recipe}: illegal verdict {verdict!r}"
        if deep:
            proc = subprocess.run(
                [binary, "inspect", path, "--json"],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode not in (0, 1):
                return f"{recipe}: inspect exit {proc.returncode}"
            try:
                findings = json.loads(proc.stdout)["findings"]
            except (ValueError, KeyError, TypeError):
                return f"{recipe}: inspect JSON unparsable"
            for finding in findings:
                code = finding.get("error_code", "")
                if code == "E_UNKNOWN" or not code.startswith(CODE_PREFIXES):
                    return f"{recipe}: unregistered error_code {code!r}"
                if finding.get("severity") in ("warn", "error") and not code.startswith("E_"):
                    return f"{recipe}: warn/error code {code!r} lacks E_ prefix"
            proc = subprocess.run(
                [binary, "doctor", path],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode not in (0, 1):
                return f"{recipe}: doctor exit {proc.returncode}"
            pattern = ""
            for line in proc.stdout.splitlines():
                if line.startswith("pattern: "):
                    pattern = line.split()[1]
            if pattern not in PATTERNS:
                return f"{recipe}: illegal doctor pattern {pattern!r}"
            with tempfile.TemporaryDirectory() as outdir:
                proc = subprocess.run(
                    [binary, "extract", path, outdir],
                    capture_output=True, text=True, timeout=10,
                )
                if proc.returncode not in (0, 1, 2):
                    return f"{recipe}: extract exit {proc.returncode}"
        return None
    except subprocess.TimeoutExpired:
        return f"{recipe}: timeout"
    finally:
        os.unlink(path)


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else (
        "_build/native/debug/build/cmd/main/main.exe"
    )
    budget = int(sys.argv[2]) if len(sys.argv) > 2 else 6000
    rng = random.Random(20261215)
    all_cases = list(cases(budget, rng))
    failures = []

    def work(indexed):
        i, (recipe, data) = indexed
        return run_case(binary, recipe, data, deep=(i % 7 == 0))

    with ThreadPoolExecutor(max_workers=8) as pool:
        for failure in pool.map(work, enumerate(all_cases)):
            if failure:
                failures.append(failure)
    print(f"cases: {len(all_cases)}, failures: {len(failures)}")
    for failure in failures[:50]:
        print("FAIL", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
