#!/usr/bin/env python3
"""CLI regression checks for moon-unityfs.

Covers what `moon test` cannot: strict argument parsing, exit
codes, scan --jsonl purity (skipped entries on stderr, FIFO /
device / broken-link / non-UTF-8 names skipped without hanging),
extract target safety (hardlink and FIFO targets refused,
output parent chain created), and output formatting (no trailing
blank line, no double slashes).

Usage: python3 tools/cli_checks.py [path-to-cli-binary]
Exit code 0 means every check passed.
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else (
    "_build/native/debug/build/cmd/main/main.exe"
))
ROOT = tempfile.mkdtemp(prefix="moon-unityfs-cli-")
FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print(f"ok   {name}")
    else:
        print(f"FAIL {name}: {detail}")
        FAILURES.append(name)


def run(args, timeout=20, cwd=None):
    p = subprocess.run([BIN] + args, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def cstr(s):
    return s.encode() + b"\x00"


def bundle(nodes=((0, 14, 4, "a.bin"), (14, 8, 0, "b.resS")),
           stream=b"HELLO-CAB-DATARESSDATA", block_flags=0):
    info = bytearray(16)
    info += struct.pack(">IIIH", 1, len(stream), len(stream), block_flags)
    info += struct.pack(">I", len(nodes))
    for off, size, flags, path in nodes:
        info += struct.pack(">qqI", off, size, flags) + cstr(path)
    header = cstr("UnityFS") + struct.pack(">I", 6) + cstr("5.x.x") \
        + cstr("2019.4.9f1")
    total = len(header) + 20 + len(info) + len(stream)
    header += struct.pack(">qIII", total, len(info), len(info), 0x40)
    return header + bytes(info) + stream


HEALTHY = bundle()
healthy_path = os.path.join(ROOT, "healthy.bundle")
with open(healthy_path, "wb") as f:
    f.write(HEALTHY)
warn_path = os.path.join(ROOT, "warn.bundle")
with open(warn_path, "wb") as f:
    f.write(bundle(nodes=()))
fake_path = os.path.join(ROOT, "fake.bundle")
with open(fake_path, "wb") as f:
    f.write(b"JUNKJUNK" + HEALTHY)
legacy_path = os.path.join(ROOT, "legacy.bundle")
with open(legacy_path, "wb") as f:
    f.write(b"UnityWeb\x00junk")

# --- strict arguments ---
for args in ([], ["bogus", "x"], ["inspect"], ["inspect", healthy_path, "extra"],
             ["inspect", healthy_path, "--bogus"], ["verify", healthy_path, "--json"],
             ["repair", "only-one"], ["extract", healthy_path],
             ["scan", ROOT, "--json"], ["doctor", healthy_path, "--jsonl"],
             ["inspect", "--json"], ["repair", healthy_path, "out", "extra"]):
    rc, out, err = run(args)
    check(f"usage error {args}", rc == 2, f"rc={rc} out={out!r} err={err!r}")
for args in (["--help"], ["-h"], ["help"], ["inspect", "--help"]):
    rc, out, err = run(args)
    check(f"help {args} rc0", rc == 0 and "usage:" in out, f"rc={rc}")

# --- exit codes ---
for cmd, path, want in (
        ("inspect", healthy_path, 0), ("verify", healthy_path, 0),
        ("probe", healthy_path, 0), ("doctor", healthy_path, 0),
        ("inspect", warn_path, 1), ("verify", warn_path, 1),
        ("probe", warn_path, 1),
        ("inspect", fake_path, 1), ("verify", fake_path, 1),
        ("probe", fake_path, 1),
        ("inspect", legacy_path, 1), ("verify", legacy_path, 1),
        ("probe", legacy_path, 1), ("doctor", legacy_path, 1)):
    rc, out, err = run([cmd, path])
    check(f"{cmd} {os.path.basename(path)} rc={want}", rc == want,
          f"rc={rc} out={out!r}")

# --- output formatting ---
rc, out, err = run(["inspect", healthy_path])
check("inspect no trailing blank line",
      out.endswith("checks passed\n") and not out.endswith("\n\n"), repr(out[-40:]))
outdir = os.path.join(ROOT, "out") + "/"
rc, out, err = run(["extract", healthy_path, outdir])
check("extract single slash paths",
      rc == 0 and "//" not in out and "wrote " in out, f"rc={rc} out={out!r}")
check("extract wrote exact bytes",
      open(os.path.join(ROOT, "out", "a.bin"), "rb").read() == b"HELLO-CAB-DATA")

# --- extract parent chain ---
deep = os.path.join(ROOT, "a", "b", "c")
rc, out, err = run(["extract", healthy_path, deep])
check("extract creates parent chain",
      rc == 0 and os.path.isfile(os.path.join(deep, "a.bin")),
      f"rc={rc} out={out!r} err={err!r}")

# --- extract hardlink / FIFO targets refused, victim intact ---
victim = os.path.join(ROOT, "victim.txt")
with open(victim, "wb") as f:
    f.write(b"VICTIM")
linkdir = os.path.join(ROOT, "linkout")
os.makedirs(linkdir)
os.link(victim, os.path.join(linkdir, "a.bin"))
rc, out, err = run(["extract", healthy_path, linkdir])
check("extract hardlink target refused",
      rc == 1 and open(victim, "rb").read() == b"VICTIM"
      and "hardlink" in out, f"rc={rc} out={out!r}")
fifodir = os.path.join(ROOT, "fifoout")
os.makedirs(fifodir)
os.mkfifo(os.path.join(fifodir, "a.bin"))
rc, out, err = run(["extract", healthy_path, fifodir], timeout=10)
check("extract FIFO target refused without hanging",
      rc == 1 and "non-regular" in out, f"rc={rc} out={out!r}")

# --- scan: jsonl purity, non-regular skipped, no hang ---
scandir = os.path.join(ROOT, "scan")
os.makedirs(os.path.join(scandir, "real"))
shutil.copy(healthy_path, os.path.join(scandir, "real", "ok.bundle"))
os.mkfifo(os.path.join(scandir, "pipe.bundle"))
os.symlink(os.path.join(scandir, "real"), os.path.join(scandir, "linkdir"))
os.symlink(os.path.join(scandir, "missing"), os.path.join(scandir, "broken.bundle"))
fd = os.open(os.path.join(os.fsencode(scandir), b"bad-\xff.bundle"),
             os.O_CREAT | os.O_WRONLY)
os.write(fd, HEALTHY)
os.close(fd)
rc, out, err = run(["scan", scandir + "/", "--jsonl"], timeout=10)
lines = [l for l in out.splitlines() if l.strip()]
try:
    parsed = [json.loads(l) for l in lines]
    pure = True
except Exception:
    parsed, pure = [], False
check("scan --jsonl stdout is pure JSONL", rc == 0 and pure,
      f"rc={rc} out={out!r}")
check("scan skipped entries on stderr",
      "skipped" in err and "skipped" not in out, f"err={err!r}")
check("scan paths have no double slash",
      all("//" not in p.get("path", "") for p in parsed), repr(parsed))

# --- >2 GiB input refused by name (sparse file) ---
big = os.path.join(ROOT, "big.bundle")
with open(big, "wb") as f:
    f.write(HEALTHY)
    f.truncate(2 * 1024 * 1024 * 1024 + 1)
rc, out, err = run(["inspect", big], timeout=10)
check(">2GiB inspect refused rc2 naming the limit",
      rc == 2 and "2 GiB" in err, f"rc={rc} err={err!r}")

# --- help is exact-form only; -- separator and dash filenames ---
for args in (["inspect", healthy_path, "extra", "--help"],
             ["inspect", healthy_path, "--bogus", "--help"],
             ["--help", "extra"], ["help", "inspect", "extra"],
             ["bogus", "--help"], ["inspect", "--help", "extra"]):
    rc, out, err = run(args)
    check(f"help surplus {args} rc2", rc == 2, f"rc={rc} out={out!r}")
for args in (["help", "inspect"], ["probe", "-h"]):
    rc, out, err = run(args)
    check(f"help form {args} rc0", rc == 0 and "usage:" in out, f"rc={rc}")
dashdir = os.path.join(ROOT, "dash")
os.makedirs(dashdir)
for name in ("-weird.bundle", "--weird.bundle"):
    with open(os.path.join(dashdir, name), "wb") as f:
        f.write(HEALTHY)
for args in (["verify", "--", "--weird.bundle"],
             ["verify", "--weird.bundle"],
             ["verify", "-weird.bundle"],
             ["inspect", "--weird.bundle", "--json"]):
    rc, out, err = run(args, cwd=dashdir)
    check(f"dash operand {args} rc0", rc == 0, f"rc={rc} out={out!r} err={err!r}")

# --- extract: unsafe first node does not poison the safe duplicate ---
dupdir = os.path.join(ROOT, "dotdup")
os.makedirs(dupdir)
dup_path = os.path.join(dupdir, "in.bundle")
with open(dup_path, "wb") as f:
    f.write(bundle(nodes=((0, 4, 4, "./a.txt"), (4, 4, 4, "a.txt")),
                   stream=b"AAAABBBB"))
rc, out, err = run(["extract", dup_path, os.path.join(dupdir, "out")])
check("extract unsafe-first writes safe duplicate rc1",
      rc == 1 and open(os.path.join(dupdir, "out", "a.txt"), "rb").read() == b"BBBB",
      f"rc={rc} out={out!r}")

# --- extract: node overwriting the input file is refused ---
selfdir = os.path.join(ROOT, "selfout")
os.makedirs(selfdir)
self_bundle = bundle(nodes=((0, 4, 4, "in.bundle"), (4, 4, 4, "good")),
                     stream=b"01234567")
self_path = os.path.join(selfdir, "in.bundle")
with open(self_path, "wb") as f:
    f.write(self_bundle)
rc, out, err = run(["extract", self_path, selfdir])
check("extract refuses overwriting input, writes other node rc1",
      rc == 1 and open(self_path, "rb").read() == self_bundle
      and open(os.path.join(selfdir, "good"), "rb").read() == b"4567"
      and "input" in out,
      f"rc={rc} out={out!r}")

# --- repair: output-side safety (symlink/hardlink/FIFO) ---
repdir = os.path.join(ROOT, "repair-out")
os.makedirs(repdir)
victim = os.path.join(repdir, "victim")
with open(victim, "wb") as f:
    f.write(b"VICTIM")
os.symlink(victim, os.path.join(repdir, "link.bundle"))
rc, out, err = run(["repair", fake_path, os.path.join(repdir, "link.bundle")])
check("repair symlink output refused, victim intact",
      rc == 2 and open(victim, "rb").read() == b"VICTIM",
      f"rc={rc} out={out!r} err={err!r}")
os.link(victim, os.path.join(repdir, "hard.bundle"))
rc, out, err = run(["repair", fake_path, os.path.join(repdir, "hard.bundle")])
check("repair hardlink output refused, victim intact",
      rc == 2 and open(victim, "rb").read() == b"VICTIM",
      f"rc={rc} out={out!r} err={err!r}")
os.mkfifo(os.path.join(repdir, "fifo.bundle"))
rc, out, err = run(["repair", fake_path, os.path.join(repdir, "fifo.bundle")],
                   timeout=10)
check("repair FIFO output refused without hanging", rc == 2,
      f"rc={rc} out={out!r} err={err!r}")
os.symlink(os.path.join(repdir, "fifo.bundle"),
           os.path.join(repdir, "fifo-link.bundle"))
rc, out, err = run(["repair", fake_path,
                    os.path.join(repdir, "fifo-link.bundle")], timeout=10)
check("repair symlink-to-FIFO output refused without hanging", rc == 2,
      f"rc={rc} out={out!r} err={err!r}")
os.symlink(os.path.join(repdir, "created.bundle"),
           os.path.join(repdir, "broken.bundle"))
rc, out, err = run(["repair", fake_path, os.path.join(repdir, "broken.bundle")])
check("repair broken-symlink output refused, target not created",
      rc == 2 and not os.path.exists(os.path.join(repdir, "created.bundle")),
      f"rc={rc} out={out!r} err={err!r}")

# --- repair: warnings verdict exits 1, output still written ---
warn_out = os.path.join(repdir, "warn-fixed.bundle")
rc, out, err = run(["repair", warn_path, warn_out])
check("repair warnings verdict rc1 with output written",
      rc == 1 and "ok-with-warnings" in out and os.path.isfile(warn_out),
      f"rc={rc} out={out!r}")

# --- scan: legit U+FFFD filename scanned, non-UTF-8 skipped ---
ffdir = os.path.join(ROOT, "fffd")
os.makedirs(ffdir)
fd = os.open(os.path.join(os.fsencode(ffdir), "\ufffd.bundle".encode()),
             os.O_CREAT | os.O_WRONLY)
os.write(fd, HEALTHY)
os.close(fd)
with open(os.path.join(ffdir, "plain.bundle"), "wb") as f:
    f.write(HEALTHY)
fd = os.open(os.path.join(os.fsencode(ffdir), b"bad-\xff.bundle"),
             os.O_CREAT | os.O_WRONLY)
os.write(fd, HEALTHY)
os.close(fd)
rc, out, err = run(["scan", ffdir, "--jsonl"], timeout=10)
try:
    parsed = [json.loads(l) for l in out.splitlines() if l.strip()]
    ff_files = parsed[-1]["summary"]["files"]
except Exception:
    ff_files = -1
check("scan legit U+FFFD name counted, non-UTF-8 skipped on stderr",
      rc == 0 and ff_files == 2 and "skipped non-UTF-8" in err,
      f"rc={rc} files={ff_files} out={out!r} err={err!r}")

# --- naming: unsupported block in probe/scan, gzip in probe/doctor ---
zstd_path = os.path.join(ROOT, "zstd-block.bundle")
with open(zstd_path, "wb") as f:
    f.write(bundle(block_flags=5))
rc, out, err = run(["probe", zstd_path])
check("probe names zstd data block", "zstd" in out, f"out={out!r}")
zdir = os.path.join(ROOT, "zscan")
os.makedirs(zdir)
shutil.copy(zstd_path, os.path.join(zdir, "z.bundle"))
rc, out, err = run(["scan", zdir])
check("scan names zstd data block", "unsupported=zstd" in out, f"out={out!r}")
gzip_path = os.path.join(ROOT, "gzip.bundle")
with open(gzip_path, "wb") as f:
    f.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + HEALTHY)
for cmd in ("probe", "doctor"):
    rc, out, err = run([cmd, gzip_path])
    check(f"{cmd} names gzip shell E_GZIP_SHELL",
          rc == 1 and "E_GZIP_SHELL" in out, f"rc={rc} out={out!r}")

# --- exactly 2 GiB is refused (inputs must be under 2 GiB) ---
exact = os.path.join(ROOT, "exact2g.bundle")
with open(exact, "wb") as f:
    f.write(HEALTHY)
    f.truncate(2 * 1024 * 1024 * 1024)
rc, out, err = run(["inspect", exact], timeout=10)
check("exactly-2GiB inspect refused rc2 naming the limit",
      rc == 2 and "2 GiB" in err, f"rc={rc} err={err!r}")

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("all CLI checks passed")
