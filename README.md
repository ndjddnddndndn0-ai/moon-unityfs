# moon-unityfs

A pure-MoonBit toolkit for inspecting, diagnosing and repairing UnityFS
AssetBundle containers — the files Unity games ship as `.bundle`,
`.assetbundle` or `.unity3d`.

When a bundle will not open, the usual tools fail with a generic
"encrypted or corrupted" message. moon-unityfs answers the questions
that come before extraction:

- Is this really a UnityFS bundle, a legacy container, or something else?
- Is the header intact — or is there a fake-header prefix to strip?
- Do the declared sizes, the block table and the directory agree with
  the bytes actually present?
- Which blocks and files does the bundle claim to hold, and are their
  ranges inside the data stream?
- If the damage is mechanical (junk prefix, stale size field), can it
  be repaired without guessing?

## Quick start

Build the CLI (native target):

```sh
moon build --target native cmd/main
```

Inspect a bundle:

```sh
_build/native/debug/build/cmd/main/main.exe inspect examples/healthy.bundle
```

```
verdict: ok
file size: 224 bytes
signature offset: 0
header: format v6, player 5.x.x, unity 2019.4.9f1
declared size: 224, block table: 153 -> 153 bytes (none) at offset 49
blocks: 1 block(s), 22 -> 22 bytes
nodes: 2 file(s)
  CAB-0123456789abcdef0123456789abcdef  offset=0 size=14 [serialized]
  CAB-0123456789abcdef0123456789abcdef.resS  offset=14 size=8
findings:
  [ok] OK_STRUCTURE (STRUCTURE_OK): header, block table and directory checks passed
```

Machine-readable output and script-friendly verdicts:

```sh
BIN=_build/native/debug/build/cmd/main/main.exe
$BIN inspect examples/healthy.bundle --json
$BIN probe examples/healthy.bundle          # candidate headers + health sheet
$BIN probe examples/healthy.bundle --json
$BIN verify examples/healthy.bundle        # prints only the verdict
$BIN scan examples/                         # batch survey + histogram
$BIN scan examples/ --jsonl                 # one JSON object per file
$BIN doctor examples/healthy.bundle        # per-block health + failure pattern
$BIN doctor examples/healthy.bundle --json
```

Extract node payloads (uncompressed, LZ4 and LZMA blocks; damaged
bundles are refused, as are trailing bytes beyond 16-byte tail
padding and two-segment splices, so a first segment is never
written while a second is silently dropped; unsafe, duplicate,
symlink-escaping, hardlink or non-regular (FIFO/device) targets
make the command exit non-zero instead of silently writing a
subset — an unsafe node never blocks a later safe node of the
same normalised name, and a node that would overwrite the input
bundle itself is refused; the output directory's parent chain
is created; extraction streams block by block, so peak memory
is about one decompressed block plus per-node write buffers,
not the whole expanded stream):

```sh
$BIN extract examples/healthy.bundle out/
# wrote out/CAB-0123456789abcdef0123456789abcdef (14 bytes)
# wrote out/CAB-0123456789abcdef0123456789abcdef.resS (8 bytes)
```

Repair a fake-header bundle (writes a new file, never edits in
place; a pre-placed symlink/hardlink/FIFO output is refused
rather than written through, and a repaired bundle that still
carries warnings exits `1` with the output written):

```sh
$BIN repair examples/fake-header.bundle game.fixed.bundle
# - stripped 8 fake-header prefix bytes
# verdict after repair: ok
```

Exit codes: `0` the command's checks passed, `1` findings
remain, `2` usage or I/O error (unknown flags and surplus
arguments are usage errors; `--help` exits `0` only in its
exact forms — alone or right after a command — and `--`
separates operands that start with dashes, e.g.
`verify -- --weird.bundle`).
`inspect`/`verify`/`probe` exit `1` for every non-`ok` verdict
(`ok-with-warnings`, `repairable-fake-header`, `legacy-format`,
`damaged`, `not-unityfs`). `doctor` additionally decompresses
every block and exits `1` on failed or unsupported blocks, an
unknown pattern, or a `damaged`/`not-unityfs`/`legacy-format`
verdict, so a structurally `ok` bundle with an undecodable
block still fails `doctor`. `scan` is a survey and exits `0`
when the survey itself completed; skipped entries (non-regular
files, symlinked directories, non-UTF-8 names) are reported on
stderr so `--jsonl` stdout stays pure JSONL.

Limits: input files under 2 GiB (exactly 2 GiB and larger are
refused by name); `doctor`/`extract` expand at most 512 MiB of
block data in total and refuse or stop gracefully beyond that
(streaming extract keeps peak memory at about one block, so a
bundle at the cap extracts under a 1 GiB address-space limit);
candidate header scoring examines at most 1024 signatures in
the first 1 MiB and reports explicitly when that limit is hit.

## Library use

```moonbit nocheck
let report = @moon-unityfs.diagnose(bundle_bytes)
if report.has_errors() {
  println(report.to_text())
}
match @moon-unityfs.repair(bundle_bytes) {
  Ok(result) => println("repaired, verdict: \{result.verdict}")
  Err(msg) => println("cannot repair: \{msg}")
}
```

The parser never panics on malformed input: out-of-bounds reads raise
`ParseError`, and `diagnose` converts every failure into a finding.

## Verdicts

| Verdict | Meaning |
|---|---|
| `ok` | Header, block table and directory checks passed |
| `ok-with-warnings` | Readable, with non-fatal findings |
| `repairable-fake-header` | Junk bytes precede the signature and `repair` can strip them (no splice, no trailing bytes) |
| `damaged` | At least one error finding (truncation, bad ranges, splice, …) |
| `legacy-format` | UnityWeb / UnityRaw / UnityArchive container |
| `not-unityfs` | No UnityFS signature found |

A UnityWebData container (the WebGL `.data` file) is recognised
before the fake-header check: its directory is legitimate, the
embedded bundle is checked within its entry bounds, and `repair`
refuses to strip the directory.

## What is checked

- Signature location by candidate scoring, shared by every
  command: decoy signatures in a fake header lose to the real
  header, a second plausible header outside the chosen bundle's
  block-data region is a splice (`damaged`, extract/repair
  refuse), and a plausible signature inside the data region is a
  nested bundle in a node payload, not a segment. Legacy
  signatures need their NUL terminator and win over any embedded
  `UnityFS`; a gzip shell is named (`E_GZIP_SHELL`) and refused,
  never read as a fake header — unwrapping it is tracked in
  `docs/ROADMAP.md`, not implemented
- Header fields: format version, player/engine versions, declared
  size vs. actual size, block-table sizes, compression method
- Header alignment rules (format v7+ / engine 2019.4.15+ align the
  block table to 16 bytes) and end-placed block tables (flag `0x80`)
- Block-table placement from header flags, never guessed: `0x80`
  puts the block table at the end of file (its absence means
  head-placed; `0x40` only marks blocks+directory combined and
  does not decide placement), `0x200` aligns the data stream to
  16 bytes on engines from 2020.3.34/2021.3.2/2022.1.1 (older
  engines used the bit as an encryption marker, so it is
  version-gated and reported, never blindly applied). All
  alignment is relative to the bundle start, so fake-header
  prefixes and UnityWebData entry offsets cannot shift it. The
  data-stream start is computed from the actual block-table size,
  not a constant — in real batches it lands anywhere from 129
  (unaligned) to 816 depending on block count
- Block table and data-block decompression: uncompressed,
  LZ4/LZ4HC and LZMA (compression type 1), all decoded by
  pure-MoonBit decoders included in this package — LZMA block
  tables and LZMA data blocks get the same block-table and
  directory health checks as every other method. Each data
  block is decoded by its own flag bits only: zero bits mean
  stored uncompressed, and the header bits (which describe the
  block table) are never inherited, so a plain payload that
  happens to decode as the header method is returned raw
- Format versions 6–9: v9 block entries carry an explicit data
  offset per block (16-byte aligned, padding between blocks);
  block data is located by that offset, not by assuming
  contiguous packing
- Block sanity: counts, sizes, per-block compression, total data fit
- Directory sanity: node ranges inside the data stream, duplicate
  paths (normalised: `./a.txt` duplicates `a.txt`), file/directory
  prefix conflicts, empty paths, and unsafe paths by the same rule
  `extract` enforces (drive letters, backslashes, colons,
  empty/`.`/`..` segments; `.../x` and `a..b` are ordinary names).
  Unknown node flag bits warn, and JSON reports carry node flags.
  Duplicate/conflict detection is sort-based, so a 100k-node
  directory verifies in about a second (roughly 1.3 s
  measured, debug build)
- Encryption-related header flags, reported as information;
  illegal compression bits are an error, and with a declared-size
  mismatch they read as a half-encrypted header. A declared size
  that is non-positive or smaller than the header itself is
  `damaged` (`E_DECLARED_SIZE`); `extract` refuses it and
  `repair` will not legitimise it by patching
- Compression by name in every report: a zstd/LZHAM/unknown
  block table or data block is named in `inspect`, `probe`
  (`first_block`/`unsupported_blocks`/`error_codes`), `doctor`
  (pattern `unsupported`), `scan` (`unsupported_compression`)
  and the `extract`/`repair` refusals, not a generic
  unreadable-table error; a gzip shell is named `E_GZIP_SHELL`
  in `probe` and `doctor` too. A block table that decompresses
  but does not parse is `E_BLOCKS_INFO_PARSE`, distinct from
  one that does not decompress (`E_BLOCKS_INFO_UNREADABLE`)
- 46 stable error codes on every finding (`E_MAGIC`,
  `E_FILESIZE_MISMATCH`, `E_FLAGS_INVALID`, `E_BLOCK_SUM`,
  `E_NODE_OOB`, `E_TRUNCATED`, `E_ENCRYPTED_HEADER`, …) in text
  and JSON reports and `scan` output, so batch tooling branches
  on causes instead of message text

## Why this exists

The design comes from surveying real bundles at scale (47,494
`UnityFS` files retained locally, 11,636 deep-scanned; see
`docs/field-notes.md` for the full notes and their limits). Three
findings shape the tool:

- The container layer almost always parses; failure happens
  after the header. So diagnosis is layered — container, header,
  block table, blocks — and each layer reports separately
  instead of one "encrypted or corrupted" verdict.
- The commonest "won't open" causes are fake headers pushing the
  real header backwards (1–78 byte prefixes, 40-byte shells,
  gzip shells — named and refused today, unwrapping tracked —
  and two-segment splices) and half-encrypted headers whose
  fields were replaced. They look alike; the checks that
  separate them (`fileSize` consistency, `flags & 0x3F <= 5`
  (0–3 standard, 4–5 known extensions, above that illegal),
  block-size sums) run before any extraction is attempted.
- Block-table placement and data-stream alignment vary per
  bundle (`0x40`/`0x80`/`0x200` flags; data start measured from
  129 to 816). Everything is computed from the header, never
  hard-coded.

## Non-goals

- No asset deserialization (`extract` writes raw node payloads
  only; use AssetStudio/UnityPy after the container checks out)
- No decryption: UnityCN or custom encryption is detected and
  reported where flags reveal it, never guessed at
- Compression scope follows the UnityFS standard (uncompressed,
  LZMA, LZ4/LZ4HC), all decoded in full. The known extensions
  LZHAM (type 4) and zstd (type 5) are named in every report,
  flagged as unsupported findings, and refused by `extract`
  rather than misread; decoding them is tracked in
  `docs/ROADMAP.md`

## Development

```sh
moon test                      # 94 tests, all fixtures synthetic
python3 tools/cli_checks.py    # CLI args/exit codes/scan/extract safety
python3 tools/make_fixtures.py # regenerate examples/*.bundle
python3 tools/make_lzma_fixtures.py # regenerate LZMA examples
```

All test fixtures are generated in code (the `*_test.mbt` files
and `tools/make_fixtures.py` / `tools/make_lzma_fixtures.py`); no
game assets are needed or included. A mutation harness
(`tools/fuzz_mutations.py`, 6,000 cases: random bytes, per-length
truncation, field extremes, fake-header prefixes, block-table
flips) asserts no panics, no timeouts, legal verdicts and stable
error codes. Against a local corpus of official test bundles
(50 UnityFS files, counted only, never redistributed): 49 `ok`,
1 `ok-with-warnings` (one zstd-extension block reported
unsupported), 0 `damaged`; a second
2-file sample set is 2/2 `ok`.

## MoonBit ecosystem

moon-unityfs is written entirely in MoonBit and depends only on
the standard library — no FFI, no third-party packages — so it
builds anywhere the MoonBit toolchain runs (`moon build`,
`moon test`, `moon check --deny-warn`, all targets). The
library API (`inspect`, `probe`, `doctor`, `extract`, `repair`)
is plain MoonBit values in and out, ready to embed in other
MoonBit tools; the CLI in `cmd/main` is a thin shell over it.
CI runs the full test suite on Linux, macOS and Windows via
GitHub Actions (`.github/workflows/stable_check.yml`).

## License

Apache-2.0. See `LICENSE`.
