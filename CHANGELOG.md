# Changelog

## Unreleased

- Scrubbed engine version ("0.0.0", version stamping disabled)
  no longer forces flag 0x200 to the old encryption-marker
  reading: format v8+ dates the writer to the padding era, so
  the data start aligns as written. Real-corpus bundles of
  this shape previously read every block early (doctor
  reported whole-file encryption) and invented trailing
  bytes; they now diagnose `ok` with healthy blocks. Scrubbed
  v7 and older keep the conservative no-shift reading.
  Tests 92 -> 94; the mutation harness gained a scrubbed-v8
  seed (6,000 cases, 0 failures).

- 50-round judge audit, remaining rounds: extract no longer
  lets an unsafe node poison duplicate detection (`./a.txt`
  before `a.txt` writes the safe node, exit 1) and refuses a
  node that would overwrite the input bundle; extract streams
  block by block (`extract_stream`), so peak memory is about
  one decompressed block instead of several times the whole
  expansion — a 512 MiB-cap bundle extracts under a 1 GiB
  address-space limit without crashing, and partial files are
  removed when a later block fails. Repair output gets
  extract-grade safety (pre-placed symlink (broken ones included)/hardlink/FIFO
  outputs refused, never written through or hung on; a
  non-ok repair verdict prints its findings, so a remaining
  zstd/LZHAM block is named in the repair report too and a
  warnings verdict after repair exits 1. Scan probes
  replacement-character names with lstat, so a legit U+FFFD
  filename is surveyed while non-UTF-8 names still skip on
  stderr. `E_BLOCKS_INFO_PARSE` now fires for real (table
  decompresses but does not parse, vs `E_BLOCKS_INFO_UNREADABLE`
  for decompression failure), so all 46 codes are triggerable.
  Help is exact-form only (surplus arguments with `--help`
  exit 2) and `--` separates dash-leading operands
  (`--weird.bundle`). Unsupported methods are named in every
  report: unknown block-table refusals say unsupported,
  probe/scan name zstd/LZHAM/unknown data blocks, and gzip
  shells read `E_GZIP_SHELL` in probe/doctor. Docs state the
  measured 100k-node verify time (about a second, debug) and
  the under-2-GiB input bound exactly. Tests 85 -> 92, plus
  expanded `tools/cli_checks.py` regressions.

- 50-round judge audit fixes (16 items): one candidate-scoring
  header selection shared by diagnose/inspect/verify/probe/
  doctor/extract/scan/repair (decoy signatures lose to the real
  header, splices are `damaged` with a splice finding and
  extract/repair refuse, nested payload signatures are not
  splices, candidate scoring caps at 1024 signatures with a
  table-decompression cache/budget and says so when hit);
  extract refuses trailing bytes beyond 16-byte tail padding;
  non-positive/sub-header declared sizes are `damaged` and never
  patched into legitimacy; legacy signatures require NUL and win
  over embedded UnityFS; gzip shells are named (`E_GZIP_SHELL`)
  and refused, unwrapping tracked; scan `--jsonl` keeps stdout
  pure (skipped non-regular/broken/non-UTF-8 entries on stderr,
  no FIFO hangs); extract refuses hardlink/FIFO targets and
  creates the output parent chain; node-path safety, duplicate
  (normalised) and prefix-conflict checks share extract's rule
  and are sort-based (100k nodes verify in about a second,
  roughly 1.3 s measured in a debug build);
  strict CLI arguments (`--help` exits 0, unknown flags/surplus
  operands exit 2) and exit codes aligned with the README
  (non-`ok` verdicts exit 1 for inspect/verify/probe, scan
  surveys exit 0); unsupported block-table methods are named in
  inspect/doctor/extract; unknown node flags warn and JSON
  carries node flags; LZ4 consumption is exact (trailing tokens
  rejected — reference corpus has no endmark blocks); valid
  empty LZMA streams decode and extract empty nodes; WebData
  probe locates end-placed tables within entry bounds;
  doctor/extract total expansion caps at 512 MiB and inputs
  at or above 2 GiB are refused by name (under 2 GiB only). Stable codes 38 -> 46,
  tests 67 -> 85, plus `tools/cli_checks.py` CLI regressions.
  Reference corpus unchanged: 48 ok + 2 ok-with-warnings +
  0 damaged, second set 2/2 ok.

- Second judge-perspective sweep (10 rounds): `repair` refuses
  same-file aliases (`./x`, symlink/hardlink) instead of editing
  in place; `extract` refuses node paths escaping through a
  pre-existing symlink and reports bundle-shaped write failures
  (file/dir prefix conflicts, over-long names) as incomplete
  extraction instead of aborting; `scan` does not follow
  symlinked directories (link cycles); LZMA streams with a long
  unread tail past the stream end are reported damaged instead
  of silently accepted. Tests 66 -> 67.

- Judge-perspective audit hardening: 16-byte alignment is now
  relative to the bundle start (fake-header prefixes and
  UnityWebData entry offsets no longer shift the block table or
  data stream); flag 0x200 is engine-version-gated; repair is
  candidate-aware and refuses splices, decoy headers, truncation
  and trailing garbage instead of legitimising them; LZ4 length
  accumulation is overflow-proof with an early output cap;
  declared sizes are range-checked in Int64 before any Int32
  conversion; size caps are enforced before decompression;
  unreadable block tables are `damaged`; stored-uncompressed
  blocks must match sizes exactly (no silent truncation); block
  tables must be consumed exactly; v9 offsets are checked for
  alignment/order/overlap; unknown format versions and unknown
  flag bits are reported, never guessed; zstd (type 5) is named
  alongside LZHAM (type 4) as a reported-but-not-decoded
  extension; doctor has an `unsupported` pattern and non-zero
  exit; extract exits non-zero on unsafe/duplicate paths; node
  and entry paths decode as UTF-8. Tests 58 -> 66, fuzz 6,000/0,
  reference corpus 48 ok + 2 ok-with-warnings + 0 damaged

- Fix: data blocks are now decoded by their own flag bits only.
  Zero bits mean stored uncompressed; the header compression
  bits describe the block table and are no longer inherited by
  `extract` / `doctor` / `probe`, and the trial-decode
  stored-plain fallback is gone. Previously a legal uncompressed
  payload that happened to decode as the header method was
  silently transformed. Regression test covers a zero-flag
  payload that is a valid LZ4 stream under an LZ4-table header;
  the old inherit fixture is now `lzma-zero-flag.bundle`
  (doctor `failed`, extract refuses)

- Stable error codes: a registry (`codes.mbt`) maps every finding
  to an `E_`/`I_`/`OK_` code (`E_MAGIC`, `E_FILESIZE_MISMATCH`,
  `E_FLAGS_INVALID`, `E_BLOCK_SUM`, `E_NODE_OOB`, `E_TRUNCATED`,
  `E_ENCRYPTED_HEADER`, …) carried alongside the legacy code in
  text/JSON reports, `Report::error_codes()`, and `scan`
  lines plus an `error_codes` histogram. Illegal header
  compression bits (>5) are now `damaged` instead of a
  header-only warning, and with a declared-size mismatch they
  are reported as a half-encrypted header. The mutation harness
  asserts every emitted finding resolves to a registered code

- UnityWebData container recognition: a WebGL `.data` file
  (`UnityWebData1.0` directory + embedded `data.unity3d` bundle) is
  a legitimate container, not a fake header. `diagnose` / `probe` /
  `scan` now parse the little-endian directory, check the embedded
  bundle within its entry bounds, and report a `WEBDATA_CONTAINER`
  finding; a malformed directory is `damaged` (`WEBDATA_PARSE`), a
  container without a bundle warns. `repair` refuses to strip the
  directory. On the local reference corpus the one Web bundle moved
  from `repairable-fake-header` to `ok`

- LZMA support, end to end: pure-MoonBit LZMA1 range-coder decoder
  (`lzma.mbt`, no external library or FFI) for the `.lzma` alone
  stream Unity writes (properties byte + dictionary size +
  uncompressed-size field; the size-field-less variant is also
  recognised). LZMA block tables now decode for full block-table
  and directory health checks, and LZMA data blocks decode in
  `probe` / `doctor` / `extract`, each block decoded by its
  own flag bits (zero bits: stored uncompressed).
  Non-standard extensions (LZHAM, zstd) are detected and reported
  with evidence; decoding is tracked in `docs/ROADMAP.md`. Synthetic LZMA
  fixtures (table, data, mixed flags, zero-flag, corrupt) in
  `lzma_test.mbt`, regenerable example bundles via
  `tools/make_lzma_fixtures.py`

- Format version 9 support: block-table entries carry an explicit
  i64 data offset (blocks are 16-byte aligned, padding between
  them). `diagnose` / `probe` / `doctor` / `extract` all locate
  block data by that offset instead of assuming contiguous
  packing; earlier versions keep cumulative offsets. On a local
  reference corpus of latest-engine bundles this turned every
  v9 package from damaged / ok-with-warnings (directory misread
  as empty, multi-block tables unparsable) into ok. Report JSON
  gains a per-block `offset` field
- `tools/fuzz_mutations.py`: deterministic mutation harness
  (truncation, fake headers 1..128, field extremes, byte flips,
  random garbage) asserting no crashes and legal verdicts

- `doctor` command: per-block decompression health (ok / failed /
  unsupported, per-block flag bits, zero bits uncompressed)
  with failure-pattern classification — first-only, last-only,
  all, scattered, none — text and JSON

- `scan` command: recursive directory survey at header +
  block-table level (no asset data), one line per file (text or
  JSONL) plus verdict/compression/placement histogram

- `probe` command: every `UnityFS` candidate in the first 4 KiB
  scored as a potential real header (size consistency, legal
  compression bits, parsable block table), health sheet with
  block-table placement, data start, block-sum assertion and
  first-block status, text and JSON

- Documentation: field notes from large-scale bundle surveys
  (`docs/field-notes.md`), example reproduction guide
  (`docs/examples-repro.md`), test-case mapping
  (`docs/test-cases.md`)
- README: block-table placement flags (`0x40`/`0x80`/`0x200`) and
  computed data-stream start documented
- Roadmap: `probe` / `scan` / `doctor` commands and stable error

## 0.1.0 — December season milestone

- UnityFS header, block-table and directory parsers
- Pure-MoonBit LZ4 block decompression
- Diagnostics engine with six verdicts and JSON/text reports
- Fake-header repair (prefix stripping, declared-size patching)
- CLI: `inspect`, `verify`, `repair`, `extract`
- Node extraction for uncompressed and LZ4 blocks
- 16 synthetic-fixture tests covering healthy, LZ4, fake-header,
  truncated, corrupt, end-placed-table and v7-aligned bundles
