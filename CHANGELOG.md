# Changelog

## Unreleased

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
  `probe` / `doctor` / `extract` with the same per-block
  flag override/inherit and stored-plain evidence rules as LZ4.
  Non-standard extensions (LZHAM, zstd) are detected and reported
  with evidence; decoding is tracked in `docs/ROADMAP.md`. Synthetic LZMA
  fixtures (table, data, mixed flags, inherit, corrupt) in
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
  unsupported, block flags overriding global, zero inheriting)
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
  codes queued ahead of wider format coverage

## 0.1.0 — December season milestone

- UnityFS header, block-table and directory parsers
- Pure-MoonBit LZ4 block decompression
- Diagnostics engine with six verdicts and JSON/text reports
- Fake-header repair (prefix stripping, declared-size patching)
- CLI: `inspect`, `verify`, `repair`, `extract`
- Node extraction for uncompressed and LZ4 blocks
- 16 synthetic-fixture tests covering healthy, LZ4, fake-header,
  truncated, corrupt, end-placed-table and v7-aligned bundles
