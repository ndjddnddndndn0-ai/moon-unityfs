# Changelog

## Unreleased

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
