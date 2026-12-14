# Changelog

## 0.1.0 — December season milestone

- UnityFS header, block-table and directory parsers
- Pure-MoonBit LZ4 block decompression
- Diagnostics engine with six verdicts and JSON/text reports
- Fake-header repair (prefix stripping, declared-size patching)
- CLI: `inspect`, `verify`, `repair`, `extract`
- Node extraction for uncompressed and LZ4 blocks
- 16 synthetic-fixture tests covering healthy, LZ4, fake-header,
  truncated, corrupt, end-placed-table and v7-aligned bundles
