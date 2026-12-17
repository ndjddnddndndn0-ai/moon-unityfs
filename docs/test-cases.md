# Test cases: failure modes → fixtures

Every fixture is synthetic and generated in code
(`moon-unityfs_test.mbt`, `tools/make_fixtures.py`); no game
assets. Each case exists because the corresponding failure mode
shows up in real bundles — see `docs/field-notes.md` for the
ranked list and the survey behind it.

| Real-world failure mode | Fixture construction | Expected result |
|---|---|---|
| Healthy bundle, uncompressed block table | `healthy.bundle` / in-code equivalent | verdict `ok`, structure finding only |
| LZ4-compressed block table (the common case: all 11,629 plaintext bundles in the deep scan are LZ4HC) | `lz4-info.bundle` | verdict `ok`, block table decoded by the pure-MoonBit LZ4 decoder |
| LZMA-compressed block table (compression type 1, 5–15% of batches) | `lzma-info.bundle` / in-code fixture | verdict `ok`, block table and directory decoded by the pure-MoonBit LZMA1 decoder; plain zero-flag block read as stored uncompressed |
| LZMA-compressed data block | `lzma-data.bundle` / in-code fixture | doctor `ok`, extract returns the exact payload |
| Mixed per-block flags (LZMA + LZ4 + plain under an LZMA table) | `lzma-mixed.bundle` / in-code fixture | all three blocks `ok`, extract concatenates exactly |
| Zero block flags under a compressed header | `lzma-zero-flag.bundle` / in-code fixtures | block read as stored uncompressed (header bits describe the table only); a plain payload that happens to decode as the header method is extracted byte-for-byte, and a short zero-flag block is `damaged` / doctor `failed`, never silently transformed |
| Corrupt LZMA stream (block or table) | in-code fixtures | doctor `failed` / `BLOCKS_INFO_UNREADABLE` error finding (verdict `damaged`), never a panic; a table that decompresses but does not parse is `E_BLOCKS_INFO_PARSE` instead |
| Fake-header prefix (junk bytes before the signature; measured 1–78 bytes in the wild) | `fake-header.bundle` | verdict `repairable-fake-header`; `repair` strips the prefix and re-diagnosis returns `ok` |
| Truncation / half-downloaded bundle | `truncated.bundle` | verdict `damaged`, size/range findings name the inconsistency instead of a decompression error |
| End-placed block table (flag `0x80`) | in-code fixture | block table read from the file tail, data stream starts after the header |
| Format v7+ 16-byte header alignment | in-code fixture | header padding skipped by rule, not by search |
| Node range outside the data stream | in-code fixture | error finding on the node, bundle refused for extraction |
| Unsafe node paths (traversal / absolute / duplicate / empty) | in-code fixtures | path-safety findings; extraction skips unsafe nodes |
| Corrupt block table / illegal counts | in-code fixtures | parse failure converted to a finding, never a panic |
| Legacy containers (UnityWeb / UnityRaw / UnityArchive) | in-code fixtures | verdict `legacy-format`, not `not-unityfs` |
| UnityWebData container (WebGL `.data`, embedded bundle at a directory offset) | in-code fixtures (`webdata_test.mbt`) | verdict from the embedded bundle (`ok`), `WEBDATA_CONTAINER` finding; `repair` refuses to strip the directory; malformed directory is `damaged` |
| No signature at all | in-code fixture | verdict `not-unityfs` |
| Decoy signature in fake header | in-code fixture (`audit_test.mbt`) | candidate scoring picks the real header in every command; verdict `repairable-fake-header`, extract exact |
| Two-segment splice | in-code fixture | verdict `damaged` with `SPLICE_HEADERS` in inspect/probe; extract and repair refuse |
| Nested bundle in node payload | in-code fixture | signature inside the data region is not a splice; verdict `ok`, repair is identity |
| Garbage around a bundle | in-code fixture | verdict `ok-with-warnings` (not a repairable claim repair would contradict); extract/repair refuse trailing bytes |
| Declared size 0 / negative / sub-header | in-code fixture | verdict `damaged` (`E_DECLARED_SIZE`); extract refuses, repair will not patch it into legitimacy |
| Legacy signature without NUL / with embedded UnityFS | in-code fixture | no-NUL text is `not-unityfs`; NUL legacy wins over embedded `UnityFS`, repair refusal names legacy |
| gzip shell (stored, signature visible) | in-code fixture | named `E_GZIP_SHELL` in inspect/probe/doctor/scan, verdict `not-unityfs`; extract/repair refuse, unwrapping tracked |
| Node path rule parity | in-code fixture | drive/backslash/colon/empty/dot segments unsafe in diagnose and extract; `.../x`, `a..b` safe; `./a.txt` duplicates `a.txt`; file/dir prefix conflict flagged |
| Unknown node flags | in-code fixture | warning finding, JSON node `flags` field |
| Unsupported block-table or data-block method (zstd/LZHAM/unknown) | in-code fixtures | unsupported finding naming the method in inspect/probe/doctor/scan and the extract/repair refusals |
| LZ4 trailing token / empty LZMA stream | in-code fixture | exact consumption rejects trailing tokens; valid empty LZMA (alone and no-size) decodes and extracts an empty node |
| Total expansion over 512 MiB | in-code fixture | warning finding; extract refuses by name, doctor stops at the cap |
| CLI strictness and target safety | `tools/cli_checks.py` | unknown flags/surplus args exit 2, `--help` exit 0 only in exact forms, `--` dash operands, non-`ok` verdicts exit 1 (repair warnings included), scan `--jsonl` stdout pure (FIFO/broken/non-UTF-8 skipped on stderr, legit U+FFFD names scanned), extract hardlink/FIFO/input-overwrite targets refused and unsafe nodes do not poison duplicates, repair symlink/hardlink/FIFO outputs refused, parent chain created, inputs at or above 2 GiB refused |
| Illegal header compression bits (half-encrypted header) | in-code fixtures (`codes_test.mbt`) | verdict `damaged`, `E_FLAGS_INVALID`; with a size mismatch also `E_ENCRYPTED_HEADER` |
| Stable error codes for batch tooling | registry tests (`codes_test.mbt`) | every finding resolves to a unique `E_`/`I_`/`OK_` code; `scan` histogram branches on causes |

## Tracked extensions (reported, scheduled)

- Half-encrypted headers: illegal compression bits plus a
  declared-size mismatch report `E_ENCRYPTED_HEADER` (fixtures
  in `codes_test.mbt`); subtler variants whose fields stay
  plausible are not separable statically and are reported as
  the structural findings they produce.
- 40-byte shells are covered by generic fake-header stripping
  (any junk prefix, candidate-scored); gzip-shell unwrapping
  before signature search is tracked in `docs/ROADMAP.md`.
- Two-segment splices: candidate scoring (shared by all
  commands) separates the segments, the verdict is `damaged`
  with a splice finding, and extract/repair refuse to
  legitimise a splice (regression in `audit_test.mbt`).
- LZHAM (type 4) / zstd (type 5) payloads: named, flagged
  unsupported, refused by extract; decoding tracked in
  `docs/ROADMAP.md`.

Run everything:

```sh
moon test                      # 92 tests
python3 tools/cli_checks.py    # CLI args/exit codes/scan/extract safety
python3 tools/make_fixtures.py # regenerate examples/*.bundle
python3 tools/make_lzma_fixtures.py # regenerate LZMA examples
```
