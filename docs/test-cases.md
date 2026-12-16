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
| LZMA-compressed block table (compression type 1, 5–15% of batches) | `lzma-info.bundle` / in-code fixture | verdict `ok`, block table and directory decoded by the pure-MoonBit LZMA1 decoder; plain zero-flag block passes via stored-plain evidence |
| LZMA-compressed data block | `lzma-data.bundle` / in-code fixture | doctor `ok`, extract returns the exact payload |
| Mixed per-block flags (LZMA + LZ4 + plain under an LZMA table) | `lzma-mixed.bundle` / in-code fixture | all three blocks `ok`, extract concatenates exactly |
| Zero block flags inheriting header LZMA | `lzma-inherit.bundle` / in-code fixture | block decoded as LZMA, doctor/extract `ok` |
| Corrupt LZMA stream (block or table) | in-code fixtures | doctor `failed` / `BLOCKS_INFO_UNREADABLE` finding, never a panic |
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

## Not covered yet (known gaps)

From the field notes, in the order they bite:

- Half-encrypted headers: detection via `fileSize`/`flags`
  legality is partially in place through size and flag checks;
  a dedicated `E_ENCRYPTED_HEADER` verdict is queued
  (`docs/ROADMAP.md`).
- 40-byte shell and gzip shell unwrapping before signature
  search.
- Two-segment splices (`objects=0` with a second segment).
- LZHAM / zstd payloads (non-standard extensions): detected and
  reported with evidence; decoding tracked in `docs/ROADMAP.md`.

Run everything:

```sh
moon test                      # 51 tests
python3 tools/make_fixtures.py # regenerate examples/*.bundle
python3 tools/make_lzma_fixtures.py # regenerate LZMA examples
```
