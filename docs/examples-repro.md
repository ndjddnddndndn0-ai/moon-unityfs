# Reproducing the example bundles

The `examples/*.bundle` files are synthetic: every byte is constructed
by `tools/make_fixtures.py` / `tools/make_lzma_fixtures.py`, no game
assets involved. The four non-LZMA examples are committed; the LZMA
examples are regenerable and git-ignored. Regenerate all locally:

```sh
python3 tools/make_fixtures.py
python3 tools/make_lzma_fixtures.py
```

This produces eight bundles covering the cases the diagnostics engine
distinguishes:

| File | Construction | Expected verdict |
|---|---|---|
| `healthy.bundle` | valid bundle, uncompressed block table | `ok` |
| `lz4-info.bundle` | valid bundle, LZ4-compressed block table | `ok` |
| `fake-header.bundle` | healthy bundle behind a junk prefix | `repairable-fake-header` |
| `truncated.bundle` | healthy bundle cut short | `damaged` |
| `lzma-info.bundle` | LZMA-compressed block table, plain data block | `ok` |
| `lzma-data.bundle` | plain block table, LZMA-compressed data block | `ok` |
| `lzma-mixed.bundle` | LZMA table; LZMA + LZ4 + plain blocks | `ok` |
| `lzma-zero-flag.bundle` | LZMA table; zero-flag block whose bytes are an LZMA stream | `damaged` verdict, doctor `failed` (zero bits = stored uncompressed; compressed size != uncompressed size is an error, never trial-decoded) |

Verify each one (`verify` exits 1 for every non-`ok` verdict,
including `repairable-fake-header`):

```sh
moon build --target native cmd/main
for f in examples/*.bundle; do
  echo "== $f"
  _build/native/debug/build/cmd/main/main.exe verify "$f" || true
done
```

Repair the fake-header example and re-verify the result:

```sh
_build/native/debug/build/cmd/main/main.exe repair examples/fake-header.bundle fixed.bundle
_build/native/debug/build/cmd/main/main.exe verify fixed.bundle   # ok
```

The same constructions back the test fixtures in
`moon-unityfs_test.mbt` and `lzma_test.mbt`; see `docs/test-cases.md`
for the mapping from real-world failure modes to fixtures.
