# Reproducing the example bundles

The `examples/*.bundle` files are synthetic: every byte is constructed
by `tools/make_fixtures.py`, no game assets involved. They are not
committed as binaries; regenerate them locally:

```sh
python3 tools/make_fixtures.py
```

This produces four bundles covering the cases the diagnostics engine
distinguishes:

| File | Construction | Expected verdict |
|---|---|---|
| `healthy.bundle` | valid bundle, uncompressed block table | `ok` |
| `lz4-info.bundle` | valid bundle, LZ4-compressed block table | `ok` |
| `fake-header.bundle` | healthy bundle behind a junk prefix | `repairable-fake-header` |
| `truncated.bundle` | healthy bundle cut short | `damaged` |

Verify each one:

```sh
moon build --target native cmd/main
for f in examples/*.bundle; do
  echo "== $f"
  _build/native/debug/build/cmd/main/main.exe verify "$f"
done
```

Repair the fake-header example and re-verify the result:

```sh
_build/native/debug/build/cmd/main/main.exe repair examples/fake-header.bundle fixed.bundle
_build/native/debug/build/cmd/main/main.exe verify fixed.bundle   # ok
```

The same constructions back the 16 test fixtures in
`moon-unityfs_test.mbt`; see `docs/test-cases.md` for the mapping from
real-world failure modes to fixtures.
