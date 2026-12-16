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
_build/native/debug/build/cmd/main/main.exe inspect game.bundle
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
  [ok] STRUCTURE_OK: header, block table and directory checks passed
```

Machine-readable output and script-friendly verdicts:

```sh
moon-unityfs inspect game.bundle --json
moon-unityfs probe game.bundle          # candidate headers + health sheet
moon-unityfs probe game.bundle --json
moon-unityfs verify game.bundle        # prints only the verdict
moon-unityfs scan bundles/             # batch survey + histogram
moon-unityfs scan bundles/ --jsonl     # one JSON object per file
moon-unityfs doctor game.bundle        # per-block health + failure pattern
moon-unityfs doctor game.bundle --json
```

Extract node payloads (uncompressed, LZ4 and LZMA blocks; damaged
bundles are refused, unsafe paths are skipped):

```sh
moon-unityfs extract game.bundle out/
# wrote out/CAB-0123456789abcdef0123456789abcdef (14 bytes)
```

Repair a fake-header bundle (writes a new file, never edits in place):

```sh
moon-unityfs repair game.bundle game.fixed.bundle
# - stripped 8 fake-header prefix bytes
# verdict after repair: ok
```

Exit codes: `0` healthy or repaired to healthy, `1` error findings
remain, `2` usage or I/O error.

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
| `repairable-fake-header` | Junk bytes precede the signature; `repair` strips them |
| `damaged` | At least one error finding (truncation, bad ranges, …) |
| `legacy-format` | UnityWeb / UnityRaw / UnityArchive container |

A UnityWebData container (the WebGL `.data` file) is recognised
before the fake-header check: its directory is legitimate, the
embedded bundle is checked within its entry bounds, and `repair`
refuses to strip the directory.
| `not-unityfs` | No UnityFS signature found |

## What is checked

- Signature location, including fake-header prefixes (junk bytes
  before the real signature, a common obfuscation in shipped games)
- Header fields: format version, player/engine versions, declared
  size vs. actual size, block-table sizes, compression method
- Header alignment rules (format v7+ / engine 2019.4.15+ align the
  block table to 16 bytes) and end-placed block tables (flag `0x80`)
- Block-table placement from header flags, never guessed: `0x40`
  combined info directly after the header, `0x80` block table at
  the end of file, `0x200` data stream aligned to 16 bytes. The
  data-stream start is computed from the actual block-table size,
  not a constant — in real batches it lands anywhere from 129
  (unaligned) to 816 depending on block count
- Block table and data-block decompression: uncompressed,
  LZ4/LZ4HC and LZMA (compression type 1), all decoded by
  pure-MoonBit decoders included in this package — LZMA block
  tables and LZMA data blocks get the same block-table and
  directory health checks as every other method. Per-block flag
  bits override the header method; zero bits inherit it
- Format versions 6–9: v9 block entries carry an explicit data
  offset per block (16-byte aligned, padding between blocks);
  block data is located by that offset, not by assuming
  contiguous packing
- Block sanity: counts, sizes, per-block compression, total data fit
- Directory sanity: node ranges inside the data stream, duplicate
  paths, empty paths, traversal/absolute paths
- Encryption-related header flags, reported as information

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
  gzip, two-segment splices) and half-encrypted headers whose
  fields were replaced. They look alike; the checks that
  separate them (`fileSize` consistency, `flags & 0x3F <= 3`,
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
  LZMA, LZ4/LZ4HC), all decoded in full. Non-standard extensions
  seen in custom containers (zstd, LZHAM) are detected and
  reported with evidence; decoding support for them is tracked
  in `docs/ROADMAP.md`

## Development

```sh
moon test                      # 51 tests, all fixtures synthetic
python3 tools/make_fixtures.py # regenerate examples/*.bundle
python3 tools/make_lzma_fixtures.py # regenerate LZMA examples
```

All test fixtures are generated in code (`moon-unityfs_test.mbt` and
`tools/make_fixtures.py`); no game assets are needed or included.

## License

Apache-2.0. See `LICENSE`.
