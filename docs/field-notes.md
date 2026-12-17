# Field notes: what real UnityFS bundles look like

These notes come from the maintainer's local bundle surveys
(October–December 2026): 183,565 retained files, of which 47,494
start with `UnityFS`, 11,636 deep-scanned (header + block table +
first-block decompression), plus per-bundle ledgers for 7 projects
totalling 44,439 bundles across 20+ Unity projects. No game names,
vendors, keys or asset paths are recorded here; figures marked
*estimate* are experience ranges, not market statistics. Two large
retained batches dominate the sample (one all `LZ4HC` + head-placed
block tables, one header-encrypted), so shares below hold within
this sample only.

## The one-page conclusion

- **The container layer almost always parses; failure happens
  after the header** — block table, block data, serialization.
  21,632 of the 47,494 `UnityFS` files have fully consistent
  header fields.
- **"Won't open" is mostly fake headers and half-encryption, then
  parser misjudgement.** Fake headers, 40-byte shells, gzip and
  two-segment splices all push the real header backwards;
  half-encrypted headers, first-block encryption and whole-file
  XOR keep the fields but replace the content. The two families
  look alike and must be separated before anything else.
- **Existing tools give a verdict without evidence** —
  `No Unity file can be loaded`, `Block data might be encrypted` —
  without saying where the fake header sits, whether the block
  table is at the head or the tail, which block is bad, or
  whether it is truncation or encryption.
- So this toolkit's minimum value is not another extractor: it
  splits *container → header → block table → blocks →
  serialization* into layers, each with its own verdict. Explain
  the failure first; extraction comes after.

## What the bundles look like

- Engine versions 2017.4 to Unity 6 (6000.0); 2020–2022 is the
  bulk. Format versions 6/7/8 all occur; format 8 aligns the
  header to 16 bytes after the flags.
- The header `unityVersion` string is usually scrubbed to
  `5.x.x`; the real version is in `engineVersion` (e.g.
  `2022.3.62f2`). Tools that trust `5.x.x` read a 2022 TypeTree
  with a Unity 5 layout and fail at the serialization layer —
  container version and serialization version are different
  things. Header version can also differ from the runtime
  version; never infer one from the other.
- Extensions (`.ab`, `.bundle`, `.unity3d`, `.b`, none, custom)
  say nothing. Read the first 8 bytes.
- Header flags, low 6 bits: 0 = none, 1 = LZMA, 2 = LZ4,
  3 = LZ4HC. All 11,629 plaintext bundles in the deep scan are
  LZ4HC (sample bias). LZMA and uncompressed batches both exist
  in the wild; cross-project *estimate*: LZ4/LZ4HC 80–90%,
  LZMA 5–15%, uncompressed under 5%.
- Placement flags are the easiest to read backwards: `0x40` =
  blocks+directory combined (does not decide placement);
  `0x80` = block table at the end of file (absence = head-placed);
  `0x200` = data stream aligned to 16 bytes on engines from
  2020.3.34/2021.3.2/2022.1.1, an encryption marker on older ones. Decide from the flags, never by searching for
  compression magic (LZ4 blocks have no stable magic).
- The block table is all big-endian (the opposite of
  SerializedFile internals), starts with a 16-byte hash before
  `blockCount`, and node offsets are relative to the concatenated decompressed
  block stream (the data-stream start itself moves with
  block-table size). In real
  batches the data start lands on 144/160/176/…/816 (aligned) or
  129 (unaligned). Hard-coding it cuts bundles at the wrong
  offset.
- Block count and node count are independent dimensions:
  median 1–3 blocks, max 1,157 in one bundle; nodes usually
  1–3 for single-asset bundles, 3–6 for character sets, 10+ for
  collections. Node count is not object count — one node can
  hold 100+ objects.
- Bundle sizes 1.2 KB–26.8 MB, median 40–120 KB.

## Fake headers: how they break

"Fake header" is a family of *real header pushed backwards*
structures, not encryption:

| Variant | Tell |
|---|---|
| 1-byte prefix | byte 0 is `00`, magic at offset 1 |
| Short fake header (20–28 B) | first `UnityFS` fails to parse, a second follows |
| Long fake header (29–78 B, 42 distinct offsets measured) | magic far from 0 |
| 40-byte shell | 32 ASCII hex chars + 8-byte little-endian length, then `UnityFS` |
| 40/41 off-by-one | declared length includes itself; payload starts at 40 or 41 |
| gzip shell | `1F 8B 08`, decompresses to UnityFS (toolkit names and refuses it today, `E_GZIP_SHELL`; unwrapping tracked in `docs/ROADMAP.md`) |
| Byte inversion | whole file XOR `0xFF` |
| Two-segment splice | stub `fileSize` < actual length, remainder starts with `UnityFS`; parsers load segment 1 and report `objects=0` without error |
| Half-encrypted header | magic + versions plaintext, then high entropy; `fileSize` astronomical, `flags` random |
| Head-only XOR (first ~220 B) | tail still plaintext (`.resS\0` visible); whole-file XOR destroys the tail |

The real header is the candidate that passes three checks at
once: legal `fileSize`, legal block table, and
`sum(compressed block sizes) == data-stream length`. Half-encrypted
headers are the opposite case — the header is at 0 but its fields
were replaced; `fileSize` mismatch plus `flags & 0x3F > 3`
identifies them in a minute, and searching for a second magic is
wasted work there.

## Failure modes, ranked by frequency (*estimate*)

1. Fake header / prefix junk (30–40%) — tool says "not UnityFS",
   hex shows `UnityFS`. Find every magic offset in the first
   4 KB, try each, keep the one passing block-table checks.
2. Half-encrypted header / block encryption (20–30%) — assert
   `fileSize == actual size` and `flags & 0x3F <= 5` first (0-3 standard, 4-5 known extensions); then
   decompress blocks individually to see the failure pattern.
3. Block-table placement / endianness / alignment misjudgement
   (15–20%) — `blockCount=16777216` is little-endian reading,
   not a "modified" table. Re-run the same code on a known-good
   bundle before blaming the batch.
4. Truncation (10%) — last block fails, or block sizes sum past
   EOF. A download problem, not encryption: re-download first.
5. Custom containers (5–10%) — gzip, 40-byte shell, stream
   ciphers, XOR `0xFF`; each candidate must self-check by
   revealing the magic after unwrapping.
6. Two-segment splice / empty shell (5%) — `objects=0` usually
   means "only read segment 1", not "empty bundle".
7. Serialization version / TypeTree (5%) — container and blocks
   fine, asset enumeration empty or shifted.
8. Node offset read as absolute (<5%) — everything shifted,
   textures garbled.
9. Per-block compression flags overriding the global flags
   (<5%) — most blocks decode, a few fail; read each block's
   `u16 flags & 0x3F`.

## How a stranger bundle gets triaged

1. Size + first 64 bytes. Magic at 0? If not, record every
   `UnityFS\0` offset in the first 4 KB. No GUI yet — its error
   message conflates fake headers with encryption.
2. Parse the header; assert `fileSize == actual size`,
   `flags & 0x3F ∈ {0,1,2,3,4,5}`, block-table sizes < file size.
3. Placement from flags (`0x80` tail, otherwise head; `0x40` combined only; `0x200`
   alignment); decompress the block table; assert block count
   sane, block sizes sum to the data-stream length, node ranges
   inside it.
4. Decompress the first block and check the SerializedFile head
   (11 zero bytes, version byte, big-endian size). If it fails,
   sample block 2 / middle / last: first-only = first-block
   encryption, last-only = truncation, all = whole-file
   encryption or wrong compression, scattered = per-block flags.
5. Stop conditions: no magic in 4 KB and no known shell =
   not a Unity container; `fileSize` off and no plaintext tail =
   truncation, re-download; illegal flags + size mismatch =
   encrypted header, static parsing ends here.

## Measured rates and costs

- Header parse 99.9% (10,609/10,622; failures were non-Unity
  files mixed into the directory); block-table parse 100% of
  legal headers; first-block decompression 100% of 11,629
  plaintext bundles, 0% of encrypted samples — that is missing
  keys, not parser failure, and must not be averaged together.
- Header-only scan < 1 ms/bundle; header + block table + first
  block 2.5–4 ms/bundle (11,636 measured, single process);
  full asset parsing ~0.1–0.5 s/bundle — two orders of magnitude
  apart, which is why batch triage must not load assets.
- Numbers that cannot be reported from this sample: market-wide
  compression shares, fake-header prevalence (retained bundles
  were mostly stripped before archiving), a single "average
  per-bundle time".

## Rules this toolkit follows because of the above

- Never guess block-table placement from compression magic.
- `fileSize` is the whole file length, never the block-table
  length.
- Never XOR a whole file on suspicion; encryption often covers
  only the head.
- Never return an empty result without a cause; `objects=0`
  with no reason is harder to debug than an error.
- Repair writes a new file; the original stays until accepted.
- "It opens" is not "it parsed correctly" — garbled textures,
  shifted nodes and zero objects are failures too.
