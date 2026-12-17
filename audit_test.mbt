///|
/// Audit regressions (2026-12-17 judge-perspective sweep): every
/// case here was a silent-wrong-answer or panic found by
/// adversarial construction, now pinned.

///|
test "lz4 length overflow errors instead of aborting" {
  let arr : Array[Byte] = [0xF0]
  for _ in 0..<100000 {
    arr.push(0xFF)
  }
  arr.push(0)
  match @moon-unityfs.lz4_decompress(Bytes::from_array(arr)[:], 16) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "lz4 match expansion past expected errors early" {
  // token 0x1F: 1 literal, match length 15+255*4+4 huge.
  let src : Bytes = b"\x1fA\x01\x00\xff\xff\xff\xff\x00"
  match @moon-unityfs.lz4_decompress(src[:], 16) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "uncompressed payload size mismatch is an error, never truncated" {
  match
    @moon-unityfs.decompress_payload(
      @moon-unityfs.Compression::None,
      b"0123456789"[:],
      4,
    ) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "splice repair is refused, not legitimised" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, healthy)
  w_bytes(arr, healthy)
  match @moon-unityfs.repair(Bytes::from_array(arr)) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "trailing garbage repair is refused" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, healthy)
  w_bytes(arr, b"GARBAGEGARBAGE12")
  match @moon-unityfs.repair(Bytes::from_array(arr)) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  let report = @moon-unityfs.diagnose(Bytes::from_array(arr))
  assert_true(report.verdict != "ok")
}

///|
test "zstd and lzham blocks are named unsupported, not ok" {
  // Patch block flags of the healthy fixture: block entry sits in
  // the stored table; rebuild via diagnose on flag-patched bytes
  // is brittle, so assert the mapping and decoder refusal here.
  assert_eq(@moon-unityfs.Compression::from_bits(5U).label(), "zstd")
  assert_eq(@moon-unityfs.Compression::from_bits(4U).label(), "lzham")
  match
    @moon-unityfs.decompress_payload(
      @moon-unityfs.Compression::Zstd,
      b"xxxx"[:],
      4,
    ) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "unknown format version is damaged, not guessed" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, healthy)
  arr[11] = 10 // format version low byte: 6 -> 10
  let report = @moon-unityfs.diagnose(Bytes::from_array(arr))
  assert_eq(report.verdict, "damaged")
  match @moon-unityfs.extract_nodes(Bytes::from_array(arr)) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "utf8 node paths decode without double encoding" {
  let data : Bytes = b"caf\xc3\xa9\x00"
  match @moon-unityfs.decode_utf8(data[:], 0, 5) {
    Some(s) => assert_eq(s, "café")
    None => assert_true(false)
  }
  let bad : Bytes = b"\xff\xfe"
  match @moon-unityfs.decode_utf8(bad[:], 0, 2) {
    Some(_) => assert_true(false)
    None => ()
  }
}

///|
test "lzma trailing garbage past stream end is an error" {
  let comp = unhex(
    "5d00008000ffffffffffffffff00241145cf72e021a9b86a5c596c6c1a95edeceb23734b2e84cbfffff98b4000",
  )
  let arr : Array[Byte] = []
  w_bytes(arr, comp)
  w_bytes(arr, b"GARBAGE!")
  match @moon-unityfs.lzma_decompress(Bytes::from_array(arr)[:], 88) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
/// Custom-bundle builder for the 50-round audit regressions:
/// explicit blocks (uncompressed, compressed, flags), nodes
/// (offset, size, flags, path), stream bytes and header flags.
fn build_custom(
  blocks : Array[(Int32, Int32, Int32)],
  nodes : Array[(Int64, Int64, Int32, String)],
  stream : Bytes,
  flags~ : Int32 = 0x40,
  declared~ : Int64 = -999999L,
) -> Bytes {
  let info : Array[Byte] = []
  for _ in 0..<16 {
    info.push(0)
  }
  w_u32(info, blocks.length())
  for (uncomp, comp, bflags) in blocks {
    w_u32(info, uncomp)
    w_u32(info, comp)
    w_u16(info, bflags)
  }
  w_u32(info, nodes.length())
  for (offset, size, nflags, path) in nodes {
    w_i64(info, offset)
    w_i64(info, size)
    w_u32(info, nflags)
    w_cstring(info, path)
  }
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let total = header.length() + 20 + info.length() + stream.length()
  w_i64(header, if declared == -999999L { total.to_int64() } else { declared })
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, flags)
  w_bytes(header, Bytes::from_array(info))
  w_bytes(header, stream)
  Bytes::from_array(header)
}

///|
fn concat_bytes(parts : Array[Bytes]) -> Bytes {
  let arr : Array[Byte] = []
  for part in parts {
    w_bytes(arr, part)
  }
  Bytes::from_array(arr)
}

///|
fn has_code(report : @moon-unityfs.Report, code : String) -> Bool {
  for f in report.findings {
    if f.code == code {
      return true
    }
  }
  false
}

///|
test "decoy signature plus real bundle is repairable and extracts exact" {
  let healthy = build_bundle()
  let data = concat_bytes([b"UnityFS\x00JUNKJUNKJUNK", healthy])
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "repairable-fake-header")
  assert_eq(report.signature_offset, 20)
  assert_eq(@moon-unityfs.probe(data).verdict, report.verdict)
  match @moon-unityfs.extract_nodes(data) {
    Ok(nodes) => assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
    Err(_) => assert_true(false)
  }
  match @moon-unityfs.repair(data) {
    Ok(result) => assert_eq(result.data, healthy)
    Err(_) => assert_true(false)
  }
}

///|
test "splice verdict is damaged everywhere with a splice finding" {
  let healthy = build_bundle()
  let data = concat_bytes([healthy, healthy])
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "damaged")
  assert_true(has_code(report, "SPLICE_HEADERS"))
  let probed = @moon-unityfs.probe(data)
  assert_eq(probed.verdict, "damaged")
  assert_eq(probed.splice_offsets.length(), 1)
  match @moon-unityfs.extract_nodes(data) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  match @moon-unityfs.repair(data) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "garbage around a bundle is warnings, extract and repair refuse" {
  let data = concat_bytes([b"JUNKJUNK", build_bundle(), b"GARBAGEGARBAGE12"])
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "ok-with-warnings")
  assert_eq(@moon-unityfs.probe(data).verdict, report.verdict)
  match @moon-unityfs.extract_nodes(data) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  match @moon-unityfs.repair(data) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "nested bundle in payload is not a splice; repair is identity" {
  let inner = build_bundle()
  let outer = build_custom(
    [(inner.length(), inner.length(), 0)],
    [(0L, inner.length().to_int64(), 4, "nested.bundle")],
    inner,
  )
  let report = @moon-unityfs.diagnose(outer)
  assert_eq(report.verdict, "ok")
  match @moon-unityfs.repair(outer) {
    Ok(result) => {
      assert_eq(result.data, outer)
      assert_eq(result.verdict, "ok")
    }
    Err(_) => assert_true(false)
  }
  // With a fake header the outer bundle is still repairable:
  // the nested signature sits in the data region.
  let prefixed = concat_bytes([b"JUNKJUNK", outer])
  assert_eq(@moon-unityfs.diagnose(prefixed).verdict, "repairable-fake-header")
  match @moon-unityfs.repair(prefixed) {
    Ok(result) => assert_eq(result.data, outer)
    Err(_) => assert_true(false)
  }
}

///|
test "many decoys still repair; past the candidate cap it is explicit" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  for _ in 0..<100 {
    w_bytes(arr, b"UnityFS\x00JJJJJJJJJJ")
  }
  w_bytes(arr, healthy)
  let data = Bytes::from_array(arr)
  assert_eq(@moon-unityfs.diagnose(data).verdict, "repairable-fake-header")
  match @moon-unityfs.repair(data) {
    Ok(result) => assert_eq(result.data, healthy)
    Err(_) => assert_true(false)
  }
  let arr2 : Array[Byte] = []
  for _ in 0..<1100 {
    w_bytes(arr2, b"UnityFS\x00JJJJJJJJJJ")
  }
  w_bytes(arr2, healthy)
  let data2 = Bytes::from_array(arr2)
  let probed = @moon-unityfs.probe(data2)
  assert_true(probed.candidates_truncated)
  assert_true(has_code(@moon-unityfs.diagnose(data2), "CANDIDATE_LIMIT"))
  match @moon-unityfs.repair(data2) {
    Err(msg) => assert_true(msg.contains("limit"))
    Ok(_) => assert_true(false)
  }
}

///|
test "trailing bytes beyond tail padding refuse extract; padding ok" {
  let healthy = build_bundle()
  let trailed = concat_bytes([healthy, b"GARBAGE!"])
  match @moon-unityfs.extract_nodes(trailed) {
    Err(msg) => assert_true(msg.contains("trailing"))
    Ok(_) => assert_true(false)
  }
  // 129-byte bundle padded to the 16-byte boundary (144).
  let stream : Bytes = b"0123456789ABCDEFGHIJ"
  let bundle = build_custom([(20, 20, 0)], [(0L, 20L, 4, "a.bin")], stream)
  let padded = concat_bytes([bundle, Bytes::make(15, 0)])
  assert_eq(@moon-unityfs.diagnose(padded).verdict, "ok-with-warnings")
  match @moon-unityfs.extract_nodes(padded) {
    Ok(nodes) => assert_eq(nodes[0].data, stream)
    Err(_) => assert_true(false)
  }
}

///|
test "non-positive or sub-header declared size is damaged and refused" {
  for declared in [0L, -1L, 10L] {
    let data = build_custom(
      [(22, 22, 0)],
      [(0L, 22L, 4, "a.bin")],
      b"HELLO-CAB-DATARESSDATA",
      declared~,
    )
    let report = @moon-unityfs.diagnose(data)
    assert_eq(report.verdict, "damaged")
    assert_true(has_code(report, "DECLARED_SIZE_INVALID"))
    match @moon-unityfs.extract_nodes(data) {
      Err(_) => ()
      Ok(_) => assert_true(false)
    }
    match @moon-unityfs.repair(data) {
      Err(_) => ()
      Ok(_) => assert_true(false)
    }
  }
}

///|
test "legacy signature needs NUL and wins over embedded UnityFS" {
  assert_eq(
    @moon-unityfs.diagnose(b"UnityWebXYZ plain text").verdict,
    "not-unityfs",
  )
  assert_eq(
    @moon-unityfs.diagnose(b"UnityArchiveXYZ plain text").verdict,
    "not-unityfs",
  )
  let embedded = concat_bytes([
    b"UnityWeb\x00XXXXXXXXXXXXXXXXXXXX",
    build_bundle(),
  ])
  assert_eq(@moon-unityfs.diagnose(embedded).verdict, "legacy-format")
  assert_eq(@moon-unityfs.probe(embedded).verdict, "legacy-format")
  match @moon-unityfs.repair(embedded) {
    Err(msg) => {
      assert_true(msg.contains("legacy"))
      assert_true(!msg.contains("encrypt"))
    }
    Ok(_) => assert_true(false)
  }
}

///|
test "gzip shell is named and refused, stored signature included" {
  let data = concat_bytes([
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
    build_bundle(),
  ])
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "not-unityfs")
  assert_true(has_code(report, "GZIP_SHELL"))
  match @moon-unityfs.extract_nodes(data) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  match @moon-unityfs.repair(data) {
    Err(msg) => assert_true(msg.contains("gzip"))
    Ok(_) => assert_true(false)
  }
}

///|
test "node path safety uses the extract rule in diagnose" {
  for
    path in [
      ".", "./x", "a/./b", "a\\b", "\\evil", "C:/evil", "C:evil", "a:b", "a/", "a//b",
      "../evil",
    ] {
    let data = build_custom([(4, 4, 0)], [(0L, 4L, 4, path)], b"DATA")
    let report = @moon-unityfs.diagnose(data)
    assert_true(has_code(report, "UNSAFE_NODE_PATH"))
    assert_true(!@moon-unityfs.is_safe_node_path(path))
  }
  for path in [".../x", "a..b", "a/b.txt"] {
    let data = build_custom([(4, 4, 0)], [(0L, 4L, 4, path)], b"DATA")
    assert_eq(@moon-unityfs.diagnose(data).verdict, "ok")
  }
  let dup = build_custom(
    [(4, 4, 0)],
    [(0L, 2L, 4, "./a.txt"), (2L, 2L, 0, "a.txt")],
    b"DATA",
  )
  assert_true(has_code(@moon-unityfs.diagnose(dup), "DUPLICATE_NODE"))
  let conflict = build_custom(
    [(4, 4, 0)],
    [(0L, 2L, 4, "a"), (2L, 2L, 0, "a/b")],
    b"DATA",
  )
  assert_true(
    has_code(@moon-unityfs.diagnose(conflict), "NODE_PATH_PREFIX_CONFLICT"),
  )
}

///|
test "unknown node flags warn and JSON carries node flags" {
  let data = build_custom(
    [(4, 4, 0)],
    [(0L, 4L, -2147483644, "a.bin")],
    b"DATA",
  )
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "ok-with-warnings")
  assert_true(has_code(report, "UNKNOWN_NODE_FLAGS"))
  assert_true(report.to_json().contains("\"flags\": 2147483652"))
}

///|
test "unsupported block-table compression is named everywhere" {
  for (flags, name) in [(0x45, "zstd"), (0x44, "lzham"), (0x40 + 37, "37")] {
    let data = build_custom(
      [(22, 22, 0)],
      [(0L, 22L, 4, "a.bin")],
      b"HELLO-CAB-DATARESSDATA",
      flags~,
    )
    let report = @moon-unityfs.diagnose(data)
    assert_eq(report.verdict, "damaged")
    assert_true(has_code(report, "UNSUPPORTED_BLOCKS_INFO_COMPRESSION"))
    let doc = @moon-unityfs.doctor(data)
    assert_eq(doc.pattern, "unsupported")
    assert_true(doc.interpretation.contains(name))
    match @moon-unityfs.extract_nodes(data) {
      Err(msg) => assert_true(msg.contains(name))
      Ok(_) => assert_true(false)
    }
  }
  // Unknown data-block compression is named in the extract refusal.
  let data = build_custom(
    [(22, 22, 37)],
    [(0L, 22L, 4, "a.bin")],
    b"HELLO-CAB-DATARESSDATA",
  )
  match @moon-unityfs.extract_nodes(data) {
    Err(msg) => assert_true(msg.contains("37"))
    Ok(_) => assert_true(false)
  }
}

///|
test "lz4 exact consumption rejects trailing tokens" {
  // Match-ending stream plus a trailing 0x00 token.
  match @moon-unityfs.lz4_decompress(b"\x40ABCD\x04\x00\x00"[:], 8) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  // Literal-ending stream plus a trailing token.
  match @moon-unityfs.lz4_decompress(b"\x40ABCD\x00"[:], 4) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
  // Empty stream: empty input or the single 0x00 token.
  match @moon-unityfs.lz4_decompress(b"\x00"[:], 0) {
    Ok(out) => assert_eq(out.length(), 0)
    Err(_) => assert_true(false)
  }
  match @moon-unityfs.lz4_decompress(b"\x00\x00"[:], 0) {
    Err(_) => ()
    Ok(_) => assert_true(false)
  }
}

///|
test "empty lzma stream decodes; empty node extracts" {
  let alone = unhex("5d00008000ffffffffffffffff0083fffbffffc0000000")
  let nosize = unhex("5d000080000083fffbffffc0000000")
  for comp in [alone, nosize] {
    match @moon-unityfs.lzma_decompress(comp[:], 0) {
      Ok(out) => assert_eq(out.length(), 0)
      Err(_) => assert_true(false)
    }
    let data = build_custom(
      [(0, comp.length(), 1)],
      [(0L, 0L, 4, "empty.bin")],
      comp,
    )
    let doc = @moon-unityfs.doctor(data)
    assert_eq(doc.pattern, "none")
    assert_eq(doc.ok_count, 1)
    match @moon-unityfs.extract_nodes(data) {
      Ok(nodes) => assert_eq(nodes[0].data.length(), 0)
      Err(_) => assert_true(false)
    }
  }
}

///|
test "webdata probe locates end-placed table within entry bounds" {
  // Tail-table bundle: header, stream, table at the bundle end.
  let info : Array[Byte] = []
  for _ in 0..<16 {
    info.push(0)
  }
  w_u32(info, 1)
  w_u32(info, 22)
  w_u32(info, 22)
  w_u16(info, 0)
  w_u32(info, 1)
  w_i64(info, 0)
  w_i64(info, 22)
  w_u32(info, 4)
  w_cstring(info, "a.bin")
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let total = header.length() + 20 + stream.length() + info.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0xC0)
  let bundle = concat_bytes([
    Bytes::from_array(header),
    stream,
    Bytes::from_array(info),
  ])
  // UnityWebData container: bundle entry, then a metadata entry
  // after it, so the table is not at the physical file end.
  let meta : Bytes = b"metadata-bytes"
  let dir_len = 20 + (12 + 12) + (12 + 8)
  let container : Array[Byte] = []
  w_bytes(container, b"UnityWebData1.0\x00")
  fn w_u32_le(arr : Array[Byte], v : Int32) -> Unit {
    arr.push((v & 0xFF).to_byte())
    arr.push(((v >> 8) & 0xFF).to_byte())
    arr.push(((v >> 16) & 0xFF).to_byte())
    arr.push(((v >> 24) & 0xFF).to_byte())
  }
  w_u32_le(container, dir_len)
  w_u32_le(container, dir_len)
  w_u32_le(container, bundle.length())
  w_u32_le(container, 12)
  w_bytes(container, b"data.unity3d")
  w_u32_le(container, dir_len + bundle.length())
  w_u32_le(container, meta.length())
  w_u32_le(container, 8)
  w_bytes(container, b"meta.bin")
  w_bytes(container, bundle)
  w_bytes(container, meta)
  let data = Bytes::from_array(container)
  let probed = @moon-unityfs.probe(data)
  assert_eq(probed.verdict, "ok")
  assert_eq(probed.block_info, "tail")
  assert_eq(probed.block_count, 1)
  assert_true(probed.block_sum_ok)
  assert_eq(probed.candidates[0].score, 6)
  assert_eq(@moon-unityfs.diagnose(data).verdict, "ok")
}

///|
test "duplicate detection is sort-based at 100k nodes" {
  let keys : Array[String] = []
  for i in 0..<100000 {
    keys.push("node-\{i}.bin")
  }
  keys.push("node-42.bin")
  let flags = @moon-unityfs.duplicate_path_flags(keys)
  assert_true(flags[100000])
  assert_true(!flags[42])
  assert_eq(@moon-unityfs.normalized_node_path("./a//b/./c"), "a/b/c")
}

///|
test "total expansion cap refuses extract and stops doctor" {
  let blocks : Array[(Int32, Int32, Int32)] = []
  for _ in 0..<9 {
    blocks.push((67108864, 22, 2))
  }
  let stream = Bytes::make(198, 0)
  let data = build_custom(blocks, [(0L, 16L, 4, "a.bin")], stream)
  let report = @moon-unityfs.diagnose(data)
  assert_true(has_code(report, "TOTAL_UNCOMPRESSED_TOO_LARGE"))
  match @moon-unityfs.extract_nodes(data) {
    Err(msg) => assert_true(msg.contains("512"))
    Ok(_) => assert_true(false)
  }
  let doc = @moon-unityfs.doctor(data)
  assert_true(doc.blocks[8].detail.contains("512"))
  assert_true(doc.interpretation.contains("512"))
}

///|
test "doctor pattern text does not contradict the verdict" {
  let empty = build_custom([], [], b"")
  let doc = @moon-unityfs.doctor(empty)
  assert_eq(doc.pattern, "unknown")
  assert_true(doc.interpretation.contains("no data blocks"))
  let legacy = @moon-unityfs.doctor(b"UnityWeb\x00junk")
  assert_eq(legacy.verdict, "legacy-format")
  assert_true(legacy.interpretation.contains("legacy"))
  // Structurally damaged (trailing bytes) but blocks healthy.
  let trailed = concat_bytes([build_bundle(), b"GARBAGEGARBAGE12"])
  let doc2 = @moon-unityfs.doctor(trailed)
  assert_eq(doc2.pattern, "none")
  assert_true(doc2.interpretation.contains("structural verdict"))
}

///|
test "block table parse failure is its own code, not unreadable" {
  // Stored table whose directory count runs past the table:
  // decompression (stored) succeeds, parsing fails.
  let parsed_bad = patch_u32(build_bundle(), 79, 999999)
  let report = @moon-unityfs.diagnose(parsed_bad)
  assert_eq(report.verdict, "damaged")
  assert_true(has_code(report, "BLOCKS_INFO_PARSE"))
  assert_true(report.error_codes().contains("E_BLOCKS_INFO_PARSE"))
  assert_true(!has_code(report, "BLOCKS_INFO_UNREADABLE"))
  // Same table declared LZ4: the plain bytes do not
  // decompress to the declared size, so this is unreadable,
  // not a parse failure.
  let unreadable = patch_u32(build_bundle(), 45, 0x42)
  let report2 = @moon-unityfs.diagnose(unreadable)
  assert_eq(report2.verdict, "damaged")
  assert_true(has_code(report2, "BLOCKS_INFO_UNREADABLE"))
  assert_true(!has_code(report2, "BLOCKS_INFO_PARSE"))
}

///|
test "unsupported data blocks are named in probe and scan" {
  for (bflags, name) in [(5, "zstd"), (4, "lzham"), (37, "37")] {
    let data = build_custom(
      [(22, 22, bflags)],
      [(0L, 22L, 4, "a.bin")],
      b"HELLO-CAB-DATARESSDATA",
    )
    let probed = @moon-unityfs.probe(data)
    assert_true(probed.first_block.contains(name))
    assert_true(probed.first_block.contains("unsupported"))
    assert_eq(probed.unsupported_blocks.length(), 1)
    assert_true(probed.unsupported_blocks[0].contains(name))
    assert_true(probed.to_text().contains(name))
    assert_true(probed.to_json().contains(name))
    let summary = @moon-unityfs.scan_summary(data)
    assert_eq(summary.unsupported_compression.length(), 1)
    assert_true(summary.unsupported_compression[0].contains(name))
    assert_true(summary.to_text_line("x.bundle").contains(name))
    assert_true(summary.to_json_line("x.bundle").contains(name))
  }
  // A later unsupported block is named even when the first
  // block is plain.
  let data = build_custom(
    [(11, 11, 0), (11, 11, 5)],
    [(0L, 22L, 4, "a.bin")],
    b"HELLO-CAB-DATARESSDATA",
  )
  let probed = @moon-unityfs.probe(data)
  assert_eq(probed.first_block, "ok")
  assert_eq(probed.unsupported_blocks.length(), 1)
  assert_true(probed.unsupported_blocks[0].contains("zstd"))
}

///|
test "gzip shell is named E_GZIP_SHELL in probe and doctor" {
  let data = concat_bytes([
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
    build_bundle(),
  ])
  let probed = @moon-unityfs.probe(data)
  assert_eq(probed.verdict, "not-unityfs")
  assert_true(probed.error_codes.contains("E_GZIP_SHELL"))
  assert_true(probed.to_text().contains("E_GZIP_SHELL"))
  assert_true(probed.to_json().contains("E_GZIP_SHELL"))
  let doc = @moon-unityfs.doctor(data)
  assert_true(doc.interpretation.contains("E_GZIP_SHELL"))
  assert_true(doc.interpretation.contains("gzip"))
  assert_true(doc.to_text().contains("E_GZIP_SHELL"))
  assert_true(doc.to_json().contains("E_GZIP_SHELL"))
}

///|
test "unknown block-table method refusal names unsupported" {
  let data = build_custom(
    [(22, 22, 0)],
    [(0L, 22L, 4, "a.bin")],
    b"HELLO-CAB-DATARESSDATA",
    flags=0x40 + 37,
  )
  match @moon-unityfs.extract_nodes(data) {
    Err(msg) => {
      assert_true(msg.contains("unknown"))
      assert_true(msg.contains("unsupported"))
      assert_true(msg.contains("37"))
    }
    Ok(_) => assert_true(false)
  }
  match @moon-unityfs.repair(data) {
    Err(msg) => {
      assert_true(msg.contains("unknown"))
      assert_true(msg.contains("unsupported"))
    }
    Ok(_) => assert_true(false)
  }
}

///|
test "extract_stream slices nodes across blocks in stream order" {
  // Two stored blocks; nodes out of directory order, spanning
  // the block boundary, overlapping, and empty.
  let data = build_custom(
    [(4, 4, 0), (4, 4, 0)],
    [
      (6L, 2L, 4, "b.bin"),
      (0L, 6L, 4, "a.bin"),
      (8L, 0L, 4, "empty.bin"),
      (2L, 4L, 4, "mid.bin"),
    ],
    b"01234567",
  )
  let buffers : Array[Buffer] = [Buffer(), Buffer(), Buffer(), Buffer()]
  let mut chunks = 0
  let mut seen_nodes = 0
  let result = @moon-unityfs.extract_stream(
    data,
    fn(nodes) {
      seen_nodes = nodes.length()
      true
    },
    fn(i, chunk) {
      chunks += 1
      buffers[i].write_bytesview(chunk)
    },
  )
  match result {
    Ok(_) => ()
    Err(msg) => fail(msg)
  }
  assert_eq(seen_nodes, 4)
  assert_true(chunks > 4)
  assert_eq(buffers[0].to_bytes(), b"67")
  assert_eq(buffers[1].to_bytes(), b"012345")
  assert_eq(buffers[2].to_bytes(), b"")
  assert_eq(buffers[3].to_bytes(), b"2345")
  // Caller abort: no chunk is emitted.
  let mut emitted = 0
  match
    @moon-unityfs.extract_stream(data, fn(_) { false }, fn(_, _) {
      emitted += 1
    }) {
    Err(_) => assert_eq(emitted, 0)
    Ok(_) => assert_true(false)
  }
}

///|
test "repair of a warnings bundle keeps the warnings verdict" {
  let data = build_custom(
    [(4, 4, 0)],
    [(0L, 2L, 4, "a.txt"), (2L, 2L, 4, "a.txt")],
    b"DATA",
  )
  match @moon-unityfs.repair(data) {
    Ok(result) => {
      assert_eq(result.verdict, "ok-with-warnings")
      assert_eq(result.data, data)
    }
    Err(_) => assert_true(false)
  }
}

///|
test "repair findings name the remaining unsupported block method" {
  // Healthy bundle with the single block's flags set to zstd (5):
  // header 49 bytes, then hash(16) + count(4) + sizes(8), so the
  // block flags u16 sits at offset 77. Repair is an identity copy
  // with a warnings verdict, and its findings must name zstd.
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, healthy)
  arr[77] = 0
  arr[78] = 5
  match @moon-unityfs.repair(Bytes::from_array(arr)) {
    Ok(result) => {
      assert_eq(result.verdict, "ok-with-warnings")
      let mut named = false
      for f in result.findings {
        if f.message.contains("zstd") {
          named = true
        }
      }
      assert_true(named)
    }
    Err(_) => assert_true(false)
  }
}
