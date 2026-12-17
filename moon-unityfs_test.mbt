///|
/// Synthetic-bundle fixture builder shared by the tests. Everything
/// is generated in code: no game assets are needed to verify the
/// parser, diagnostics or repair paths.
fn w_u32(arr : Array[Byte], v : Int32) -> Unit {
  arr.push(((v >> 24) & 0xFF).to_byte())
  arr.push(((v >> 16) & 0xFF).to_byte())
  arr.push(((v >> 8) & 0xFF).to_byte())
  arr.push((v & 0xFF).to_byte())
}

///|
fn w_u16(arr : Array[Byte], v : Int32) -> Unit {
  arr.push(((v >> 8) & 0xFF).to_byte())
  arr.push((v & 0xFF).to_byte())
}

///|
fn w_i64(arr : Array[Byte], v : Int64) -> Unit {
  for i in 0..<8 {
    arr.push(((v >> (56 - i * 8)) & 0xFFL).to_int().to_byte())
  }
}

///|
fn w_cstring(arr : Array[Byte], s : String) -> Unit {
  for ch in s {
    arr.push(ch.to_int().to_byte())
  }
  arr.push(0)
}

///|
fn w_bytes(arr : Array[Byte], data : Bytes) -> Unit {
  for b in data {
    arr.push(b)
  }
}

///|
/// Build the decompressed block table for the standard fixture:
/// one uncompressed block holding two nodes.
fn build_blocks_info(node_size_override~ : Int64 = -1L) -> Bytes {
  let arr : Array[Byte] = []
  for _ in 0..<16 {
    arr.push(0)
  }
  w_u32(arr, 1) // block count
  w_u32(arr, 22) // block uncompressed size
  w_u32(arr, 22) // block compressed size
  w_u16(arr, 0) // block flags: none
  w_u32(arr, 2) // node count
  w_i64(arr, 0)
  w_i64(arr, if node_size_override >= 0 { node_size_override } else { 14L })
  w_u32(arr, 4) // serialized
  w_cstring(arr, "CAB-0123456789abcdef0123456789abcdef")
  w_i64(arr, 14)
  w_i64(arr, 8)
  w_u32(arr, 0)
  w_cstring(arr, "CAB-0123456789abcdef0123456789abcdef.resS")
  Bytes::from_array(arr)
}

///|
/// Encode bytes as a single literals-only LZ4 sequence.
fn lz4_literals(data : Bytes) -> Bytes {
  let arr : Array[Byte] = []
  let len = data.length()
  if len < 15 {
    arr.push((len << 4).to_byte())
  } else {
    arr.push(0xF0)
    let mut rest = len - 15
    while rest >= 255 {
      arr.push(255)
      rest -= 255
    }
    arr.push(rest.to_byte())
  }
  w_bytes(arr, data)
  Bytes::from_array(arr)
}

///|
/// Build a complete healthy bundle. With `lz4_info`, the block table
/// is stored LZ4-compressed (literals-only encoding).
fn build_bundle(
  lz4_info~ : Bool = false,
  node_size_override~ : Int64 = -1L,
) -> Bytes {
  let info = build_blocks_info(node_size_override~)
  let stored_info = if lz4_info { lz4_literals(info) } else { info }
  let data_stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let total = header.length() +
    8 +
    4 +
    4 +
    4 +
    stored_info.length() +
    data_stream.length()
  w_i64(header, total.to_int64())
  w_u32(header, stored_info.length())
  w_u32(header, info.length())
  w_u32(header, if lz4_info { 0x42 } else { 0x40 })
  w_bytes(header, stored_info)
  w_bytes(header, data_stream)
  Bytes::from_array(header)
}

///|
test "healthy bundle diagnoses ok" {
  let report = @moon-unityfs.diagnose(build_bundle())
  assert_eq(report.verdict, "ok")
  assert_eq(report.signature_offset, 0)
  assert_true(!report.has_errors())
  match report.header {
    Some(h) => {
      assert_eq(h.format_version, 6)
      assert_eq(h.unity_version, "2019.4.9f1")
    }
    None => assert_true(false)
  }
  match report.blocks_info {
    Some(info) => {
      assert_eq(info.blocks.length(), 1)
      assert_eq(info.nodes.length(), 2)
      assert_true(info.nodes[0].is_serialized())
      assert_eq(info.total_uncompressed_size(), 22L)
    }
    None => assert_true(false)
  }
}

///|
test "lz4-compressed block table diagnoses ok" {
  let report = @moon-unityfs.diagnose(build_bundle(lz4_info=true))
  assert_eq(report.verdict, "ok")
  match report.header {
    Some(h) => assert_eq(h.blocks_info_compression().label(), "lz4")
    None => assert_true(false)
  }
}

///|
test "fake-header prefix is repairable" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, b"JUNKJUNK")
  w_bytes(arr, healthy)
  let damaged = Bytes::from_array(arr)
  let report = @moon-unityfs.diagnose(damaged)
  assert_eq(report.verdict, "repairable-fake-header")
  assert_eq(report.signature_offset, 8)
  match @moon-unityfs.repair(damaged) {
    Ok(result) => {
      assert_eq(result.verdict, "ok")
      assert_eq(result.data, healthy)
    }
    Err(_) => assert_true(false)
  }
}

///|
test "stale declared size is patched by repair" {
  let healthy = build_bundle()
  let arr : Array[Byte] = []
  w_bytes(arr, healthy)
  // Size field sits after signature(8) + version(4) + "5.x.x\0"(6)
  // + "2019.4.9f1\0"(11) = offset 29. Inflate it by 100.
  let size_offset = 29
  let mut size : Int64 = 0
  for i in 0..<8 {
    size = (size << 8) | arr[size_offset + i].to_int().to_int64()
  }
  let patched = size + 100L
  for i in 0..<8 {
    arr[size_offset + i] = ((patched >> (56 - i * 8)) & 0xFFL)
      .to_int()
      .to_byte()
  }
  let damaged = Bytes::from_array(arr)
  let report = @moon-unityfs.diagnose(damaged)
  assert_eq(report.verdict, "damaged")
  match @moon-unityfs.repair(damaged) {
    Ok(result) => {
      assert_eq(result.verdict, "ok")
      assert_eq(result.data, healthy)
    }
    Err(_) => assert_true(false)
  }
}

///|
test "truncated bundle is damaged" {
  let healthy = build_bundle()
  let cut = healthy[:healthy.length() - 5].to_owned()
  let report = @moon-unityfs.diagnose(cut)
  assert_eq(report.verdict, "damaged")
  assert_true(report.has_errors())
}

///|
test "node out of range is an error" {
  let report = @moon-unityfs.diagnose(build_bundle(node_size_override=999L))
  assert_eq(report.verdict, "damaged")
  let mut found = false
  for f in report.findings {
    if f.code == "NODE_OUT_OF_RANGE" {
      found = true
    }
  }
  assert_true(found)
}

///|
test "non-unityfs input" {
  let report = @moon-unityfs.diagnose(b"hello world, not a bundle")
  assert_eq(report.verdict, "not-unityfs")
  assert_eq(report.signature_offset, -1)
}

///|
test "lz4 match-copy vector" {
  // Token 0x40: 4 literals "ABCD", offset 4, match length 4 -> ABCDABCD.
  // Exact consumption: no trailing endmark token after the match.
  let src : Bytes = b"\x40ABCD\x04\x00"
  match @moon-unityfs.lz4_decompress(src[:], 8) {
    Ok(out) => assert_eq(out, b"ABCDABCD")
    Err(_) => assert_true(false)
  }
}

///|
test "lz4 rejects bad offset" {
  let src : Bytes = b"\x40ABCD\x09\x00\x00"
  match @moon-unityfs.lz4_decompress(src[:], 8) {
    Ok(_) => assert_true(false)
    Err(_) => ()
  }
}

///|
test "json report carries verdict and nodes" {
  let json = @moon-unityfs.diagnose(build_bundle()).to_json()
  assert_true(json.contains("\"verdict\": \"ok\""))
  assert_true(json.contains("CAB-0123456789abcdef0123456789abcdef"))
}

///|
/// Build a bundle whose block table sits at the end of the file
/// (flag 0x80): header, data blocks, then the block table.
fn build_bundle_at_end() -> Bytes {
  let info = build_blocks_info()
  let data_stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let total = header.length() +
    8 +
    4 +
    4 +
    4 +
    data_stream.length() +
    info.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0xC0)
  w_bytes(header, data_stream)
  w_bytes(header, info)
  Bytes::from_array(header)
}

///|
/// Build a format-version-7 bundle: the block table starts at the
/// next 16-byte boundary after the header.
fn build_bundle_v7() -> Bytes {
  let info = build_blocks_info()
  let data_stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 7)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2021.3.20f1")
  let header_end = header.length() + 8 + 4 + 4 + 4
  let aligned = (header_end + 15) / 16 * 16
  let total = aligned + info.length() + data_stream.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0x40)
  for _ in header_end..<aligned {
    header.push(0)
  }
  w_bytes(header, info)
  w_bytes(header, data_stream)
  Bytes::from_array(header)
}

///|
test "block table at end of file" {
  let report = @moon-unityfs.diagnose(build_bundle_at_end())
  assert_eq(report.verdict, "ok")
  match report.header {
    Some(h) => assert_true(h.blocks_info_at_end())
    None => assert_true(false)
  }
}

///|
test "format v7 aligned header" {
  let report = @moon-unityfs.diagnose(build_bundle_v7())
  assert_eq(report.verdict, "ok")
  match report.header {
    Some(h) => {
      assert_eq(h.format_version, 7)
      assert_eq(h.blocks_info_offset % 16, 0)
    }
    None => assert_true(false)
  }
}

///|
/// Build a bundle whose single data block is LZ4-compressed.
fn build_bundle_lz4_block() -> Bytes {
  let stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let stored_block = lz4_literals(stream)
  let info_arr : Array[Byte] = []
  for _ in 0..<16 {
    info_arr.push(0)
  }
  w_u32(info_arr, 1)
  w_u32(info_arr, stream.length())
  w_u32(info_arr, stored_block.length())
  w_u16(info_arr, 2) // block flags: lz4
  w_u32(info_arr, 2)
  w_i64(info_arr, 0)
  w_i64(info_arr, 14)
  w_u32(info_arr, 4)
  w_cstring(info_arr, "CAB-0123456789abcdef0123456789abcdef")
  w_i64(info_arr, 14)
  w_i64(info_arr, 8)
  w_u32(info_arr, 0)
  w_cstring(info_arr, "CAB-0123456789abcdef0123456789abcdef.resS")
  let info = Bytes::from_array(info_arr)
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let total = header.length() +
    8 +
    4 +
    4 +
    4 +
    info.length() +
    stored_block.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0x40)
  w_bytes(header, info)
  w_bytes(header, stored_block)
  Bytes::from_array(header)
}

///|
test "extract node payloads" {
  match @moon-unityfs.extract_nodes(build_bundle()) {
    Ok(nodes) => {
      assert_eq(nodes.length(), 2)
      assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
      assert_eq(nodes[1].data, b"RESSDATA")
      assert_true(nodes[0].serialized)
    }
    Err(_) => assert_true(false)
  }
}

///|
test "extract from lz4 data block" {
  let bundle = build_bundle_lz4_block()
  assert_eq(@moon-unityfs.diagnose(bundle).verdict, "ok")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
    Err(_) => assert_true(false)
  }
}

///|
test "extract refuses damaged bundles" {
  let healthy = build_bundle()
  let cut = healthy[:healthy.length() - 5].to_owned()
  match @moon-unityfs.extract_nodes(cut) {
    Ok(_) => assert_true(false)
    Err(_) => ()
  }
}

///|
test "node path safety" {
  assert_true(@moon-unityfs.is_safe_node_path("CAB-abc"))
  assert_true(@moon-unityfs.is_safe_node_path("sub/dir/file.bin"))
  assert_true(!@moon-unityfs.is_safe_node_path("../escape"))
  assert_true(!@moon-unityfs.is_safe_node_path("/abs/path"))
  assert_true(!@moon-unityfs.is_safe_node_path("a/../b"))
  assert_true(!@moon-unityfs.is_safe_node_path(""))
}

///|
/// Build a format-version-9 bundle: block entries carry an
/// explicit i64 data offset, blocks are 16-byte aligned with
/// padding between them, and flag 0x200 aligns the data stream.
/// Two uncompressed blocks hold the standard two nodes.
fn build_bundle_v9(block1_offset_override~ : Int64 = -999999L) -> Bytes {
  let block0 : Bytes = b"HELLO-CAB-DATA"
  let block1 : Bytes = b"RESSDATA"
  let block1_offset = if block1_offset_override != -999999L {
    block1_offset_override
  } else {
    16L // block0 (14 bytes) padded to a 16-byte boundary
  }
  let info_arr : Array[Byte] = []
  for _ in 0..<16 {
    info_arr.push(0)
  }
  w_u32(info_arr, 2) // block count
  w_u32(info_arr, block0.length())
  w_u32(info_arr, block0.length())
  w_u16(info_arr, 0) // block flags: none
  w_i64(info_arr, 0) // v9 explicit offset
  w_u32(info_arr, block1.length())
  w_u32(info_arr, block1.length())
  w_u16(info_arr, 0)
  w_i64(info_arr, block1_offset)
  w_u32(info_arr, 2) // node count
  w_i64(info_arr, 0)
  w_i64(info_arr, 14)
  w_u32(info_arr, 4) // serialized
  w_cstring(info_arr, "CAB-0123456789abcdef0123456789abcdef")
  w_i64(info_arr, 14)
  w_i64(info_arr, 8)
  w_u32(info_arr, 0)
  w_cstring(info_arr, "CAB-0123456789abcdef0123456789abcdef.resS")
  let info = Bytes::from_array(info_arr)
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 9)
  w_cstring(header, "5.x.x")
  w_cstring(header, "6000.7.0f1")
  let header_end = header.length() + 8 + 4 + 4 + 4
  let table_start = (header_end + 15) / 16 * 16
  let data_start = (table_start + info.length() + 15) / 16 * 16
  let total = data_start + block1_offset.to_int() + block1.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0x240) // combined info + data-stream padding
  for _ in header_end..<table_start {
    header.push(0)
  }
  w_bytes(header, info)
  for _ in (table_start + info.length())..<data_start {
    header.push(0)
  }
  w_bytes(header, block0)
  for _ in block0.length()..<block1_offset.to_int() {
    header.push(0)
  }
  w_bytes(header, block1)
  Bytes::from_array(header)
}

///|
test "format v9 explicit block offsets diagnose ok" {
  let bundle = build_bundle_v9()
  let report = @moon-unityfs.diagnose(bundle)
  assert_eq(report.verdict, "ok")
  match report.blocks_info {
    Some(info) => {
      assert_eq(info.blocks.length(), 2)
      assert_eq(info.blocks[0].offset, 0L)
      assert_eq(info.blocks[1].offset, 16L)
      assert_eq(info.nodes.length(), 2)
      assert_eq(info.blocks_end(), 24L)
    }
    None => assert_true(false)
  }
  let probed = @moon-unityfs.probe(bundle)
  assert_eq(probed.verdict, "ok")
  assert_true(probed.block_sum_ok)
  assert_eq(probed.node_count, 2)
  let checked = @moon-unityfs.doctor(bundle)
  assert_eq(checked.ok_count, 2)
  assert_eq(checked.failed_count, 0)
  assert_eq(checked.pattern, "none")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => {
      assert_eq(nodes.length(), 2)
      assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
      assert_eq(nodes[1].data, b"RESSDATA")
    }
    Err(_) => assert_true(false)
  }
}

///|
test "format v9 negative block offset is damaged" {
  let report = @moon-unityfs.diagnose(
    build_bundle_v9(block1_offset_override=-16L),
  )
  assert_eq(report.verdict, "damaged")
  assert_true(report.has_errors())
}

///|
/// Build a bundle whose engine version string is scrubbed to
/// "0.0.0" (version stamping disabled) with flag 0x200 set.
/// With `pad_data`, 16-byte padding sits between the block table
/// and the data stream, as padding-era writers emit; without it
/// the data follows the table directly, as the older
/// encryption-marker reading expects.
fn build_bundle_scrubbed_version(
  format_version~ : Int32,
  pad_data~ : Bool,
) -> Bytes {
  let info = build_blocks_info()
  let data_stream : Bytes = b"HELLO-CAB-DATARESSDATA"
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, format_version)
  w_cstring(header, "5.x.x")
  w_cstring(header, "0.0.0")
  let header_end = header.length() + 8 + 4 + 4 + 4
  let table_start = (header_end + 15) / 16 * 16
  let table_end = table_start + info.length()
  let data_start = if pad_data { (table_end + 15) / 16 * 16 } else { table_end }
  let total = data_start + data_stream.length()
  w_i64(header, total.to_int64())
  w_u32(header, info.length())
  w_u32(header, info.length())
  w_u32(header, 0x240) // combined info + flag 0x200
  for _ in header_end..<table_start {
    header.push(0)
  }
  w_bytes(header, info)
  for _ in table_end..<data_start {
    header.push(0)
  }
  w_bytes(header, data_stream)
  Bytes::from_array(header)
}

///|
test "scrubbed version format v8 reads flag 0x200 as padding" {
  // Real-corpus shape: version stamping off, format v8, padding
  // before the data stream. Reading 0x200 as the old encryption
  // marker shifts every block read early and invents trailing
  // bytes; the format version dates the writer instead.
  let bundle = build_bundle_scrubbed_version(format_version=8, pad_data=true)
  let report = @moon-unityfs.diagnose(bundle)
  assert_eq(report.verdict, "ok")
  let checked = @moon-unityfs.doctor(bundle)
  assert_eq(checked.ok_count, 1)
  assert_eq(checked.failed_count, 0)
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => {
      assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
      assert_eq(nodes[1].data, b"RESSDATA")
    }
    Err(_) => assert_true(false)
  }
}

///|
test "scrubbed version format v7 keeps no-shift reading" {
  // Before format v8 a scrubbed version cannot rule out the old
  // encryption-marker meaning, so the data start stays put.
  let bundle = build_bundle_scrubbed_version(format_version=7, pad_data=false)
  let report = @moon-unityfs.diagnose(bundle)
  assert_eq(report.verdict, "ok")
  let checked = @moon-unityfs.doctor(bundle)
  assert_eq(checked.ok_count, 1)
  assert_eq(checked.failed_count, 0)
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, b"HELLO-CAB-DATA")
    Err(_) => assert_true(false)
  }
}
