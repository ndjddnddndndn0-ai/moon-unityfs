///|
/// Build a bundle with `block_count` 22-byte blocks. Blocks whose
/// index is in `corrupt` are stored as LZ4-flagged garbage that
/// cannot decompress; the rest are stored uncompressed with
/// zero flag bits.
fn build_multi_block_bundle(
  block_count : Int32,
  corrupt : Array[Int32],
) -> Bytes {
  let info : Array[Byte] = []
  for _ in 0..<16 {
    info.push(0)
  }
  w_u32(info, block_count)
  for i in 0..<block_count {
    w_u32(info, 22) // uncompressed size
    w_u32(info, 22) // compressed size
    w_u16(info, if corrupt.contains(i) { 2 } else { 0 }) // lz4 or uncompressed
  }
  w_u32(info, 1) // node count
  w_i64(info, 0)
  w_i64(info, (block_count * 22).to_int64())
  w_u32(info, 4) // serialized
  w_cstring(info, "CAB-0123456789abcdef0123456789abcdef")
  let info_bytes = Bytes::from_array(info)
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
    info_bytes.length() +
    block_count * 22
  w_i64(header, total.to_int64())
  w_u32(header, info_bytes.length())
  w_u32(header, info_bytes.length())
  w_u32(header, 0x40) // combined info, no compression
  w_bytes(header, info_bytes)
  for i in 0..<block_count {
    if corrupt.contains(i) {
      for _ in 0..<22 {
        header.push(0xFF)
      }
    } else {
      w_bytes(header, b"HELLO-CAB-DATARESSDATA")
    }
  }
  Bytes::from_array(header)
}

///|
test "doctor healthy bundle pattern none" {
  let result = @moon-unityfs.doctor(build_bundle())
  assert_eq(result.pattern, "none")
  assert_eq(result.blocks.length(), 1)
  assert_eq(result.blocks[0].status, "ok")
  assert_eq(result.ok_count, 1)
  assert_eq(result.failed_count, 0)
  assert_true(result.to_json().contains("\"pattern\": \"none\""))
}

///|
test "doctor truncated single-block bundle pattern all" {
  // One block, cut short: the only block fails, which reads as
  // "all" — a one-block bundle has no failure distribution.
  let healthy = build_bundle()
  let cut = healthy[:healthy.length() - 5].to_owned()
  let result = @moon-unityfs.doctor(cut)
  assert_eq(result.blocks.length(), 1)
  assert_eq(result.blocks[0].status, "failed")
  assert_eq(result.pattern, "all")
}

///|
test "doctor first block corrupt pattern first-only" {
  let result = @moon-unityfs.doctor(build_multi_block_bundle(3, [0]))
  assert_eq(result.blocks.length(), 3)
  assert_eq(result.blocks[0].status, "failed")
  assert_eq(result.blocks[0].compression, "lz4")
  assert_eq(result.blocks[1].status, "ok")
  assert_eq(result.blocks[2].status, "ok")
  assert_eq(result.pattern, "first-only")
}

///|
test "doctor last block corrupt pattern last-only" {
  let result = @moon-unityfs.doctor(build_multi_block_bundle(3, [2]))
  assert_eq(result.blocks[2].status, "failed")
  assert_eq(result.failed_count, 1)
  assert_eq(result.pattern, "last-only")
}

///|
test "doctor scattered failures pattern scattered" {
  let result = @moon-unityfs.doctor(build_multi_block_bundle(4, [1, 3]))
  assert_eq(result.failed_count, 2)
  assert_eq(result.ok_count, 2)
  assert_eq(result.pattern, "scattered")
}

///|
test "doctor non-unityfs input pattern unknown" {
  let result = @moon-unityfs.doctor(b"hello world, not a bundle")
  assert_eq(result.blocks.length(), 0)
  assert_eq(result.pattern, "unknown")
  assert_eq(result.verdict, "not-unityfs")
}

///|
test "doctor lz4 block table with plain data block pattern none" {
  // Header compression bits describe the block table only; the
  // data block has zero flag bits and is stored plain.
  let result = @moon-unityfs.doctor(build_bundle(lz4_info=true))
  assert_eq(result.pattern, "none")
  assert_eq(result.blocks[0].status, "ok")
  assert_eq(result.blocks[0].compression, "none")
}

///|
test "zero-flag block payload that decodes as header method stays raw" {
  // Regression: header bits say the block table is LZ4; the data
  // block has zero flag bits (stored uncompressed) and its
  // payload happens to be a valid LZ4 stream decoding to
  // different bytes of the same length. Extract must return the
  // payload byte-for-byte, never the LZ4 decoding.
  let payload : Bytes = b"\x40ABCD\x04\x00\x10E"
  let info : Array[Byte] = []
  for _ in 0..<16 {
    info.push(0)
  }
  w_u32(info, 1) // block count
  w_u32(info, payload.length()) // uncompressed size
  w_u32(info, payload.length()) // compressed size
  w_u16(info, 0) // block flags: uncompressed
  w_u32(info, 1) // node count
  w_i64(info, 0)
  w_i64(info, payload.length().to_int64())
  w_u32(info, 4) // serialized
  w_cstring(info, "CAB-0123456789abcdef0123456789abcdef")
  let info_bytes = Bytes::from_array(info)
  let stored_info = lz4_literals(info_bytes)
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
    payload.length()
  w_i64(header, total.to_int64())
  w_u32(header, stored_info.length())
  w_u32(header, info_bytes.length())
  w_u32(header, 0x42) // combined info, LZ4 block table
  w_bytes(header, stored_info)
  w_bytes(header, payload)
  let bundle = Bytes::from_array(header)
  assert_eq(@moon-unityfs.diagnose(bundle).verdict, "ok")
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.blocks[0].compression, "none")
  assert_eq(doc.blocks[0].status, "ok")
  assert_eq(@moon-unityfs.probe(bundle).first_block, "ok")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, payload)
    Err(msg) => fail("extract failed: \{msg}")
  }
}
