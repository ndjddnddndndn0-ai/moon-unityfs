///|
/// Decode a hex string into bytes (test vectors below were produced
/// by Python's `lzma` module with FORMAT_ALONE; regenerate with
/// tools/make_lzma_fixtures.py --vectors).
fn unhex(s : String) -> Bytes {
  fn nibble(ch : Char) -> Int32 {
    if ch >= '0' && ch <= '9' {
      ch.to_int() - '0'.to_int()
    } else {
      ch.to_int() - 'a'.to_int() + 10
    }
  }
  let arr : Array[Byte] = []
  let chars = s.to_array()
  let mut i = 0
  while i + 1 < chars.length() {
    arr.push(((nibble(chars[i]) << 4) | nibble(chars[i + 1])).to_byte())
    i += 2
  }
  Bytes::from_array(arr)
}

///|
test "lzma decoder: repeated short payload" {
  let comp = unhex(
    "5d00008000ffffffffffffffff00241145cf72e021a9b86a5c596c6c1a95edeceb23734b2e84cbfffff98b4000",
  )
  match @moon-unityfs.lzma_decompress(comp[:], 88) {
    Ok(out) => {
      assert_eq(out.length(), 88)
      assert_eq(out[0:22], b"HELLO-CAB-DATARESSDATA"[:])
      assert_eq(out[66:88], b"HELLO-CAB-DATARESSDATA"[:])
    }
    Err(msg) => fail("lzma decode failed: \{msg}")
  }
}

///|
test "lzma decoder: text with matches and repeat matches" {
  let comp = unhex(
    "5d00008000ffffffffffffffff002a1a08a2032566f14b78c5a205ff2ee6d9d2201aad34f8e21de84136fadc0669bb3ce410342709ebb366e3ed3798ed92add52745081ad5b9bdffffed380000",
  )
  match @moon-unityfs.lzma_decompress(comp[:], 1350) {
    Ok(out) => {
      assert_eq(out.length(), 1350)
      assert_eq(out[0:45], b"The quick brown fox jumps over the lazy dog. "[:])
      assert_eq(
        out[1305:1350],
        b"The quick brown fox jumps over the lazy dog. "[:],
      )
    }
    Err(msg) => fail("lzma decode failed: \{msg}")
  }
}

///|
test "lzma decoder: far distance match" {
  // 60 numbered records, 60 filler records, then the first block
  // again: the repeat is a match at distance 7020, exercising
  // direct distance bits plus the align model.
  let comp = unhex(
    "5d00008000ffffffffffffffff0039194891b1a3b6c870e0ac04e941a9f526c1054f9c9a3a746553545a2f7fc97c4727e93323c4937740ba8e993afc4ee2c8e4a2533ab0852880d9a8979f2b8b9bc1f48b6d8d8d3af15017b032530c638cf24bbd1b5870c49b59b2e5c1a734bce28ab8b22ad857d348c65d02c6e0a4fbb2d227564610fd42a4a160cee81429a08fa4ad959cca5313c31730eda2ad5966b7d121a2c2f546a815e581b5dd36003e8b4239c8265e0a298c4fad98e9a91e826dc83c9a4dab5dcadd23bd3feb0bfc2ca7fad11a99b1cfa12d35c2203d733fd26c45e227a5ea5a7095a73f2f63d83e2b59b7be807e82644fe328a980f6cef3ac655f7054407026441c67a2b7bd5673762cb82ebadb8347e955a78f5a785909efb43db717340c8bd8f315c7041dfe8b7892",
  )
  match @moon-unityfs.lzma_decompress(comp[:], 10560) {
    Ok(out) => {
      assert_eq(out.length(), 10560)
      assert_eq(out[0:3540], out[7020:10560])
      assert_eq(out[0:14], b"record 0000: a"[:])
    }
    Err(msg) => fail("lzma decode failed: \{msg}")
  }
}

///|
test "lzma decoder: lc/lp/pb variants and small dictionary" {
  let vectors = [
    // lc=0 lp=2 pb=0
    "1200008000ffffffffffffffff002a1ad9d47444ef2946d0a57ee4b86481095989fe990ec97ac02e09f6b16d36dbbb36494ccc81fa18602587681a001d5406ad6534158a6c702fc5bffe5f1000",
    // lc=4 lp=0 pb=4
     "b800008000ffffffffffffffff002a1a08a20308f26027cadf27fd7e2d6c85b39ab4f78df3eec7dcf0275fadb562dda493543adc96da90ab4fafdb217823e47872959a4777f15c6db7ffffedff0000",
    // lc=2 lp=2 pb=2, 4 KiB dictionary
     "6e00100000ffffffffffffffff002a1a08a203c38e78bde1b18f38afab08fca4ee98130894c2d1d6ddcf465f8954d2024b2283facbba586e7e79b8281e8aebbc4bf5dbd45bd62444edfffffc4ae000",
  ]
  for hex in vectors {
    let comp = unhex(hex)
    match @moon-unityfs.lzma_decompress(comp[:], 1350) {
      Ok(out) =>
        assert_eq(
          out[0:45],
          b"The quick brown fox jumps over the lazy dog. "[:],
        )
      Err(msg) => fail("lzma decode failed: \{msg}")
    }
  }
}

///|
test "lzma decoder: incompressible random payload" {
  let comp = unhex(
    "5d00008000ffffffffffffffff005293554181287d5e0fdde5f2f90adf58062101c5fd6060df655de7886564296371200acff350b985c1e7e62ea23fe5aa8ba499ea7889a9f84744861be3d2a3daf159ac54cfab486adb44bd4f4c830ecee7213e5e5b674f63631b2109d3c9d19e9ea9737ba48d852b7c2296d99a4278e951f0536503a348c67886ff269f8f1590ba70308a93bed6a85fa02789d58a4bd8733f36805c3bab891710bc255cce0c84150a2d70b69e77cb744cafbbe4a81bf8ab256c4ee044957a333a1cf8be7ac0770c590516061d6439eff57792e2497369330844d1ae8383500ac10e292427715006ccec18c36b0b3e8c8eb122d30187127f46decbed0d9a636e7b3829d828f2f7b06dc63328d2943e8f910f12cedc281cba3a5df9bdb7a95b57ffba63edf1909284e44e955a999a74e9acf59e911dde512ddfb295963ea0422d17929796ffffee250000",
  )
  match @moon-unityfs.lzma_decompress(comp[:], 300) {
    Ok(out) => {
      assert_eq(out.length(), 300)
      assert_eq(out[0:8], unhex("a54dca182530bb1d")[:])
      assert_eq(out[292:300], unhex("d53ec8e2a1257bdb")[:])
      let mut sum = 0
      for b in out {
        sum += b.to_int()
      }
      assert_eq(sum, 38119)
    }
    Err(msg) => fail("lzma decode failed: \{msg}")
  }
}

///|
test "lzma decoder: long runs via repeat matches" {
  let comp = unhex(
    "5d00008000ffffffffffffffff00006ffdffffa3b7ff473e481572396151b89228e6a38607f9eecdcfbc02b6480df59c3214717afbe2bffffd504000",
  )
  match @moon-unityfs.lzma_decompress(comp[:], 8000) {
    Ok(out) => {
      assert_eq(out.length(), 8000)
      assert_eq(out[4999], 0)
      assert_eq(out[5000], 'A'.to_int().to_byte())
      assert_eq(out[7999], 'A'.to_int().to_byte())
    }
    Err(msg) => fail("lzma decode failed: \{msg}")
  }
}

///|
test "lzma decoder: props-only header and known-size header" {
  let alone = unhex(
    "5d00008000ffffffffffffffff00241145cf72e021a9b86a5c596c6c1a95edeceb23734b2e84cbfffff98b4000",
  )
  // Strip the 8-byte size field: properties + dictionary only.
  let props_only = alone[0:5].to_owned()
  let tail = alone[13:alone.length()].to_owned()
  let joined : Array[Byte] = []
  for b in props_only {
    joined.push(b)
  }
  for b in tail {
    joined.push(b)
  }
  match @moon-unityfs.lzma_decompress(Bytes::from_array(joined)[:], 88) {
    Ok(out) => assert_eq(out[0:22], b"HELLO-CAB-DATARESSDATA"[:])
    Err(msg) => fail("props-only decode failed: \{msg}")
  }
  // Patch the size field to the true size (88, little-endian).
  let known : Array[Byte] = []
  for i, b in alone {
    known.push(if i == 5 { 88 } else if i > 5 && i < 13 { 0 } else { b })
  }
  match @moon-unityfs.lzma_decompress(Bytes::from_array(known)[:], 88) {
    Ok(out) => assert_eq(out[0:22], b"HELLO-CAB-DATARESSDATA"[:])
    Err(msg) => fail("known-size decode failed: \{msg}")
  }
}

///|
test "lzma decoder: corrupt streams error, never panic" {
  let alone = unhex(
    "5d00008000ffffffffffffffff00241145cf72e021a9b86a5c596c6c1a95edeceb23734b2e84cbfffff98b4000",
  )
  // Every truncation must error (or, only for the last bytes of
  // range-coder flush, still produce the full output).
  for cut in 0..<alone.length() {
    match @moon-unityfs.lzma_decompress(alone[0:cut], 88) {
      Ok(out) => assert_eq(out.length(), 88)
      Err(_) => ()
    }
  }
  // Bad properties byte.
  match
    @moon-unityfs.lzma_decompress(
      unhex("ff0000800000000000000000000000000000")[:],
      10,
    ) {
    Ok(_) => fail("bad props accepted")
    Err(_) => ()
  }
  // Random garbage with a plausible header.
  let garbage : Array[Byte] = [0x5D, 0, 0, 0x80, 0]
  let mut x = 12345
  for _ in 0..<200 {
    x = (x * 1103515245 + 12345) & 0x7FFFFFFF
    garbage.push(((x >> 16) & 0xFF).to_byte())
  }
  match @moon-unityfs.lzma_decompress(Bytes::from_array(garbage)[:], 100000) {
    Ok(out) => assert_eq(out.length(), 100000)
    Err(_) => ()
  }
}

///|
/// The 1350-byte payload shared by the LZMA bundle fixtures
/// (tools/make_lzma_fixtures.py builds the same bundles on disk).
fn lzma_payload() -> Bytes {
  let arr : Array[Byte] = []
  for _ in 0..<30 {
    w_bytes(arr, b"The quick brown fox jumps over the lazy dog. ")
  }
  Bytes::from_array(arr)
}

///|
/// Assemble a bundle from a stored block table and stored blocks.
/// `info_uncompressed` is the decompressed block-table size.
fn build_lzma_bundle(
  header_flags : Int32,
  stored_info : Bytes,
  info_uncompressed : Int32,
  stored_blocks : Array[Bytes],
) -> Bytes {
  let header : Array[Byte] = []
  w_cstring(header, "UnityFS")
  w_u32(header, 6)
  w_cstring(header, "5.x.x")
  w_cstring(header, "2019.4.9f1")
  let mut blocks_len = 0
  for b in stored_blocks {
    blocks_len += b.length()
  }
  let total = header.length() +
    8 +
    4 +
    4 +
    4 +
    stored_info.length() +
    blocks_len
  w_i64(header, total.to_int64())
  w_u32(header, stored_info.length())
  w_u32(header, info_uncompressed)
  w_u32(header, header_flags)
  w_bytes(header, stored_info)
  for b in stored_blocks {
    w_bytes(header, b)
  }
  Bytes::from_array(header)
}

///|
/// Plain (uncompressed) block table for one node spanning
/// `node_size` bytes over the given (uncompressed, compressed,
/// flags) blocks.
fn plain_blocks_info(
  blocks : Array[(Int32, Int32, Int32)],
  node_size : Int32,
) -> Bytes {
  let info : Array[Byte] = []
  for _ in 0..<16 {
    info.push(0)
  }
  w_u32(info, blocks.length())
  for (u, c, f) in blocks {
    w_u32(info, u)
    w_u32(info, c)
    w_u16(info, f)
  }
  w_u32(info, 1)
  w_i64(info, 0)
  w_i64(info, node_size.to_int64())
  w_u32(info, 4)
  w_cstring(info, "CAB-0123456789abcdef0123456789abcdef")
  Bytes::from_array(info)
}

///|
test "lzma block table: diagnose, probe, doctor, extract" {
  // Block table LZMA-compressed (91 -> 62 bytes); the single data
  // block is stored plain with zero flag bits (header bits
  // describe the table only).
  let stored_info = unhex(
    "5d00008000ffffffffffffffff000066da67903460ab4c1c6a92f26dc72e1b29336458663a8787968944877ceab3052bececab8a6421e0dbffffeaa7e000",
  )
  let bundle = build_lzma_bundle(0x41, stored_info, 91, [lzma_payload()])
  let report = @moon-unityfs.diagnose(bundle)
  assert_eq(report.verdict, "ok")
  match report.blocks_info {
    Some(info) => {
      assert_eq(info.blocks.length(), 1)
      assert_eq(info.nodes.length(), 1)
      assert_eq(info.nodes[0].size, 1350L)
    }
    None => fail("lzma block table unreadable")
  }
  let probed = @moon-unityfs.probe(bundle)
  assert_eq(probed.compression, "lzma")
  assert_eq(probed.candidates[0].score, 6)
  assert_eq(probed.first_block, "ok")
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.pattern, "none")
  assert_eq(doc.blocks[0].status, "ok")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, lzma_payload())
    Err(msg) => fail("extract failed: \{msg}")
  }
}

///|
test "lzma data block: diagnose, doctor, extract" {
  let comp_payload = unhex(
    "5d00008000ffffffffffffffff002a1a08a2032566f14b78c5a205ff2ee6d9d2201aad34f8e21de84136fadc0669bb3ce410342709ebb366e3ed3798ed92add52745081ad5b9bdffffed380000",
  )
  let info = plain_blocks_info([(1350, comp_payload.length(), 1)], 1350)
  let bundle = build_lzma_bundle(0x40, info, info.length(), [comp_payload])
  assert_eq(@moon-unityfs.diagnose(bundle).verdict, "ok")
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.pattern, "none")
  assert_eq(doc.blocks[0].compression, "lzma")
  assert_eq(doc.blocks[0].status, "ok")
  assert_eq(@moon-unityfs.probe(bundle).first_block, "ok")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, lzma_payload())
    Err(msg) => fail("extract failed: \{msg}")
  }
}

///|
test "lzma mixed flags: lzma + lz4 + plain blocks, lzma table" {
  let payload = lzma_payload()
  let chunk_lzma = unhex(
    "5d00008000ffffffffffffffff002a1a08a2032566f14b78c5a205ff2ee6d9d2201aad34f8e21de84136fadc0669bb3ce410342709ebb366e3ed3798ed927dec04b7ffffea548000",
  )
  let chunk_lz4 = lz4_literals(payload[450:900].to_owned())
  let chunk_plain = payload[900:1350].to_owned()
  let stored_info = unhex(
    "5d00008000ffffffffffffffff000066da6b90241a00b170b365064d384834055aa331d90a25050021d951367068d2fd3c71d7f2de920594bfbcc549e461cd7ded87624643ffff34210000",
  )
  let bundle = build_lzma_bundle(0x41, stored_info, 111, [
    chunk_lzma, chunk_lz4, chunk_plain,
  ])
  assert_eq(@moon-unityfs.diagnose(bundle).verdict, "ok")
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.pattern, "none")
  assert_eq(doc.ok_count, 3)
  assert_eq(doc.blocks[0].compression, "lzma")
  assert_eq(doc.blocks[1].compression, "lz4")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(nodes) => assert_eq(nodes[0].data, payload)
    Err(msg) => fail("extract failed: \{msg}")
  }
}

///|
test "zero block flags are uncompressed even under lzma header" {
  let comp_payload = unhex(
    "5d00008000ffffffffffffffff002a1a08a2032566f14b78c5a205ff2ee6d9d2201aad34f8e21de84136fadc0669bb3ce410342709ebb366e3ed3798ed92add52745081ad5b9bdffffed380000",
  )
  let stored_info = unhex(
    "5d00008000ffffffffffffffff000066da67903460ad70bee4c8ff11073982735fa1f617112678f9a115aff8e8639a625667f899e93dfcc103ffffef8b4000",
  )
  // The block table is LZMA (header 0x41) but the data block's
  // own flag bits are zero, so its bytes are stored uncompressed
  // by definition. They happen to be an LZMA stream shorter than
  // the declared uncompressed size, which is inconsistent for a
  // plain block: doctor reports it failed as "none" and extract
  // refuses, instead of inheriting the header method and
  // silently transforming the payload.
  let bundle = build_lzma_bundle(0x41, stored_info, 91, [comp_payload])
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.blocks[0].compression, "none")
  assert_eq(doc.blocks[0].status, "failed")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(_) => fail("zero-flag short block extracted")
    Err(_) => ()
  }
}

///|
test "corrupt lzma data block: doctor failed, extract refuses" {
  let garbage : Array[Byte] = []
  for _ in 0..<77 {
    garbage.push(0xFF)
  }
  let info = plain_blocks_info([(1350, 77, 1)], 1350)
  let bundle = build_lzma_bundle(0x40, info, info.length(), [
    Bytes::from_array(garbage),
  ])
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.blocks[0].status, "failed")
  assert_eq(doc.pattern, "all")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(_) => fail("corrupt lzma block extracted")
    Err(_) => ()
  }
}

///|
test "corrupt lzma block table: unreadable finding, no panic" {
  let garbage : Array[Byte] = []
  for _ in 0..<62 {
    garbage.push(0xFF)
  }
  let bundle = build_lzma_bundle(0x41, Bytes::from_array(garbage), 91, [
    lzma_payload(),
  ])
  let report = @moon-unityfs.diagnose(bundle)
  assert_eq(report.blocks_info is None, true)
  let doc = @moon-unityfs.doctor(bundle)
  assert_eq(doc.pattern, "unknown")
  match @moon-unityfs.extract_nodes(bundle) {
    Ok(_) => fail("corrupt lzma table extracted")
    Err(_) => ()
  }
}
