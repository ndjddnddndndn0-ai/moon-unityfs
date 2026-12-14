///|
test "probe healthy bundle picks offset 0 with full score" {
  let result = @moon-unityfs.probe(build_bundle())
  assert_eq(result.candidates.length(), 1)
  assert_eq(result.candidates[0].offset, 0)
  assert_eq(result.candidates[0].score, 6)
  assert_eq(result.chosen_offset, 0)
  assert_eq(result.block_info, "head")
  assert_eq(result.compression, "none")
  assert_eq(result.block_count, 1)
  assert_eq(result.node_count, 2)
  assert_true(result.block_sum_ok)
  assert_eq(result.first_block, "ok")
  assert_eq(result.verdict, "ok")
  assert_true(result.to_json().contains("\"chosen_offset\": 0"))
}

///|
test "probe sees through a decoy signature to the real header" {
  // A stub signature in a fake header, then the real bundle. The
  // decoy cannot pass the size/flags/block-table checks, so the
  // real header at the prefix length must win.
  let healthy = build_bundle()
  let prefix : Bytes = b"UnityFS\x00JUNKJUNKJUNK"
  let arr : Array[Byte] = []
  w_bytes(arr, prefix)
  w_bytes(arr, healthy)
  let result = @moon-unityfs.probe(Bytes::from_array(arr))
  assert_eq(result.candidates.length(), 2)
  assert_eq(result.candidates[0].offset, 0)
  assert_eq(result.candidates[1].offset, prefix.length())
  assert_true(result.candidates[1].score > result.candidates[0].score)
  assert_eq(result.chosen_offset, prefix.length())
  assert_eq(result.verdict, "repairable-fake-header")
  assert_true(result.block_sum_ok)
  assert_eq(result.first_block, "ok")
}

///|
test "probe truncated bundle reports damaged and failed first block" {
  let healthy = build_bundle()
  let cut = healthy[:healthy.length() - 5].to_owned()
  let result = @moon-unityfs.probe(cut)
  assert_eq(result.chosen_offset, 0)
  assert_true(!result.candidates[0].size_matches)
  assert_true(!result.block_sum_ok)
  assert_eq(result.first_block, "failed")
  assert_eq(result.verdict, "damaged")
}

///|
test "probe non-unityfs input has no candidates" {
  let result = @moon-unityfs.probe(b"hello world, not a bundle")
  assert_eq(result.candidates.length(), 0)
  assert_eq(result.chosen_offset, -1)
  assert_eq(result.block_info, "unknown")
  assert_eq(result.first_block, "unknown")
  assert_eq(result.verdict, "not-unityfs")
}
