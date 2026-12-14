///|
test "scan summary of healthy bundle" {
  let summary = @moon-unityfs.scan_summary(build_bundle())
  assert_eq(summary.verdict, "ok")
  assert_eq(summary.signature_offset, 0)
  assert_eq(summary.compression, "none")
  assert_eq(summary.block_info, "head")
  assert_true(summary.size > 0)
  let line = summary.to_json_line("a/b.bundle")
  assert_true(line.contains("\"path\": \"a/b.bundle\""))
  assert_true(line.contains("\"verdict\": \"ok\""))
  assert_true(line.contains("\"block_info\": \"head\""))
}

///|
test "scan summary distinguishes placement and compression" {
  let tail = @moon-unityfs.scan_summary(build_bundle_at_end())
  assert_eq(tail.block_info, "tail")
  assert_eq(tail.verdict, "ok")
  let lz4 = @moon-unityfs.scan_summary(build_bundle(lz4_info=true))
  assert_eq(lz4.compression, "lz4")
  assert_eq(lz4.block_info, "head")
}

///|
test "scan summary of non-unityfs input" {
  let summary = @moon-unityfs.scan_summary(b"not a bundle at all")
  assert_eq(summary.verdict, "not-unityfs")
  assert_eq(summary.signature_offset, -1)
  assert_eq(summary.compression, "unknown")
  assert_eq(summary.block_info, "unknown")
}
