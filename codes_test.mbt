///|
/// Copy a bundle and patch big-endian u32 fields in place. In the
/// standard fixture the declared-size field sits at offset 29 and
/// the flags word at offset 45.
fn patch_u32(data : Bytes, offset : Int32, value : Int32) -> Bytes {
  let arr : Array[Byte] = []
  for b in data {
    arr.push(b)
  }
  arr[offset] = ((value >> 24) & 0xFF).to_byte()
  arr[offset + 1] = ((value >> 16) & 0xFF).to_byte()
  arr[offset + 2] = ((value >> 8) & 0xFF).to_byte()
  arr[offset + 3] = (value & 0xFF).to_byte()
  Bytes::from_array(arr)
}

///|
test "stable code registry is unique and well-formed" {
  let registry = @moon-unityfs.all_finding_codes()
  assert_eq(registry.length(), 46)
  let legacy_seen : Array[String] = []
  let stable_seen : Array[String] = []
  for (legacy, stable) in registry {
    assert_true(!legacy_seen.contains(legacy))
    assert_true(!stable_seen.contains(stable))
    legacy_seen.push(legacy)
    stable_seen.push(stable)
    assert_true(
      stable.has_prefix("E_") ||
      stable.has_prefix("I_") ||
      stable.has_prefix("OK_"),
    )
    assert_eq(@moon-unityfs.stable_error_code(legacy), stable)
  }
}

///|
test "roadmap stable codes resolve as published" {
  assert_eq(@moon-unityfs.stable_error_code("NO_SIGNATURE"), "E_MAGIC")
  assert_eq(
    @moon-unityfs.stable_error_code("SIZE_MISMATCH"),
    "E_FILESIZE_MISMATCH",
  )
  assert_eq(@moon-unityfs.stable_error_code("FLAGS_INVALID"), "E_FLAGS_INVALID")
  assert_eq(@moon-unityfs.stable_error_code("DATA_TRUNCATED"), "E_BLOCK_SUM")
  assert_eq(@moon-unityfs.stable_error_code("NODE_OUT_OF_RANGE"), "E_NODE_OOB")
  assert_eq(@moon-unityfs.stable_error_code("TRUNCATED_FILE"), "E_TRUNCATED")
  assert_eq(
    @moon-unityfs.stable_error_code("ENCRYPTED_HEADER"),
    "E_ENCRYPTED_HEADER",
  )
  assert_eq(@moon-unityfs.stable_error_code("NO_SUCH_CODE"), "E_UNKNOWN")
}

///|
test "findings carry stable codes and report lists branch keys" {
  let healthy = @moon-unityfs.diagnose(build_bundle())
  assert_eq(healthy.error_codes().length(), 0)
  assert_eq(healthy.findings[0].error_code, "OK_STRUCTURE")
  let garbage = @moon-unityfs.diagnose(b"not a bundle at all")
  assert_true(garbage.error_codes().contains("E_MAGIC"))
  let fake = @moon-unityfs.diagnose(b"JUNKJUNK" + build_bundle())
  assert_eq(fake.verdict, "repairable-fake-header")
  assert_true(fake.error_codes().contains("E_FAKE_HEADER"))
  for f in fake.findings {
    assert_true(f.error_code != "E_UNKNOWN")
  }
}

///|
test "illegal compression bits are damaged, not a warning" {
  // Flags 0x40 | 0x3F: compression bits 63, declared size intact.
  let data = patch_u32(build_bundle(), 45, 0x7F)
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "damaged")
  assert_true(report.error_codes().contains("E_FLAGS_INVALID"))
  assert_true(!report.error_codes().contains("E_ENCRYPTED_HEADER"))
}

///|
test "illegal flags plus size mismatch reads as encrypted header" {
  let sized = patch_u32(build_bundle(), 29, 0x7FFFFFFF)
  let data = patch_u32(sized, 45, 0x7F)
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "damaged")
  assert_true(report.error_codes().contains("E_FLAGS_INVALID"))
  assert_true(report.error_codes().contains("E_ENCRYPTED_HEADER"))
  assert_true(report.error_codes().contains("E_TRUNCATED"))
}

///|
test "scan summary and JSON carry stable error codes" {
  let summary = @moon-unityfs.scan_summary(b"not a bundle at all")
  assert_true(summary.error_codes.contains("E_MAGIC"))
  assert_true(summary.to_json_line("x.bundle").contains("\"E_MAGIC\""))
  assert_true(summary.to_text_line("x.bundle").contains("codes=E_MAGIC"))
  let healthy = @moon-unityfs.scan_summary(build_bundle())
  assert_eq(healthy.error_codes.length(), 0)
  assert_true(healthy.to_json_line("x.bundle").contains("\"error_codes\": []"))
  let report = @moon-unityfs.diagnose(b"not a bundle at all")
  assert_true(report.to_json().contains("\"error_code\": \"E_MAGIC\""))
  assert_true(report.to_text().contains("E_MAGIC (NO_SIGNATURE)"))
}
