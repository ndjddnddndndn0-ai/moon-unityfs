///|
fn w_u32_le(arr : Array[Byte], v : Int32) -> Unit {
  arr.push((v & 0xFF).to_byte())
  arr.push(((v >> 8) & 0xFF).to_byte())
  arr.push(((v >> 16) & 0xFF).to_byte())
  arr.push(((v >> 24) & 0xFF).to_byte())
}

///|
/// Wrap a bundle in a UnityWebData container with a trailing
/// metadata entry, mirroring a WebGL `.data` file.
fn build_webdata(bundle : Bytes) -> Bytes {
  let meta : Bytes = b"{}"
  let bundle_path = "data.unity3d"
  let meta_path = "boot.config"
  let header_size = 20 + (12 + bundle_path.length()) + (12 + meta_path.length())
  let arr : Array[Byte] = []
  w_bytes(arr, b"UnityWebData1.0\x00")
  w_u32_le(arr, header_size)
  w_u32_le(arr, header_size)
  w_u32_le(arr, bundle.length())
  w_u32_le(arr, bundle_path.length())
  for ch in bundle_path {
    arr.push(ch.to_int().to_byte())
  }
  w_u32_le(arr, header_size + bundle.length())
  w_u32_le(arr, meta.length())
  w_u32_le(arr, meta_path.length())
  for ch in meta_path {
    arr.push(ch.to_int().to_byte())
  }
  w_bytes(arr, bundle)
  w_bytes(arr, meta)
  Bytes::from_array(arr)
}

///|
test "webdata container diagnoses embedded bundle as ok" {
  let bundle = build_bundle()
  let data = build_webdata(bundle)
  assert_true(@moon-unityfs.is_webdata(data))
  match @moon-unityfs.parse_webdata(data) {
    Ok(container) => {
      assert_eq(container.entries.length(), 2)
      assert_eq(container.entries[0].path, "data.unity3d")
      assert_eq(container.entries[0].size, bundle.length().to_int64())
    }
    Err(_) => assert_true(false)
  }
  let report = @moon-unityfs.diagnose(data)
  assert_eq(report.verdict, "ok")
  assert_eq(report.signature_offset, 20 + 24 + 23)
  assert_true(!report.has_errors())
  let mut saw_container = false
  for f in report.findings {
    if f.code == "WEBDATA_CONTAINER" {
      saw_container = true
    }
    assert_true(f.code != "FAKE_HEADER_PREFIX")
    assert_true(f.code != "SIZE_MISMATCH")
  }
  assert_true(saw_container)
  let probed = @moon-unityfs.probe(data)
  assert_eq(probed.verdict, "ok")
  assert_eq(probed.chosen_offset, report.signature_offset)
}

///|
test "repair refuses to strip a webdata container" {
  let data = build_webdata(build_bundle())
  match @moon-unityfs.repair(data) {
    Ok(_) => assert_true(false)
    Err(msg) => assert_true(msg.contains("UnityWebData"))
  }
}

///|
test "malformed webdata directory is damaged, not fake-header" {
  let data = build_webdata(build_bundle())
  let arr : Array[Byte] = []
  w_bytes(arr, data)
  // Inflate the first entry's size past the end of the file.
  arr[24] = 0xFF
  arr[25] = 0xFF
  let report = @moon-unityfs.diagnose(Bytes::from_array(arr))
  assert_eq(report.verdict, "damaged")
  let mut saw_parse_error = false
  for f in report.findings {
    if f.code == "WEBDATA_PARSE" {
      saw_parse_error = true
    }
  }
  assert_true(saw_parse_error)
}

///|
test "webdata container without a bundle warns" {
  let arr : Array[Byte] = []
  let path = "boot.config"
  let header_size = 20 + 12 + path.length()
  w_bytes(arr, b"UnityWebData1.0\x00")
  w_u32_le(arr, header_size)
  w_u32_le(arr, header_size)
  w_u32_le(arr, 2)
  w_u32_le(arr, path.length())
  for ch in path {
    arr.push(ch.to_int().to_byte())
  }
  w_bytes(arr, b"{}")
  let report = @moon-unityfs.diagnose(Bytes::from_array(arr))
  assert_eq(report.verdict, "ok-with-warnings")
  assert_eq(report.signature_offset, -1)
}

///|
test "truncated webdata signature is not a container" {
  assert_true(!@moon-unityfs.is_webdata(b"UnityWebData1.0"))
  assert_true(!@moon-unityfs.is_webdata(b"UnityWeb\x00junk"))
  match @moon-unityfs.parse_webdata(b"UnityWebData1.0\x00\x14\x00") {
    Ok(_) => assert_true(false)
    Err(_) => ()
  }
}
