///|
/// Outcome of a repair attempt: the repaired bytes, what was done,
/// and the verdict of re-diagnosing the repaired bundle.
#derive(Debug)
pub struct RepairResult {
  data : Bytes
  actions : Array[String]
  verdict : String
}

///|
fn write_i64_be(arr : Array[Byte], offset : Int32, value : Int64) -> Unit {
  for i in 0..<8 {
    arr[offset + i] = ((value >> (56 - i * 8)) & 0xFFL).to_int().to_byte()
  }
}

///|
/// Repair the two header defects that are safe to fix mechanically:
///
/// 1. A fake-header prefix: junk bytes before the real `UnityFS`
///    signature are stripped.
/// 2. A stale declared size: the header `size` field is patched to
///    the actual bundle length.
///
/// Anything else (encryption, missing signature, damaged block data)
/// is reported, not guessed at. The repaired bytes are re-diagnosed
/// and the verdict is returned so callers can see what remains.
pub fn repair(data : Bytes) -> Result[RepairResult, String] {
  if is_webdata(data) {
    return Err(
      "UnityWebData1.0 container: the directory before the embedded bundle is legitimate, not a fake header; stripping it would destroy the container, so there is nothing to repair here",
    )
  }
  let view = data[:]
  let offset = find_bytes(view, b"UnityFS\x00"[:], 0, SIGNATURE_SEARCH_LIMIT)
  if offset < 0 {
    return Err(
      "no UnityFS signature found; the header may be replaced or encrypted, which this tool does not guess at",
    )
  }
  let actions : Array[String] = []
  let stripped : Bytes = if offset > 0 {
    actions.push("stripped \{offset} fake-header prefix bytes")
    let buf = Buffer()
    buf.write_bytesview(view[offset:])
    buf.to_bytes()
  } else {
    data
  }
  let header = match
    (Ok(parse_header(stripped[:], 0, stripped.length())) catch { e => Err(e) }) {
    Ok(h) => h
    Err(e) =>
      return Err("header still unparsable after stripping: \{e.message()}")
  }
  let mut out = stripped
  if header.size != stripped.length().to_int64() {
    let arr : Array[Byte] = []
    for b in stripped {
      arr.push(b)
    }
    write_i64_be(arr, header.size_field_offset, stripped.length().to_int64())
    actions.push("patched declared size \{header.size} -> \{stripped.length()}")
    out = Bytes::from_array(arr)
  }
  if actions.length() == 0 {
    actions.push("no header repair needed")
  }
  let verdict = diagnose(out).verdict
  Ok({ data: out, actions, verdict, })
}
