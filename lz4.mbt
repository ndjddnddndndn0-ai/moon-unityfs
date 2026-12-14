///|
/// Pure-MoonBit LZ4 block decompression (the raw block format Unity
/// uses for block tables and data blocks; no frame header).
///
/// Returns the decompressed bytes, or an error string when the input
/// is malformed or does not produce exactly `expected_size` bytes.
pub fn lz4_decompress(
  src : BytesView,
  expected_size : Int32,
) -> Result[Bytes, String] {
  if expected_size < 0 {
    return Err("negative expected size")
  }
  let out : Array[Byte] = []
  let mut i = 0
  let n = src.length()
  while i < n {
    let token = src[i].to_int()
    i += 1
    // Literal run.
    let mut literal_len = token >> 4
    if literal_len == 15 {
      let mut ext = 255
      while ext == 255 {
        if i >= n {
          return Err("truncated literal length")
        }
        ext = src[i].to_int()
        i += 1
        literal_len += ext
      }
    }
    if i + literal_len > n {
      return Err("literal run overruns input")
    }
    for j in 0..<literal_len {
      out.push(src[i + j])
    }
    i += literal_len
    if i >= n {
      break
    }
    // Match copy.
    if i + 2 > n {
      return Err("truncated match offset")
    }
    let offset = src[i].to_int() | (src[i + 1].to_int() << 8)
    i += 2
    if offset == 0 {
      return Err("zero match offset")
    }
    let mut match_len = token & 0x0F
    if match_len == 15 {
      let mut ext = 255
      while ext == 255 {
        if i >= n {
          return Err("truncated match length")
        }
        ext = src[i].to_int()
        i += 1
        match_len += ext
      }
    }
    match_len += 4
    let produced = out.length()
    if offset > produced {
      return Err("match offset before output start")
    }
    let mut start = produced - offset
    for _ in 0..<match_len {
      out.push(out[start])
      start += 1
    }
  }
  let bytes = Bytes::from_array(out)
  if bytes.length() != expected_size {
    return Err(
      "size mismatch: produced \{bytes.length()}, expected \{expected_size}",
    )
  }
  Ok(bytes)
}
