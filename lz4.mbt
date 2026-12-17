///|
/// Pure-MoonBit LZ4 block decompression (the raw block format Unity
/// uses for block tables and data blocks; no frame header).
///
/// Returns the decompressed bytes, or an error string when the input
/// is malformed or does not produce exactly `expected_size` bytes.
/// Consumption is exact: once `expected_size` bytes are produced the
/// input must be exhausted — a trailing token (even a single `0x00`
/// endmark) after a match- or literal-ending stream is an error,
/// never silently ignored. The one exception is the empty stream:
/// zero expected bytes accept an empty input or the single `0x00`
/// token writers emit for an empty block.
pub fn lz4_decompress(
  src : BytesView,
  expected_size : Int32,
) -> Result[Bytes, String] {
  if expected_size < 0 {
    return Err("negative expected size")
  }
  if expected_size == 0 {
    if src.length() == 0 || (src.length() == 1 && src[0] == 0) {
      return Ok(Bytes::from_array([]))
    }
    return Err("lz4 stream declares zero output but carries input bytes")
  }
  let out : Array[Byte] = []
  let mut i = 0
  let n = src.length()
  while i < n {
    if out.length() == expected_size {
      return Err(
        "lz4 stream has \{n - i} trailing bytes after producing \{expected_size} bytes",
      )
    }
    let token = src[i].to_int()
    i += 1
    // Literal run.
    // Lengths accumulate in Int64 with an early cap: a corrupt
    // stream of 0xFF extension bytes must error out, never wrap
    // Int32, abort, or allocate far past the declared size.
    let mut literal_len : Int64 = (token >> 4).to_int64()
    if literal_len == 15 {
      let mut ext = 255
      while ext == 255 {
        if i >= n {
          return Err("truncated literal length")
        }
        ext = src[i].to_int()
        i += 1
        literal_len += ext.to_int64()
        if literal_len > expected_size.to_int64() {
          return Err("literal run exceeds expected size")
        }
      }
    }
    if literal_len > (n - i).to_int64() {
      return Err("literal run overruns input")
    }
    if out.length().to_int64() + literal_len > expected_size.to_int64() {
      return Err("output exceeds expected size")
    }
    for j in 0..<literal_len.to_int() {
      out.push(src[i + j])
    }
    i += literal_len.to_int()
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
    let mut match_len : Int64 = (token & 0x0F).to_int64()
    if match_len == 15 {
      let mut ext = 255
      while ext == 255 {
        if i >= n {
          return Err("truncated match length")
        }
        ext = src[i].to_int()
        i += 1
        match_len += ext.to_int64()
        if match_len > expected_size.to_int64() {
          return Err("match run exceeds expected size")
        }
      }
    }
    match_len += 4
    if out.length().to_int64() + match_len > expected_size.to_int64() {
      return Err("output exceeds expected size")
    }
    let produced = out.length()
    if offset > produced {
      return Err("match offset before output start")
    }
    let mut start = produced - offset
    for _ in 0..<match_len.to_int() {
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
