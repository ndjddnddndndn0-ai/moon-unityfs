///|
/// Errors produced while parsing a UnityFS container.
///
/// Parsing never panics on malformed input: every out-of-bounds read
/// raises `Truncated`, so the diagnostics layer can turn it into a
/// finding instead of a crash.
pub(all) suberror ParseError {
  /// A read ran past the end of the input. Payload names the field.
  Truncated(String)
  /// The `UnityFS` signature is missing at the expected offset.
  BadSignature
  /// A NUL-terminated string exceeded its sanity limit.
  StringTooLong(String)
  /// A size or count field is outside its plausible range.
  Implausible(String)
}

///|
pub fn ParseError::message(self : ParseError) -> String {
  match self {
    Truncated(field) => "truncated while reading \{field}"
    BadSignature => "missing UnityFS signature"
    StringTooLong(field) => "string too long: \{field}"
    Implausible(what) => "implausible value: \{what}"
  }
}

///|
/// Big-endian cursor over a byte slice. All UnityFS integers are
/// big-endian and all strings are NUL-terminated.
pub struct Reader {
  data : BytesView
  mut pos : Int32
}

///|
pub fn Reader::new(data : BytesView, offset~ : Int32 = 0) -> Reader {
  { data, pos: offset, }
}

///|
pub fn Reader::remaining(self : Reader) -> Int32 {
  self.data.length() - self.pos
}

///|
pub fn Reader::position(self : Reader) -> Int32 {
  self.pos
}

///|
pub fn Reader::seek(self : Reader, pos : Int32) -> Unit {
  self.pos = pos
}

///|
pub fn Reader::read_u8(self : Reader, field : String) -> Int32 raise ParseError {
  if self.remaining() < 1 {
    raise Truncated(field)
  }
  let v = self.data[self.pos].to_int()
  self.pos += 1
  v
}

///|
pub fn Reader::read_u16_be(
  self : Reader,
  field : String,
) -> Int32 raise ParseError {
  if self.remaining() < 2 {
    raise Truncated(field)
  }
  let v = (self.data[self.pos].to_int() << 8) | self.data[self.pos + 1].to_int()
  self.pos += 2
  v
}

///|
pub fn Reader::read_u32_be(
  self : Reader,
  field : String,
) -> UInt32 raise ParseError {
  if self.remaining() < 4 {
    raise Truncated(field)
  }
  let v = (self.data[self.pos].to_uint() << 24) |
    (self.data[self.pos + 1].to_uint() << 16) |
    (self.data[self.pos + 2].to_uint() << 8) |
    self.data[self.pos + 3].to_uint()
  self.pos += 4
  v
}

///|
pub fn Reader::read_i32_be(
  self : Reader,
  field : String,
) -> Int32 raise ParseError {
  let v = self.read_u32_be(field)
  if v >= 0x80000000U {
    (v.to_int64() - 4294967296L).to_int()
  } else {
    v.reinterpret_as_int()
  }
}

///|
pub fn Reader::read_i64_be(
  self : Reader,
  field : String,
) -> Int64 raise ParseError {
  if self.remaining() < 8 {
    raise Truncated(field)
  }
  let mut v : Int64 = 0
  for i in 0..<8 {
    v = (v << 8) | self.data[self.pos + i].to_int().to_int64()
  }
  self.pos += 8
  v
}

///|
pub fn Reader::read_bytes(
  self : Reader,
  n : Int32,
  field : String,
) -> BytesView raise ParseError {
  if n < 0 || self.remaining() < n {
    raise Truncated(field)
  }
  let out = self.data[self.pos:self.pos + n]
  self.pos += n
  out
}

///|
/// Read a NUL-terminated ASCII string. `limit` bounds the scan so a
/// corrupt file cannot make the parser walk the whole input.
pub fn Reader::read_cstring(
  self : Reader,
  field : String,
  limit~ : Int32 = 256,
) -> String raise ParseError {
  let start = self.pos
  let mut i = start
  while i < self.data.length() && self.data[i] != 0 {
    if i - start >= limit {
      raise StringTooLong(field)
    }
    i += 1
  }
  if i >= self.data.length() {
    raise Truncated(field)
  }
  self.pos = i + 1
  match decode_utf8(self.data, start, i - start) {
    Some(s) => s
    None => raise Implausible("\{field} is not valid UTF-8")
  }
}

///|
/// Find the first occurrence of `needle` in `data` at or after `from`,
/// scanning at most `limit` bytes. Returns -1 when absent.
pub fn find_bytes(
  data : BytesView,
  needle : BytesView,
  from : Int32,
  limit : Int32,
) -> Int32 {
  let n = needle.length()
  if n == 0 {
    return from
  }
  let end = Int32::min(data.length(), from + limit)
  let mut i = from
  while i + n <= end {
    let mut matched = true
    for j in 0..<n {
      if data[i + j] != needle[j] {
        matched = false
        break
      }
    }
    if matched {
      return i
    }
    i += 1
  }
  -1
}

///|
/// Decode `len` bytes at `start` as UTF-8. Node and entry paths
/// are UTF-8; decoding byte-by-byte as Latin-1 would double-encode
/// non-ASCII names on extract. Invalid sequences return None.
pub fn decode_utf8(data : BytesView, start : Int32, len : Int32) -> String? {
  let buf = StringBuilder()
  let mut i = start
  let end = start + len
  while i < end {
    let b0 = data[i].to_int()
    if b0 < 0x80 {
      buf.write_char(b0.unsafe_to_char())
      i += 1
    } else if b0 >= 0xC2 && b0 <= 0xDF && i + 1 < end {
      let b1 = data[i + 1].to_int()
      if b1 < 0x80 || b1 > 0xBF {
        return None
      }
      buf.write_char((((b0 & 0x1F) << 6) | (b1 & 0x3F)).unsafe_to_char())
      i += 2
    } else if b0 >= 0xE0 && b0 <= 0xEF && i + 2 < end {
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      if b1 < 0x80 || b1 > 0xBF || b2 < 0x80 || b2 > 0xBF {
        return None
      }
      let cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
      if cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF) {
        return None
      }
      buf.write_char(cp.unsafe_to_char())
      i += 3
    } else if b0 >= 0xF0 && b0 <= 0xF4 && i + 3 < end {
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      let b3 = data[i + 3].to_int()
      if b1 < 0x80 ||
        b1 > 0xBF ||
        b2 < 0x80 ||
        b2 > 0xBF ||
        b3 < 0x80 ||
        b3 > 0xBF {
        return None
      }
      let cp = ((b0 & 0x07) << 18) |
        ((b1 & 0x3F) << 12) |
        ((b2 & 0x3F) << 6) |
        (b3 & 0x3F)
      if cp < 0x10000 || cp > 0x10FFFF {
        return None
      }
      // Encode as a UTF-16 surrogate pair.
      let v = cp - 0x10000
      buf.write_char((0xD800 + (v >> 10)).unsafe_to_char())
      buf.write_char((0xDC00 + (v & 0x3FF)).unsafe_to_char())
      i += 4
    } else {
      return None
    }
  }
  Some(buf.to_string())
}
