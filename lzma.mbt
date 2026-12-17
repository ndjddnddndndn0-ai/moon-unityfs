///|
/// Pure-MoonBit LZMA1 decompression (the raw LZMA SDK stream Unity
/// uses for LZMA-compressed block tables and data blocks; no xz or
/// LZMA2 container). Implemented from the LZMA format specification:
/// a range coder with adaptive binary probability models for
/// literals, matches, repeat matches, lengths and distances.
///
/// The stream header is the `.lzma` "alone" header: one properties
/// byte (lc/lp/pb), a 4-byte little-endian dictionary size and an
/// 8-byte little-endian uncompressed size (all-ones when unknown).
/// Some writers omit the size field and store only properties +
/// dictionary size, taking the size from the container instead;
/// that variant is recognised when the 8 bytes after the dictionary
/// size do not hold the expected size, and `expected_size` (from
/// the UnityFS header / block entry) is authoritative either way.
///
/// Returns exactly `expected_size` bytes, or an error string when
/// the stream is malformed, truncated, or ends early. Never panics
/// and never loops without producing output: every symbol emits at
/// least one byte or fails, so corrupt input terminates.
pub fn lzma_decompress(
  src : BytesView,
  expected_size : Int32,
) -> Result[Bytes, String] {
  if expected_size < 0 {
    return Err("negative expected size")
  }
  if expected_size == 0 && src.length() == 0 {
    return Ok(Bytes::from_array([]))
  }
  // A non-empty stream with zero expected output is the valid
  // empty stream writers emit for a zero-size block (properties +
  // dictionary size, optionally the alone size field, then an
  // end-marker symbol); `run` decodes and checks that marker
  // instead of rejecting the stream for carrying bytes.
  if src.length() < 5 {
    return Err("lzma stream shorter than its 5-byte properties header")
  }
  let props = src[0].to_int()
  if props >= 225 {
    return Err("invalid lzma properties byte \{props}")
  }
  let pb = props / 45
  let rest = props % 45
  let lp = rest / 9
  let lc = rest % 9
  if lc + lp > 4 {
    return Err("invalid lzma lc/lp combination lc=\{lc} lp=\{lp}")
  }
  // Header size: 13 for the alone format. The 8-byte size field
  // must agree with the container-declared size (or be the
  // all-ones "unknown" marker); otherwise the stream carries only
  // properties + dictionary size and data starts at offset 5.
  let mut header_size = 5
  if src.length() >= 13 {
    let mut declared : Int64 = 0
    let mut unknown = true
    for i in 0..<8 {
      let b = src[5 + i].to_int()
      if b != 0xFF {
        unknown = false
      }
      declared = declared | (b.to_int64() << (i * 8))
    }
    if unknown || declared == expected_size.to_int64() {
      header_size = 13
    }
  }
  let decoder = LzmaDecoder::new(src, header_size, lc, lp, pb)
  decoder.run(expected_size)
}

///|
/// Probability-model layout. All probabilities are 11-bit values
/// initialised to 1024 (0.5) in one flat array; offsets follow the
/// LZMA specification's context counts.
const LZMA_IS_MATCH : Int32 = 0 // 12 states * 16 pos states

///|
const LZMA_IS_REP : Int32 = 192 // 12

///|
const LZMA_IS_REP_G0 : Int32 = 204 // 12

///|
const LZMA_IS_REP_G1 : Int32 = 216 // 12

///|
const LZMA_IS_REP_G2 : Int32 = 228 // 12

///|
const LZMA_IS_REP_LONG : Int32 = 240 // 12 * 16

///|
const LZMA_POS_SLOT : Int32 = 432 // 4 len states * 64 slots

///|
const LZMA_SPEC_POS : Int32 = 688 // 114

///|
const LZMA_ALIGN : Int32 = 802 // 16, low 4 distance bits

///|
const LZMA_LEN_CODER : Int32 = 818 // choice, choice2, low, mid, high

///|
const LZMA_REP_LEN_CODER : Int32 = 1332 // same shape as len coder

///|
const LZMA_LITERAL : Int32 = 1846 // 0x300 * 2^(lc+lp), at most 0x300*16

///|
const LZMA_NUM_PROBS : Int32 = 1846 + 0x300 * 16

///|
priv struct LzmaDecoder {
  data : BytesView
  lc : Int32
  lp : Int32
  pb : Int32
  probs : Array[Int32]
  mut pos : Int32
  mut range : UInt32
  mut code : UInt32
  /// Set when the range coder needed a byte past the input end.
  /// Checked between symbols: output already complete is accepted,
  /// otherwise the stream is truncated.
  mut exhausted : Bool
}

///|
fn LzmaDecoder::new(
  data : BytesView,
  start : Int32,
  lc : Int32,
  lp : Int32,
  pb : Int32,
) -> LzmaDecoder {
  let probs : Array[Int32] = []
  for _ in 0..<LZMA_NUM_PROBS {
    probs.push(1024)
  }
  {
    data,
    lc,
    lp,
    pb,
    probs,
    pos: start,
    range: 0xFFFFFFFFU,
    code: 0U,
    exhausted: false,
  }
}

///|
fn LzmaDecoder::normalize(self : LzmaDecoder) -> Unit {
  if self.range < 0x01000000U {
    self.range = self.range << 8
    if self.pos >= self.data.length() {
      self.exhausted = true
      self.code = self.code << 8
    } else {
      self.code = (self.code << 8) | self.data[self.pos].to_uint()
      self.pos += 1
    }
  }
}

///|
/// Decode one bit against the probability at `index`, adapting it.
fn LzmaDecoder::bit(self : LzmaDecoder, index : Int32) -> Int32 {
  let prob = self.probs[index]
  let bound = (self.range >> 11) * prob.reinterpret_as_uint()
  let result = if self.code < bound {
    self.range = bound
    self.probs[index] = prob + ((2048 - prob) >> 5)
    0
  } else {
    self.code -= bound
    self.range -= bound
    self.probs[index] = prob - (prob >> 5)
    1
  }
  self.normalize()
  result
}

///|
/// Decode `count` equiprobable bits (distance high bits).
fn LzmaDecoder::direct_bits(self : LzmaDecoder, count : Int32) -> Int64 {
  let mut value : Int64 = 0
  for _ in 0..<count {
    self.range = self.range >> 1
    value = value << 1
    if self.code >= self.range {
      self.code -= self.range
      value = value | 1
    }
    self.normalize()
  }
  value
}

///|
/// Decode a `bits`-wide symbol with a binary tree of probabilities
/// rooted at `offset` (node indices start at 1).
fn LzmaDecoder::bittree(
  self : LzmaDecoder,
  offset : Int32,
  bits : Int32,
) -> Int32 {
  let mut m = 1
  for _ in 0..<bits {
    m = (m << 1) + self.bit(offset + m)
  }
  m - (1 << bits)
}

///|
/// Like `bittree`, but the first decoded bit is the least
/// significant (distance low bits).
fn LzmaDecoder::reverse_bittree(
  self : LzmaDecoder,
  offset : Int32,
  bits : Int32,
) -> Int32 {
  let mut m = 1
  let mut value = 0
  for i in 0..<bits {
    let b = self.bit(offset + m)
    m = (m << 1) + b
    value = value | (b << i)
  }
  value
}

///|
/// Decode a match-length symbol (0..271) from a length coder:
/// choice bit selects 3-bit low, 3-bit mid (+8) or 8-bit high
/// (+16) ranges, low/mid indexed by position state.
fn LzmaDecoder::length(
  self : LzmaDecoder,
  offset : Int32,
  pos_state : Int32,
) -> Int32 {
  if self.bit(offset) == 0 {
    self.bittree(offset + 2 + pos_state * 8, 3)
  } else if self.bit(offset + 1) == 0 {
    8 + self.bittree(offset + 2 + 128 + pos_state * 8, 3)
  } else {
    16 + self.bittree(offset + 2 + 256, 8)
  }
}

///|
fn LzmaDecoder::run(
  self : LzmaDecoder,
  expected_size : Int32,
) -> Result[Bytes, String] {
  // Range-coder initialisation: a leading zero byte, then the
  // first four stream bytes big-endian into `code`.
  if self.pos + 5 > self.data.length() {
    return Err("truncated lzma stream: no range-coder data")
  }
  if self.data[self.pos] != 0 {
    return Err("invalid lzma stream: first range-coder byte is not zero")
  }
  let mut code : UInt32 = 0
  for i in 1..<5 {
    code = (code << 8) | self.data[self.pos + i].to_uint()
  }
  self.code = code
  self.pos += 5
  let out : Array[Byte] = []
  let mut state = 0
  // Recent match distances minus one (rep0 is the latest).
  let mut rep0 : Int64 = 0
  let mut rep1 : Int64 = 0
  let mut rep2 : Int64 = 0
  let mut rep3 : Int64 = 0
  let pos_mask = (1 << self.pb) - 1
  let lit_pos_mask = (1 << self.lp) - 1
  if expected_size == 0 {
    // Empty stream: the first symbol must be the end marker (a
    // match whose distance is the all-ones marker). Anything
    // else — a literal, a repeat, a real match — encodes output
    // the container says does not exist.
    if self.bit(LZMA_IS_MATCH) == 0 {
      return Err("lzma stream declares zero output but encodes a literal")
    }
    if self.bit(LZMA_IS_REP) == 1 {
      return Err("lzma stream declares zero output but encodes a repeat match")
    }
    let len = self.length(LZMA_LEN_CODER, 0) + 2
    let len_state = Int32::min(len - 2, 3)
    let pos_slot = self.bittree(LZMA_POS_SLOT + len_state * 64, 6)
    let mut rep : Int64 = pos_slot.to_int64()
    if pos_slot >= 4 {
      let num_direct = (pos_slot >> 1) - 1
      rep = (2 | (pos_slot & 1)).to_int64() << num_direct
      if pos_slot >= 14 {
        rep += self.direct_bits(num_direct - 4) << 4
        rep += self.reverse_bittree(LZMA_ALIGN, 4).to_int64()
      } else {
        rep += self
          .reverse_bittree(
            LZMA_SPEC_POS + (rep - pos_slot.to_int64()).to_int() - 1,
            num_direct,
          )
          .to_int64()
      }
    }
    if rep != 4294967295L {
      return Err("lzma stream declares zero output but encodes a match")
    }
    let unread = self.data.length() - self.pos
    if unread > 10 {
      return Err(
        "lzma stream ends \{unread} bytes before its declared compressed size",
      )
    }
    return Ok(Bytes::from_array([]))
  }
  while out.length() < expected_size {
    if self.exhausted {
      return Err(
        "truncated lzma stream: produced \{out.length()} of \{expected_size} bytes",
      )
    }
    let pos_state = out.length() & pos_mask
    if self.bit(LZMA_IS_MATCH + (state << 4) + pos_state) == 0 {
      // Literal. Context from position low bits and previous byte.
      let prev = if out.length() == 0 {
        0
      } else {
        out[out.length() - 1].to_int()
      }
      let lit_state = ((out.length() & lit_pos_mask) << self.lc) +
        (prev >> (8 - self.lc))
      let base = LZMA_LITERAL + lit_state * 0x300
      let mut symbol = 1
      if state >= 7 {
        // Matched literal: bits are coded against the byte at the
        // current repeat distance until they diverge.
        if rep0 >= out.length().to_int64() {
          return Err("lzma match distance before output start")
        }
        let mut match_byte = out[out.length() - 1 - rep0.to_int()].to_int()
        let mut matched = true
        while symbol < 0x100 && matched {
          let match_bit = (match_byte >> 7) & 1
          match_byte = match_byte << 1
          let b = self.bit(base + 0x100 + (match_bit << 8) + symbol)
          symbol = (symbol << 1) + b
          if match_bit != b {
            matched = false
          }
        }
      }
      while symbol < 0x100 {
        symbol = (symbol << 1) + self.bit(base + symbol)
      }
      out.push((symbol - 0x100).to_byte())
      state = if state < 4 {
        0
      } else if state < 10 {
        state - 3
      } else {
        state - 6
      }
    } else {
      // Match or repeat match.
      let mut len = 0
      if self.bit(LZMA_IS_REP + state) == 1 {
        if out.length() == 0 {
          return Err("lzma repeat match with empty output")
        }
        if self.bit(LZMA_IS_REP_G0 + state) == 0 {
          if self.bit(LZMA_IS_REP_LONG + (state << 4) + pos_state) == 0 {
            state = if state < 7 { 9 } else { 11 }
            len = 1
          } else {
            len = self.length(LZMA_REP_LEN_CODER, pos_state) + 2
            state = if state < 7 { 8 } else { 11 }
          }
        } else {
          // rep1 swaps with rep0 only; rep2/rep3 shift down
          // only when rep2 or rep3 is the one used.
          let dist = if self.bit(LZMA_IS_REP_G1 + state) == 0 {
            rep1
          } else {
            let d = if self.bit(LZMA_IS_REP_G2 + state) == 0 {
              rep2
            } else {
              let d3 = rep3
              rep3 = rep2
              d3
            }
            rep2 = rep1
            d
          }
          rep1 = rep0
          rep0 = dist
          len = self.length(LZMA_REP_LEN_CODER, pos_state) + 2
          state = if state < 7 { 8 } else { 11 }
        }
      } else {
        len = self.length(LZMA_LEN_CODER, pos_state) + 2
        state = if state < 7 { 7 } else { 10 }
        let len_state = Int32::min(len - 2, 3)
        let pos_slot = self.bittree(LZMA_POS_SLOT + len_state * 64, 6)
        let mut rep : Int64 = pos_slot.to_int64()
        if pos_slot >= 4 {
          let num_direct = (pos_slot >> 1) - 1
          rep = (2 | (pos_slot & 1)).to_int64() << num_direct
          if pos_slot >= 14 {
            rep += self.direct_bits(num_direct - 4) << 4
            rep += self.reverse_bittree(LZMA_ALIGN, 4).to_int64()
          } else {
            // Spec-pos contexts are addressed at rep - slot - 1
            // (reverse-tree node indices start at 1).
            rep += self
              .reverse_bittree(
                LZMA_SPEC_POS + (rep - pos_slot.to_int64()).to_int() - 1,
                num_direct,
              )
              .to_int64()
          }
        }
        if rep == 4294967295L {
          return Err(
            "lzma end marker after \{out.length()} of \{expected_size} bytes",
          )
        }
        rep3 = rep2
        rep2 = rep1
        rep1 = rep0
        rep0 = rep
      }
      if rep0 >= out.length().to_int64() {
        return Err(
          "lzma match distance \{rep0 + 1} beyond \{out.length()} produced bytes",
        )
      }
      if len > expected_size - out.length() {
        return Err("lzma match overruns expected size \{expected_size}")
      }
      let dist = rep0.to_int() + 1
      for _ in 0..<len {
        out.push(out[out.length() - dist])
      }
    }
  }
  // The range coder may leave flush/end-marker bytes unread
  // (observed up to 6 on encoder-produced streams), but a long
  // tail means the declared compressed size carries bytes
  // the stream never used — damage or appended garbage, reported
  // instead of silently accepted (LZ4 blocks already reject
  // trailing bytes outright).
  let unread = self.data.length() - self.pos
  if unread > 10 {
    return Err(
      "lzma stream ends \{unread} bytes before its declared compressed size",
    )
  }
  Ok(Bytes::from_array(out))
}
