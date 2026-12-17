///|
/// Compression methods used by the block table and by data blocks.
/// The low 6 bits of a flags word carry the method.
#derive(Debug, Eq)
pub(all) enum Compression {
  None
  Lzma
  Lz4
  Lz4hc
  Lzham
  Zstd
  Unknown(UInt32)
}

///|
pub fn Compression::from_bits(bits : UInt32) -> Compression {
  match bits & 0x3FU {
    0 => None
    1 => Lzma
    2 => Lz4
    3 => Lz4hc
    4 => Lzham
    5 => Zstd
    other => Unknown(other)
  }
}

///|
pub fn Compression::label(self : Compression) -> String {
  match self {
    None => "none"
    Lzma => "lzma"
    Lz4 => "lz4"
    Lz4hc => "lz4hc"
    Lzham => "lzham"
    Zstd => "zstd"
    Unknown(n) => "unknown(\{n})"
  }
}

///|
/// Header flag: block table and directory are stored together.
pub const FLAG_BLOCKS_AND_DIRECTORY_COMBINED : UInt32 = 0x40U

///|
/// Header flag: the block table sits at the end of the file.
pub const FLAG_BLOCKS_INFO_AT_END : UInt32 = 0x80U

///|
/// Header flag: old web-plugin compatibility.
pub const FLAG_OLD_WEB_PLUGIN : UInt32 = 0x100U

///|
/// Header flag: padding before block data (AssetStudio reading); some
/// engine versions use this bit as an encryption marker instead.
pub const FLAG_BLOCK_INFO_PADDING : UInt32 = 0x200U

///|
/// The UnityFS header: signature, format version, player and engine
/// version strings, total size, block-table sizes and flags.
#derive(Debug)
pub struct Header {
  format_version : Int32
  player_version : String
  unity_version : String
  /// Total bundle size as declared by the header.
  size : Int64
  blocks_info_compressed_size : Int64
  blocks_info_uncompressed_size : Int64
  flags : UInt32
  /// Offset of the `size` field, for repair patching.
  size_field_offset : Int32
  /// Offset just past the header fields (before 16-byte alignment).
  header_end : Int32
  /// Offset of the (compressed) block table.
  blocks_info_offset : Int32
  /// Offset of the bundle start (signature) in the input. All
  /// 16-byte alignment is relative to this, never to the file
  /// start: a fake-header prefix or a UnityWebData entry shifts
  /// the bundle, and the padding the writer emitted is relative
  /// to the bundle stream.
  base : Int32
}

///|
pub fn Header::blocks_info_compression(self : Header) -> Compression {
  Compression::from_bits(self.flags)
}

///|
pub fn Header::blocks_info_at_end(self : Header) -> Bool {
  (self.flags & FLAG_BLOCKS_INFO_AT_END) != 0U
}

///|
fn align16(n : Int32) -> Int32 {
  (n + 15) / 16 * 16
}

///|
/// Align an absolute offset to 16 bytes relative to the bundle
/// start `base`.
fn align16_from(base : Int32, n : Int32) -> Int32 {
  base + align16(n - base)
}

///|
/// Whether flag 0x200 means "16-byte padding before block data"
/// for this header. Engines from 2020.3.34 / 2021.3.2 / 2022.1.1
/// write it as BlockInfoNeedPaddingAtStart; older engines used
/// the bit as an encryption marker and wrote no padding, so
/// shifting the data start for them would misread every block.
/// A scrubbed version string ("0.0.0", written when version
/// stamping is disabled) cannot date the writer, but the format
/// version can: format v8 first shipped with the padding-era
/// engines, so v8+ reads as padding even with no version string.
/// Scrubbed v7 and older keep the conservative no-shift reading,
/// and diagnose reports the ambiguity either way.
fn padding_flag_applies(h : Header) -> Bool {
  if (h.flags & FLAG_BLOCK_INFO_PADDING) == 0U {
    return false
  }
  let (major, minor, patch) = parse_engine_version(h.unity_version)
  if major == 0 {
    return h.format_version >= 8
  }
  if major != 2020 && major != 2021 && major != 2022 {
    return major > 2022
  }
  if major == 2020 {
    return minor > 3 || (minor == 3 && patch >= 34)
  }
  if major == 2021 {
    return minor > 3 || (minor == 3 && patch >= 2)
  }
  minor > 1 || (minor == 1 && patch >= 1)
}

///|
/// Parse an engine version string like `2019.4.15f1` into
/// (major, minor, patch). Unparseable parts become 0.
fn parse_engine_version(s : String) -> (Int32, Int32, Int32) {
  let parts = s.split(".").collect()
  fn num(idx : Int32) -> Int32 {
    if idx >= parts.length() {
      return 0
    }
    let mut v = 0
    for ch in parts[idx] {
      if ch >= '0' && ch <= '9' {
        v = v * 10 + (ch.to_int() - '0'.to_int())
      } else {
        break
      }
    }
    v
  }
  (num(0), num(1), num(2))
}

///|
/// Whether readers align to 16 bytes after the header: format version
/// 7+, or an engine version of 2019.4.15 or later.
fn needs_header_alignment(
  format_version : Int32,
  unity_version : String,
) -> Bool {
  if format_version >= 7 {
    return true
  }
  let (major, minor, patch) = parse_engine_version(unity_version)
  if major != 2019 {
    return major > 2019
  }
  if minor != 4 {
    return minor > 4
  }
  patch >= 15
}

///|
/// Parse the header at `base` (0 for a healthy bundle, or the signature
/// offset for a fake-header bundle). `file_size` is the physical size
/// of the whole input, used to locate an end-placed block table.
pub fn parse_header(
  data : BytesView,
  base : Int32,
  file_size : Int32,
) -> Header raise ParseError {
  let r = Reader::new(data, offset=base)
  let sig = r.read_cstring("signature")
  if sig != "UnityFS" {
    raise BadSignature
  }
  let format_version = r.read_u32_be("format_version")
  let player_version = r.read_cstring("player_version")
  let unity_version = r.read_cstring("unity_version")
  let size_field_offset = r.position()
  let size = r.read_i64_be("size")
  let blocks_info_compressed_size = r.read_u32_be("blocks_info_compressed_size")
  let blocks_info_uncompressed_size = r.read_u32_be(
    "blocks_info_uncompressed_size",
  )
  let flags = r.read_u32_be("flags")
  let header_end = r.position()
  let blocks_info_offset = if (flags & FLAG_BLOCKS_INFO_AT_END) != 0U {
    file_size - blocks_info_compressed_size.reinterpret_as_int()
  } else if needs_header_alignment(
      format_version.reinterpret_as_int(),
      unity_version,
    ) {
    align16_from(base, header_end)
  } else {
    header_end
  }
  {
    format_version: format_version.reinterpret_as_int(),
    player_version,
    unity_version,
    size,
    blocks_info_compressed_size: blocks_info_compressed_size.to_int64(),
    blocks_info_uncompressed_size: blocks_info_uncompressed_size.to_int64(),
    flags,
    size_field_offset,
    header_end,
    blocks_info_offset,
    base,
  }
}
