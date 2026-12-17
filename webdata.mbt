///|
/// Unity WebGL data container (`UnityWebData1.0`): the `.data` file a
/// WebGL build ships. It is a legitimate container, not a fake
/// header: a little-endian directory of named entries (the embedded
/// UnityFS bundle is conventionally `data.unity3d`, alongside
/// metadata files) followed by the entry payloads. Treating the
/// directory as junk prefix and stripping it would destroy the
/// container, so `diagnose` recognises it and checks the embedded
/// bundle within its entry bounds instead.
///
/// Layout: `"UnityWebData1.0\0"` (16 bytes), u32le header size
/// (directory end = first payload offset), then entries until the
/// header size: u32le offset, u32le size, u32le path length, path
/// bytes (no NUL terminator).
#derive(Debug)
pub struct WebDataEntry {
  path : String
  offset : Int64
  size : Int64
}

///|
#derive(Debug)
pub struct WebDataContainer {
  header_size : Int32
  entries : Array[WebDataEntry]
}

///|
/// Sanity caps: a real directory is a few hundred bytes with a
/// handful of entries.
pub const MAX_WEBDATA_HEADER_SIZE : Int32 = 1_048_576

///|
pub const MAX_WEBDATA_ENTRIES : Int32 = 4096

///|
pub const MAX_WEBDATA_PATH_LENGTH : Int32 = 1024

///|
fn read_u32_le(view : BytesView, pos : Int32) -> Int64 {
  view[pos].to_int().to_int64() |
  (view[pos + 1].to_int().to_int64() << 8) |
  (view[pos + 2].to_int().to_int64() << 16) |
  (view[pos + 3].to_int().to_int64() << 24)
}

///|
/// Whether the input starts with the UnityWebData signature. This is
/// distinct from the legacy `UnityWeb` bundle signature: the version
/// suffix and NUL must match exactly.
pub fn is_webdata(data : Bytes) -> Bool {
  starts_with(data[:], b"UnityWebData1.0\x00"[:])
}

///|
/// Parse and validate a UnityWebData directory. Every entry must lie
/// inside the file and after the directory; the directory must end
/// exactly at the declared header size. Malformed input is an `Err`
/// with the reason, never a panic.
pub fn parse_webdata(data : Bytes) -> Result[WebDataContainer, String] {
  let view = data[:]
  if !is_webdata(data) {
    return Err("missing UnityWebData1.0 signature")
  }
  if view.length() < 20 {
    return Err("truncated before the header-size field")
  }
  let header_size64 = read_u32_le(view, 16)
  if header_size64 < 20 || header_size64 > MAX_WEBDATA_HEADER_SIZE.to_int64() {
    return Err("implausible header size \{header_size64}")
  }
  if header_size64 > view.length().to_int64() {
    return Err(
      "header size \{header_size64} exceeds file size \{view.length()}",
    )
  }
  let header_size = header_size64.to_int()
  let entries : Array[WebDataEntry] = []
  let mut pos = 20
  while pos < header_size {
    if header_size - pos < 12 {
      return Err("directory entry header overruns header size at \{pos}")
    }
    let offset = read_u32_le(view, pos)
    let size = read_u32_le(view, pos + 4)
    let path_len = read_u32_le(view, pos + 8)
    pos += 12
    if path_len <= 0 || path_len > MAX_WEBDATA_PATH_LENGTH.to_int64() {
      return Err("implausible entry path length \{path_len}")
    }
    if path_len > (header_size - pos).to_int64() {
      return Err("entry path overruns header size at \{pos}")
    }
    for i in 0..<path_len.to_int() {
      let b = view[pos + i].to_int()
      if b < 0x20 || b == 0x7F {
        return Err("entry path contains non-printable byte \{b}")
      }
    }
    let path = match decode_utf8(view, pos, path_len.to_int()) {
      Some(s) => s
      None => return Err("entry path is not valid UTF-8")
    }
    pos += path_len.to_int()
    if offset < header_size64 {
      return Err(
        "entry '\{path}' starts at \{offset}, inside the \{header_size}-byte directory",
      )
    }
    if offset > view.length().to_int64() ||
      size > view.length().to_int64() - offset {
      return Err(
        "entry '\{path}' range [\{offset}, \{offset + size}) exceeds file size \{view.length()}",
      )
    }
    for other in entries {
      if offset < other.offset + other.size && other.offset < offset + size {
        return Err("entry '\{path}' overlaps entry '\{other.path}'")
      }
    }
    entries.push({ path, offset, size, })
    if entries.length() > MAX_WEBDATA_ENTRIES {
      return Err("more than \{MAX_WEBDATA_ENTRIES} directory entries")
    }
  }
  if entries.length() == 0 {
    return Err("directory lists no entries")
  }
  Ok({ header_size, entries, })
}

///|
/// The entry holding the embedded UnityFS bundle, identified by the
/// signature at its offset rather than by name (names are a
/// convention, the signature is evidence).
pub fn WebDataContainer::bundle_entry(
  self : WebDataContainer,
  data : Bytes,
) -> WebDataEntry? {
  let view = data[:]
  for entry in self.entries {
    let start = entry.offset.to_int()
    if entry.size >= 8 && starts_with(view[start:], b"UnityFS\x00"[:]) {
      return Some(entry)
    }
  }
  None
}
