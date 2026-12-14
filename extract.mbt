///|
/// One extracted node payload.
#derive(Debug)
pub struct ExtractedNode {
  path : String
  data : Bytes
  serialized : Bool
}

///|
/// Decompress the data blocks and slice out every directory node.
///
/// Supports uncompressed and LZ4/LZ4HC blocks. LZMA/LZHAM blocks and
/// structurally damaged bundles produce an error string instead of
/// partial output. This extracts container payloads only; it does
/// not deserialize Unity objects.
pub fn extract_nodes(data : Bytes) -> Result[Array[ExtractedNode], String] {
  let report = diagnose(data)
  let header = match report.header {
    Some(h) => h
    None => return Err("no parsable header (verdict: \{report.verdict})")
  }
  let info = match report.blocks_info {
    Some(i) => i
    None => return Err("block table unreadable (verdict: \{report.verdict})")
  }
  if report.has_errors() {
    return Err("bundle has error findings (verdict: \{report.verdict})")
  }
  let view = data[:]
  let data_start = if header.blocks_info_at_end() {
    if needs_header_alignment(header.format_version, header.unity_version) {
      align16(header.header_end)
    } else {
      header.header_end
    }
  } else {
    header.blocks_info_offset + header.blocks_info_compressed_size.to_int()
  }
  let stream = Buffer()
  let mut pos = data_start
  for idx, block in info.blocks {
    let comp_size = block.compressed_size.to_int()
    if pos < 0 || pos + comp_size > data.length() {
      return Err("block \{idx} lies outside the file")
    }
    let raw = view[pos:pos + comp_size]
    match block.compression() {
      None => stream.write_bytesview(raw)
      Lz4 | Lz4hc =>
        match lz4_decompress(raw, block.uncompressed_size.to_int()) {
          Ok(out) => stream.write_bytesview(out[:])
          Err(msg) => return Err("block \{idx}: \{msg}")
        }
      Lzma => return Err("block \{idx}: lzma decompression is not supported")
      Lzham => return Err("block \{idx}: lzham decompression is not supported")
      Unknown(n) => return Err("block \{idx}: unknown compression \{n}")
    }
    pos += comp_size
  }
  let stream_bytes = stream.to_bytes()
  let out : Array[ExtractedNode] = []
  for node in info.nodes {
    let start = node.offset.to_int()
    let len = node.size.to_int()
    if start < 0 || len < 0 || start + len > stream_bytes.length() {
      return Err("node '\{node.path}' lies outside the data stream")
    }
    out.push({
      path: node.path,
      data: stream_bytes[start:start + len].to_owned(),
      serialized: node.is_serialized(),
    })
  }
  Ok(out)
}

///|
/// Whether a node path is safe to write under an output directory:
/// relative, no traversal segments, no backslash or drive tricks.
pub fn is_safe_node_path(path : String) -> Bool {
  if path == "" || path.has_prefix("/") || path.has_prefix("\\") {
    return false
  }
  if path.contains("\\") || path.contains(":") {
    return false
  }
  for segment in path.split("/") {
    if segment == ".." || segment == "." || segment == "" {
      return false
    }
  }
  true
}
