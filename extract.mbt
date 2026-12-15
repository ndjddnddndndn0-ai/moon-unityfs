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
/// Supports uncompressed, LZ4/LZ4HC and LZMA blocks (per-block
/// flag bits override the header comp_method, zero bits inherit it,
/// with the same stored-plain evidence rule as doctor/probe).
/// LZHAM blocks and structurally damaged bundles produce an error
/// string instead of partial output. This extracts container
/// payloads only; it does not deserialize Unity objects.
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
  let data_start = data_start_of(header)
  let stream = Buffer()
  for idx, block in info.blocks {
    let pos = block_file_offset(data_start, block, data.length())
    let comp_size = block.compressed_size.to_int()
    if pos < 0 ||
      comp_size < 0 ||
      pos > data.length() ||
      comp_size > data.length() - pos {
      return Err("block \{idx} lies outside the file")
    }
    let raw = view[pos:pos + comp_size]
    let comp_method = block.effective_compression(header)
    // Zero flag bits under a compressed header usually mean the
    // block is stored plain (header bits describe the block
    // table); believe the bytes when they fit uncompressed and
    // the inherited comp_method cannot decode them.
    let plain_evidence = (block.flags & 0x3F) == 0 &&
      comp_method != None &&
      comp_size >= block.uncompressed_size.to_int() &&
      (match
        decompress_payload(comp_method, raw, block.uncompressed_size.to_int()) {
        Ok(_) => false
        Err(_) => true
      })
    let effective = if plain_evidence { None } else { comp_method }
    match decompress_payload(effective, raw, block.uncompressed_size.to_int()) {
      Ok(out) => stream.write_bytesview(out[:])
      Err(msg) => return Err("block \{idx}: \{msg}")
    }
  }
  let stream_bytes = stream.to_bytes()
  let out : Array[ExtractedNode] = []
  for node in info.nodes {
    if node.offset < 0 ||
      node.size < 0 ||
      node.offset > stream_bytes.length().to_int64() ||
      node.size > stream_bytes.length().to_int64() - node.offset {
      return Err("node '\{node.path}' lies outside the data stream")
    }
    let start = node.offset.to_int()
    let len = node.size.to_int()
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
