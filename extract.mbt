///|
/// One extracted node payload.
#derive(Debug)
pub struct ExtractedNode {
  path : String
  data : Bytes
  serialized : Bool
}

///|
/// Stream the decompressed node payloads out block by block.
///
/// Validation is exactly `extract_nodes`'s (error findings,
/// trailing bytes, the 512 MiB total-expansion cap, empty
/// table/directory and out-of-range nodes are refused before
/// anything is emitted). Once validation passes, `on_nodes`
/// receives the directory and may return `false` to abort
/// before any block is decompressed (the CLI uses this when
/// the output directory cannot be created). Then each data
/// block is decompressed once, in stream order, and the slice
/// belonging to each overlapping node is handed to `on_chunk`
/// as `(node index, chunk)`; empty nodes emit one empty chunk.
/// Chunks for a node arrive in stream order, so appending them
/// reconstructs the payload.
///
/// Memory stays at one decompressed block (at most the 64 MiB
/// per-block cap) plus whatever the caller keeps per node —
/// the whole expanded stream is never resident, so a bundle
/// at the 512 MiB cap extracts under a 1 GiB address-space
/// limit instead of needing several times the expansion.
/// Each block is decoded by its own flag bits only: zero bits
/// mean stored uncompressed, whatever the header's block-table
/// method is. LZHAM/zstd/unknown blocks and structurally
/// damaged bundles produce an error string; chunks already
/// emitted before a later block fails are the caller's to
/// discard (the CLI removes the partial files it created).
pub fn extract_stream(
  data : Bytes,
  on_nodes : (Array[Node]) -> Bool,
  on_chunk : (Int32, BytesView) -> Unit,
) -> Result[Unit, String] {
  let report = diagnose(data)
  if report.has_errors() {
    // Name the error findings (up to three distinct codes) so
    // the refusal says why — an unknown block-table method is
    // named as unsupported even though the illegal-bits
    // finding precedes it.
    return Err(
      "bundle has error findings (verdict: \{report.verdict}): \{summarize_error_findings(report.findings)}",
    )
  }
  let header = match report.header {
    Some(h) => h
    None => return Err("no parsable header (verdict: \{report.verdict})")
  }
  let info = match report.blocks_info {
    Some(i) => i
    None => return Err("block table unreadable (verdict: \{report.verdict})")
  }
  for f in report.findings {
    if f.code == "TRAILING_BYTES" {
      // Trailing bytes beyond 16-byte tail padding may be a
      // second segment; writing the first segment's nodes and
      // exiting 0 would silently drop it.
      return Err("refusing to extract: \{f.message}")
    }
  }
  if info.total_uncompressed_size() > MAX_TOTAL_UNCOMPRESSED_SIZE {
    return Err(
      "blocks expand to \{info.total_uncompressed_size()} bytes, above the \{MAX_TOTAL_UNCOMPRESSED_SIZE}-byte (512 MiB) extract cap; refusing to expand without bound",
    )
  }
  if info.blocks.length() == 0 || info.nodes.length() == 0 {
    return Err(
      "empty block table or directory; nothing to extract (verdict: \{report.verdict})",
    )
  }
  let total = info.total_uncompressed_size()
  for node in info.nodes {
    if node.offset < 0 ||
      node.size < 0 ||
      node.offset > total ||
      node.size > total - node.offset {
      return Err("node '\{node.path}' lies outside the data stream")
    }
  }
  let view = data[:]
  let data_start = data_start_of(header)
  // Range-check every block before emitting anything, so a
  // structurally impossible block cannot leave partial output.
  for idx, block in info.blocks {
    let pos = block_file_offset(data_start, block, data.length())
    if block.compressed_size < 0 ||
      block.compressed_size > data.length().to_int64() ||
      block.uncompressed_size < 0 ||
      block.uncompressed_size > MAX_BLOCK_SIZE {
      return Err("block \{idx} sizes are outside plausible bounds")
    }
    let comp_size = block.compressed_size.to_int()
    if pos < 0 ||
      comp_size < 0 ||
      pos > data.length() ||
      comp_size > data.length() - pos {
      return Err("block \{idx} lies outside the file")
    }
  }
  if !on_nodes(info.nodes) {
    return Err("extract aborted by caller")
  }
  // Sweep nodes in offset order against blocks in stream
  // order: each block is decompressed once and sliced into
  // the nodes overlapping it, however the directory is
  // ordered and however nodes overlap each other.
  let order : Array[Int32] = []
  for i in 0..<info.nodes.length() {
    order.push(i)
  }
  order.sort_by(fn(a, b) {
    if info.nodes[a].offset < info.nodes[b].offset {
      -1
    } else if info.nodes[a].offset > info.nodes[b].offset {
      1
    } else {
      a - b
    }
  })
  for i, node in info.nodes {
    if node.size == 0 {
      on_chunk(i, b""[:])
    }
  }
  let active : Array[Int32] = []
  let mut next = 0
  let mut stream_pos : Int64 = 0
  for idx, block in info.blocks {
    let pos = block_file_offset(data_start, block, data.length())
    let comp_size = block.compressed_size.to_int()
    let raw = view[pos:pos + comp_size]
    let out = match
      decompress_payload(
        block.compression(),
        raw,
        block.uncompressed_size.to_int(),
      ) {
      Ok(out) => out
      Err(msg) => return Err("block \{idx}: \{msg}")
    }
    let block_start = stream_pos
    let block_end = stream_pos + block.uncompressed_size
    while next < order.length() && info.nodes[order[next]].offset < block_end {
      if info.nodes[order[next]].size > 0 {
        active.push(order[next])
      }
      next += 1
    }
    let mut kept = 0
    for j in 0..<active.length() {
      let node = info.nodes[active[j]]
      if node.offset + node.size > block_start {
        active[kept] = active[j]
        kept += 1
        let from = Int64::max(node.offset, block_start) - block_start
        let to = Int64::min(node.offset + node.size, block_end) - block_start
        if to > from {
          on_chunk(active[j], out[from.to_int():to.to_int()])
        }
      }
    }
    while active.length() > kept {
      active.pop() |> ignore
    }
    stream_pos = block_end
  }
  Ok(())
}

///|
/// Decompress the data blocks and slice out every directory node.
///
/// Supports uncompressed, LZ4/LZ4HC and LZMA blocks; see
/// `extract_stream` for the validation and refusal rules.
/// This in-memory form keeps every node's payload resident
/// (that is its return value), but still decompresses one
/// block at a time — the expanded stream itself is never
/// materialised. Callers writing to disk should prefer
/// `extract_stream`, whose peak is one block plus the
/// caller's per-node buffers. This extracts container
/// payloads only; it does not deserialize Unity objects.
pub fn extract_nodes(data : Bytes) -> Result[Array[ExtractedNode], String] {
  let buffers : Array[Buffer] = []
  let mut nodes : Array[Node] = []
  let result = extract_stream(
    data,
    fn(ns) {
      nodes = ns
      for _ in ns {
        buffers.push(Buffer())
      }
      true
    },
    fn(i, chunk) { buffers[i].write_bytesview(chunk) },
  )
  match result {
    Err(msg) => Err(msg)
    Ok(_) => {
      let out : Array[ExtractedNode] = []
      for i, node in nodes {
        out.push({
          path: node.path,
          data: buffers[i].to_bytes(),
          serialized: node.is_serialized(),
        })
      }
      Ok(out)
    }
  }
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

///|
/// Normalise a node path for duplicate/conflict comparison:
/// empty and `.` segments collapse, so `./a.txt`, `a//b` and
/// `a/./b` compare equal to `a.txt` / `a/b`. `..` segments are
/// kept (they are unsafe, not collapsible).
pub fn normalized_node_path(path : String) -> String {
  let parts : Array[String] = []
  for segment in path.split("/") {
    if segment != "" && segment != "." {
      parts.push(segment.to_owned())
    }
  }
  parts.join("/")
}

///|
/// For each key, whether an earlier key is identical — the
/// duplicate test `diagnose` and CLI `extract` share. Sort-based
/// grouping, O(n log n): a 100k-node directory must not turn
/// duplicate detection quadratic.
pub fn duplicate_path_flags(keys : Array[String]) -> Array[Bool] {
  let flags : Array[Bool] = []
  for _ in keys {
    flags.push(false)
  }
  let order : Array[Int32] = []
  for i in 0..<keys.length() {
    order.push(i)
  }
  order.sort_by(fn(a, b) {
    if keys[a] < keys[b] {
      -1
    } else if keys[a] > keys[b] {
      1
    } else {
      a - b
    }
  })
  for j in 1..<order.length() {
    if keys[order[j]] == keys[order[j - 1]] {
      flags[order[j]] = true
    }
  }
  flags
}
