///|
/// One `UnityFS` signature occurrence in the probe window, scored as
/// a candidate real header. Fake headers and two-segment splices put
/// a decoy signature before the real one; scoring separates them.
#derive(Debug)
pub struct CandidateHeader {
  offset : Int32
  /// Scoring rules (see `probe`): header parses +1, declared size
  /// equals the bytes remaining from this offset +2, compression
  /// bits legal (`flags & 0x3F <= 3`) +1, block table decompresses
  /// and parses +2. Maximum 6.
  score : Int32
  header_parsed : Bool
  size_matches : Bool
  flags_legal : Bool
  blocks_info_parsable : Bool
}

///|
/// One-file health report: every candidate header in the first
/// 4 KiB, the chosen real header, and the structural assertions
/// that decide what to do next (see docs/field-notes.md).
#derive(Debug)
pub struct ProbeReport {
  file_size : Int32
  candidates : Array[CandidateHeader]
  /// Offset of the highest-scoring candidate, or -1 when the probe
  /// window holds no signature at all.
  chosen_offset : Int32
  /// "head", "tail", or "unknown" when no header parsed.
  block_info : String
  /// Block-table compression label, or "unknown".
  compression : String
  /// Offset where data blocks start, or -1 when unknown.
  data_start : Int32
  block_count : Int32
  node_count : Int32
  /// Blocks end exactly at the file end (or its 16-byte-aligned
  /// padding), accounting for explicit v9 block offsets.
  block_sum_ok : Bool
  /// "ok", "failed", or "unknown" (no blocks, or a compression
  /// method this toolkit reports but does not decode).
  first_block : String
  verdict : String
}

///|
/// How far into the file `probe` looks for candidate signatures.
/// Real fake-header prefixes are tens of bytes; 4 KiB is generous
/// and matches the triage procedure in docs/field-notes.md.
pub const PROBE_WINDOW : Int32 = 4096

///|
/// Try to read and parse the block table a header points at.
/// Returns None on any inconsistency instead of raising.
fn try_blocks_info(view : BytesView, h : Header) -> BlocksInfo? {
  let info_start = h.blocks_info_offset
  let info_end = info_start + h.blocks_info_compressed_size.to_int()
  if info_start < 0 || info_end > view.length() {
    return None
  }
  if h.blocks_info_compressed_size <= 0 ||
    h.blocks_info_uncompressed_size <= 0 ||
    h.blocks_info_uncompressed_size > MAX_BLOCKS_INFO_SIZE {
    return None
  }
  let info_bytes = view[info_start:info_end]
  let decompressed = decompress_payload(
    h.blocks_info_compression(),
    info_bytes,
    h.blocks_info_uncompressed_size.to_int(),
  )
  match decompressed {
    Err(_) => None
    Ok(raw) =>
      match
        (Ok(parse_blocks_info(raw[:], format_version=h.format_version)) catch {
          _ => Err(())
        }) {
        Ok(info) => Some(info)
        Err(_) => None
      }
  }
}

///|
/// Where data blocks start, computed from the header — never a
/// constant. End-placed tables (0x80): blocks follow the header
/// (16-byte aligned when the format requires it). Head-placed
/// tables (0x40): blocks follow the table, aligned when flag
/// 0x200 (padding at start) is set.
fn data_start_of(h : Header) -> Int32 {
  if h.blocks_info_at_end() {
    if needs_header_alignment(h.format_version, h.unity_version) {
      align16(h.header_end)
    } else {
      h.header_end
    }
  } else {
    let after_table = h.blocks_info_offset +
      h.blocks_info_compressed_size.to_int()
    if (h.flags & FLAG_BLOCK_INFO_PADDING) != 0U {
      align16(after_table)
    } else {
      after_table
    }
  }
}

///|
/// Absolute file offset of a block's compressed data, clamped to
/// `file_size + 1` when the declared offset is negative or lands
/// outside the file, so callers' range checks fail cleanly
/// instead of overflowing Int32 on corrupt v9 offsets.
fn block_file_offset(
  data_start : Int32,
  block : Block,
  file_size : Int32,
) -> Int32 {
  if block.offset < 0 || block.offset > file_size.to_int64() {
    return file_size + 1
  }
  let pos = data_start.to_int64() + block.offset
  if pos > file_size.to_int64() {
    file_size + 1
  } else {
    pos.to_int()
  }
}

///|
/// Decompress the first data block as a health check. The block's
/// own compression bits override the header's; zero bits inherit
/// the header method. Unsupported methods report "unknown", not
/// "failed" — that is a tooling limit, not bundle damage.
fn first_block_status(
  view : BytesView,
  h : Header,
  info : BlocksInfo,
  data_start : Int32,
) -> String {
  if info.blocks.length() == 0 {
    return "unknown"
  }
  let block = info.blocks[0]
  let comp_size = block.compressed_size.to_int()
  let block_start = block_file_offset(data_start, block, view.length())
  if block_start < 0 ||
    comp_size < 0 ||
    block_start > view.length() ||
    comp_size > view.length() - block_start {
    return "failed"
  }
  let raw = view[block_start:block_start + comp_size]
  let comp_method = block.effective_compression(h)
  // Same zero-flags rule as doctor: header bits describe the
  // block table, so plain bytes under a compressed header are
  // healthy.
  if (block.flags & 0x3F) == 0 &&
    comp_method != None &&
    comp_size >= block.uncompressed_size.to_int() {
    let inherited_ok = match
      decompress_payload(comp_method, raw, block.uncompressed_size.to_int()) {
      Ok(_) => true
      Err(_) => false
    }
    if !inherited_ok {
      return "ok"
    }
  }
  match comp_method {
    None =>
      if comp_size >= block.uncompressed_size.to_int() {
        "ok"
      } else {
        "failed"
      }
    Lz4 | Lz4hc | Lzma =>
      match
        decompress_payload(comp_method, raw, block.uncompressed_size.to_int()) {
        Ok(_) => "ok"
        Err(_) => "failed"
      }
    _ => "unknown"
  }
}

///|
/// Probe a bundle: find every `UnityFS` candidate in the first
/// 4 KiB, score each as a potential real header, and report the
/// structural health of the winner.
///
/// Scoring: header parses +1; declared size equals the bytes
/// remaining from the candidate offset +2 (a stub segment in a
/// splice declares only its own length, so it loses here);
/// compression bits legal (`flags & 0x3F <= 3`) +1 — half-encrypted
/// headers fail this; block table decompresses and parses +2.
/// Ties go to the earliest candidate. The verdict reuses
/// `diagnose` on the bytes from the chosen offset, so a healthy
/// bundle behind a fake header reports `repairable-fake-header`.
pub fn probe(data : Bytes) -> ProbeReport {
  let view = data[:]
  let file_size = data.length()
  // Inside a UnityWebData container the bundle's bounds are its
  // directory entry, and the directory is not a fake header.
  let container_entry : WebDataEntry? = if is_webdata(data) {
    match parse_webdata(data) {
      Ok(container) => container.bundle_entry(data)
      Err(_) => None
    }
  } else {
    None
  }
  let candidates : Array[CandidateHeader] = []
  let mut search_from = 0
  while true {
    let offset = find_bytes(
      view,
      b"UnityFS\x00"[:],
      search_from,
      PROBE_WINDOW - search_from,
    )
    if offset < 0 {
      break
    }
    let parsed = match
      (Ok(parse_header(view, offset, file_size)) catch { _ => Err(()) }) {
      Ok(h) => Some(h)
      Err(_) => None
    }
    let mut score = 0
    let mut size_matches = false
    let mut flags_legal = false
    let mut blocks_info_parsable = false
    match parsed {
      None => ()
      Some(h) => {
        score += 1
        let remaining = match container_entry {
          Some(entry) if entry.offset.to_int() == offset => entry.size
          _ => (file_size - offset).to_int64()
        }
        if h.size == remaining {
          size_matches = true
          score += 2
        }
        if (h.flags & 0x3FU) <= 3U {
          flags_legal = true
          score += 1
        }
        match try_blocks_info(view, h) {
          Some(_) => {
            blocks_info_parsable = true
            score += 2
          }
          None => ()
        }
      }
    }
    candidates.push({
      offset,
      score,
      header_parsed: parsed is Some(_),
      size_matches,
      flags_legal,
      blocks_info_parsable,
    })
    search_from = offset + 1
  }
  let mut chosen_offset = -1
  let mut best_score = -1
  for c in candidates {
    if c.score > best_score {
      best_score = c.score
      chosen_offset = c.offset
    }
  }
  if chosen_offset < 0 {
    return {
      file_size,
      candidates,
      chosen_offset,
      block_info: "unknown",
      compression: "unknown",
      data_start: -1,
      block_count: 0,
      node_count: 0,
      block_sum_ok: false,
      first_block: "unknown",
      verdict: diagnose(data).verdict,
    }
  }
  let header = match
    (Ok(parse_header(view, chosen_offset, file_size)) catch { _ => Err(()) }) {
    Ok(h) => Some(h)
    Err(_) => None
  }
  let slice_end = match container_entry {
    Some(entry) if entry.offset.to_int() == chosen_offset =>
      (entry.offset + entry.size).to_int()
    _ => file_size
  }
  let slice_verdict = diagnose(data[chosen_offset:slice_end].to_owned()).verdict
  let in_container = match container_entry {
    Some(entry) => entry.offset.to_int() == chosen_offset
    None => false
  }
  let verdict = if chosen_offset > 0 && !in_container && slice_verdict == "ok" {
    "repairable-fake-header"
  } else {
    slice_verdict
  }
  match header {
    None =>
      {
        file_size,
        candidates,
        chosen_offset,
        block_info: "unknown",
        compression: "unknown",
        data_start: -1,
        block_count: 0,
        node_count: 0,
        block_sum_ok: false,
        first_block: "unknown",
        verdict,
      }
    Some(h) => {
      let data_start = data_start_of(h)
      let info = try_blocks_info(view, h)
      let (block_count, node_count, block_sum_ok, first_block) = match info {
        None => (0, 0, false, "unknown")
        Some(info) => {
          let expected_end = data_start.to_int64() +
            info.blocks_end() +
            (if h.blocks_info_at_end() {
              h.blocks_info_compressed_size
            } else {
              0L
            })
          // Writers may pad the file tail to a 16-byte boundary
          // after the last block; that still counts as an exact
          // block layout.
          let sum_ok = expected_end == file_size.to_int64() ||
            (
              expected_end < file_size.to_int64() &&
              (expected_end + 15L) / 16L * 16L == file_size.to_int64()
            )
          (
            info.blocks.length(),
            info.nodes.length(),
            sum_ok,
            first_block_status(view, h, info, data_start),
          )
        }
      }
      {
        file_size,
        candidates,
        chosen_offset,
        block_info: if h.blocks_info_at_end() {
          "tail"
        } else {
          "head"
        },
        compression: h.blocks_info_compression().label(),
        data_start,
        block_count,
        node_count,
        block_sum_ok,
        first_block,
        verdict,
      }
    }
  }
}

///|
/// Render the probe report as JSON (the health-check sheet from
/// docs/field-notes.md).
pub fn ProbeReport::to_json(self : ProbeReport) -> String {
  let buf = StringBuilder()
  buf.write_string("{\n")
  buf.write_string("  \"file_size\": \{self.file_size},\n")
  buf.write_string("  \"candidates\": [")
  for i, c in self.candidates {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string(
      "{\"offset\": \{c.offset}, \"score\": \{c.score}, \"header_parsed\": \{c.header_parsed}, \"size_matches\": \{c.size_matches}, \"flags_legal\": \{c.flags_legal}, \"blocks_info_parsable\": \{c.blocks_info_parsable}}",
    )
  }
  buf.write_string("],\n")
  buf.write_string("  \"chosen_offset\": \{self.chosen_offset},\n")
  buf.write_string("  \"block_info\": \"\{json_escape(self.block_info)}\",\n")
  buf.write_string("  \"compression\": \"\{json_escape(self.compression)}\",\n")
  buf.write_string("  \"data_start\": \{self.data_start},\n")
  buf.write_string("  \"blocks\": \{self.block_count},\n")
  buf.write_string("  \"nodes\": \{self.node_count},\n")
  buf.write_string("  \"block_sum_ok\": \{self.block_sum_ok},\n")
  buf.write_string("  \"first_block\": \"\{json_escape(self.first_block)}\",\n")
  buf.write_string("  \"verdict\": \"\{json_escape(self.verdict)}\"\n")
  buf.write_string("}\n")
  buf.to_string()
}

///|
/// Render the probe report as plain text for terminal use.
pub fn ProbeReport::to_text(self : ProbeReport) -> String {
  let buf = StringBuilder()
  buf.write_string("verdict: \{self.verdict}\n")
  buf.write_string("file size: \{self.file_size} bytes\n")
  buf.write_string(
    "candidate headers: \{self.candidates.length()} in first \{PROBE_WINDOW} bytes\n",
  )
  for c in self.candidates {
    let marker = if c.offset == self.chosen_offset { " <- chosen" } else { "" }
    buf.write_string(
      "  offset \{c.offset}: score \{c.score}/6 (parsed=\{c.header_parsed}, size_matches=\{c.size_matches}, flags_legal=\{c.flags_legal}, block_table=\{c.blocks_info_parsable})\{marker}\n",
    )
  }
  buf.write_string(
    "block info: \{self.block_info}, compression: \{self.compression}, data start: \{self.data_start}\n",
  )
  buf.write_string(
    "blocks: \{self.block_count}, nodes: \{self.node_count}, block sum ok: \{self.block_sum_ok}, first block: \{self.first_block}\n",
  )
  buf.to_string()
}
