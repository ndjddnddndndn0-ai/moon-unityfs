///|
/// One `UnityFS` signature occurrence in the probe window, scored as
/// a candidate real header. Fake headers and two-segment splices put
/// a decoy signature before the real one; scoring separates them.
#derive(Debug)
pub struct CandidateHeader {
  offset : Int32
  /// Scoring rules (see `probe`): header parses +1, declared size
  /// equals the bytes remaining from this offset +2, compression
  /// bits legal (`flags & 0x3F <= 5`: 0-3 standard, 4-5 known
  /// extensions) +1, block table decompresses
  /// and parses +2. Maximum 6.
  score : Int32
  header_parsed : Bool
  size_matches : Bool
  flags_legal : Bool
  blocks_info_parsable : Bool
}

///|
/// One-file health report: every candidate header in the search
/// window, the chosen real header, and the structural assertions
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
  /// "ok", "failed", "unknown" (no blocks), or
  /// "unsupported (<method>)" naming the first block's method
  /// when this toolkit reports but does not decode it.
  first_block : String
  verdict : String
  /// True when candidate scoring stopped at the candidate cap or
  /// the table-decompression budget with signatures unscored; the
  /// report says so instead of silently presenting a partial scan
  /// as complete.
  candidates_truncated : Bool
  /// Offsets of other plausible headers (score >= 4) outside the
  /// chosen bundle's block-data region: a splice or decoy segment.
  /// Plausible signatures inside the data region are nested
  /// bundles in node payloads and are not listed.
  splice_offsets : Array[Int32]
  /// Distinct stable error codes of warning/error findings, the
  /// same list `inspect`/`scan` report — so a gzip shell reads
  /// `E_GZIP_SHELL` here too, not just `not-unityfs`.
  error_codes : Array[String]
  /// Data blocks in a method this toolkit reports but does not
  /// decode, named per block (`block 0: zstd`,
  /// `block 2: unknown compression 37`): the extension is named
  /// in this report even when the block table itself is plain.
  unsupported_blocks : Array[String]
}

///|
/// How far into the file candidate selection looks for signatures.
/// Every command (`diagnose`, `probe`, `repair`, and through
/// `diagnose` also `doctor`/`extract`/`scan`) uses this same
/// window and the same scoring, so they never disagree about
/// where a bundle starts.
pub const PROBE_WINDOW : Int32 = 1_048_576

///|
/// Most candidate signatures scored per file. Beyond this the
/// selection reports `candidates_truncated` explicitly instead of
/// guessing from a partial scan.
pub const MAX_CANDIDATE_HEADERS : Int32 = 1024

///|
/// Cumulative cap on block-table bytes decompressed while scoring
/// candidates, so a file full of decoy headers each pointing at a
/// large table cannot amplify into unbounded work. Identical
/// tables are decompressed once (cached by content hash).
const MAX_CANDIDATE_TABLE_BYTES : Int64 = 134_217_728L

///|
/// Whether the input starts with a legacy container signature.
/// The NUL terminator must match: `UnityWebXYZ` text is not a
/// legacy container. `UnityWebData1.0\0` is the WebGL container,
/// recognised separately before this check.
fn is_legacy_signature(data : Bytes) -> Bool {
  starts_with(data[:], b"UnityWeb\x00"[:]) ||
  starts_with(data[:], b"UnityRaw\x00"[:]) ||
  starts_with(data[:], b"UnityArchive\x00"[:])
}

///|
/// Whether the input starts with the gzip magic. A gzip shell is
/// named and refused, never treated as a fake header — with stored
/// (uncompressed) DEFLATE blocks the bundle signature is visible
/// in plaintext inside the shell, and stripping to it would
/// silently ignore the gzip framing and trailer. Unwrapping is
/// tracked in docs/ROADMAP.md, not implemented.
fn is_gzip_shell(data : Bytes) -> Bool {
  starts_with(data[:], b"\x1f\x8b\x08"[:])
}

///|
/// Mutable scoring state: the table-decompression cache and budget
/// shared across candidates of one selection.
priv struct ScoringState {
  cache : Array[(String, Bool, String, Bool)]
  mut budget_used : Int64
  mut truncated : Bool
}

///|
/// Try to read and parse the block table a header points at,
/// bounded by `bound_end` (the container entry end, or the file
/// size). Returns the parsed table or an error message, whether
/// an attempt was made at all (bounds/cap/version failures are
/// diagnosed by the caller, not here), and whether the table
/// decompressed cleanly but then failed to parse — the
/// `E_BLOCKS_INFO_PARSE` case, distinct from a decompression
/// failure (`E_BLOCKS_INFO_UNREADABLE`).
fn attempt_blocks_info(
  view : BytesView,
  h : Header,
  bound_end : Int32,
  state : ScoringState,
) -> (BlocksInfo?, String, Bool, Bool) {
  let comp_method = h.blocks_info_compression()
  match comp_method {
    Lzham | Zstd | Unknown(_) =>
      return (
        None,
        match comp_method {
          Unknown(n) => "unknown compression \{n}"
          _ => "\{comp_method.label()} decompression is not supported"
        },
        true,
        false,
      )
    _ => ()
  }
  if h.format_version < 6 || h.format_version > 9 {
    // Unknown layouts are never guessed at.
    return (None, "", false, false)
  }
  let info_start = h.blocks_info_offset
  if h.blocks_info_compressed_size <= 0 ||
    h.blocks_info_uncompressed_size <= 0 ||
    h.blocks_info_uncompressed_size > MAX_BLOCKS_INFO_SIZE ||
    info_start < 0 ||
    info_start.to_int64() + h.blocks_info_compressed_size > bound_end.to_int64() {
    return (None, "", false, false)
  }
  let key = table_cache_key(view, h)
  for (k, parsable, err, parse_failed) in state.cache {
    if k == key {
      // Identical table already decompressed once; the parsed
      // table itself is not retained for non-chosen candidates,
      // so a cache hit reports parsability without the table.
      let _ = parsable
      return (None, err, true, parse_failed)
    }
  }
  if state.budget_used + h.blocks_info_uncompressed_size >
    MAX_CANDIDATE_TABLE_BYTES {
    state.truncated = true
    return (None, "", false, false)
  }
  state.budget_used += h.blocks_info_uncompressed_size
  let info_end = info_start + h.blocks_info_compressed_size.to_int()
  let info_bytes = view[info_start:info_end]
  let result : (BlocksInfo?, String, Bool) = match
    decompress_payload(
      comp_method,
      info_bytes,
      h.blocks_info_uncompressed_size.to_int(),
    ) {
    Err(msg) => (None, msg, false)
    Ok(raw) =>
      match
        (Ok(parse_blocks_info(raw[:], format_version=h.format_version)) catch {
          e => Err(e)
        }) {
        Ok(info) => (Some(info), "", false)
        Err(e) => (None, e.message(), true)
      }
  }
  state.cache.push((key, result.0 is Some(_), result.1, result.2))
  (result.0, result.1, true, result.2)
}

///|
/// Where data blocks start, computed from the header — never a
/// constant. End-placed tables (0x80): blocks follow the header
/// (16-byte aligned when the format requires it). Head-placed
/// tables (0x40): blocks follow the table, aligned when flag
/// 0x200 (padding at start) is set.
fn data_start_of(h : Header) -> Int32 {
  // Alignment is relative to the bundle start (h.base), and the
  // 0x200 padding rule applies in both placements — but only for
  // engines that write it as padding (see padding_flag_applies).
  let start = if h.blocks_info_at_end() {
    if needs_header_alignment(h.format_version, h.unity_version) {
      align16_from(h.base, h.header_end)
    } else {
      h.header_end
    }
  } else {
    h.blocks_info_offset + h.blocks_info_compressed_size.to_int()
  }
  if padding_flag_applies(h) {
    align16_from(h.base, start)
  } else {
    start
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
/// Decompress the first data block as a health check, by the
/// block's own flag bits only (zero bits: stored uncompressed).
/// Unsupported methods report "unsupported (<method>)", naming
/// the method, not "failed" — that is a tooling limit, not
/// bundle damage.
fn first_block_status(
  view : BytesView,
  _h : Header,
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
  let comp_method = block.compression()
  match comp_method {
    None =>
      if block.compressed_size == block.uncompressed_size {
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
    Lzham | Zstd => "unsupported (\{comp_method.label()})"
    Unknown(n) => "unsupported (unknown compression \{n})"
  }
}

///|
/// The outcome of candidate selection: the single header choice
/// every command shares, plus the container/legacy/gzip states
/// that pre-empt selection.
priv struct Selection {
  candidates : Array[CandidateHeader]
  chosen_offset : Int32
  chosen_score : Int32
  header : Header?
  blocks_info : BlocksInfo?
  /// Decompression/parse error for the chosen table, "" when it
  /// parsed or was not attempted.
  blocks_info_error : String
  blocks_info_attempted : Bool
  /// The chosen table decompressed but failed to parse
  /// (`E_BLOCKS_INFO_PARSE`), as opposed to not decompressing
  /// at all (`E_BLOCKS_INFO_UNREADABLE`).
  blocks_info_parse_failed : Bool
  /// End of the chosen bundle's physical bounds: the UnityWebData
  /// entry end inside a container, else the file size.
  bundle_end : Int32
  container_entry : WebDataEntry?
  container_entries : Int32
  webdata_error : String
  no_embedded_bundle : Bool
  legacy : Bool
  gzip : Bool
  candidates_truncated : Bool
  splice_offsets : Array[Int32]
}

///|
fn empty_selection(bundle_end : Int32) -> Selection {
  {
    candidates: [],
    chosen_offset: -1,
    chosen_score: -1,
    header: None,
    blocks_info: None,
    blocks_info_error: "",
    blocks_info_attempted: false,
    blocks_info_parse_failed: false,
    bundle_end,
    container_entry: None,
    container_entries: 0,
    webdata_error: "",
    no_embedded_bundle: false,
    legacy: false,
    gzip: false,
    candidates_truncated: false,
    splice_offsets: [],
  }
}

///|
/// Score every `UnityFS` candidate in the search window and choose
/// the real header. Scoring: header parses +1; declared size
/// equals the bytes remaining from the candidate offset +2 (a stub
/// segment in a splice declares only its own length, so it loses
/// here); compression bits legal (`flags & 0x3F <= 5`) +1 —
/// half-encrypted headers fail this; block table decompresses and
/// parses +2. Ties go to the earliest candidate.
///
/// A legacy signature at offset 0 wins over any `UnityFS` in its
/// payload, and a gzip shell is refused before signature search:
/// neither is a fake header. Inside a UnityWebData container the
/// search is bounded by the embedded bundle's directory entry, so
/// an end-placed block table is located from the entry end, not
/// the file end.
fn select_bundle(data : Bytes) -> Selection {
  let view = data[:]
  let file_size = data.length()
  if is_webdata(data) {
    match parse_webdata(data) {
      Err(msg) => return { ..empty_selection(file_size), webdata_error: msg, }
      Ok(container) =>
        match container.bundle_entry(data) {
          None =>
            return {
              ..empty_selection(file_size),
              container_entries: container.entries.length(),
              no_embedded_bundle: true,
            }
          Some(entry) => {
            let entry_end = (entry.offset + entry.size).to_int()
            let sel = select_candidates(
              data,
              entry.offset.to_int(),
              Int32::min(entry_end, entry.offset.to_int() + PROBE_WINDOW),
              entry_end,
            )
            return {
              ..sel,
              container_entry: Some(entry),
              container_entries: container.entries.length(),
            }
          }
        }
    }
  }
  if is_legacy_signature(data) {
    return { ..empty_selection(file_size), legacy: true, }
  }
  if is_gzip_shell(data) {
    return { ..empty_selection(file_size), gzip: true, }
  }
  let _ = view
  select_candidates(data, 0, Int32::min(file_size, PROBE_WINDOW), file_size)
}

///|
/// Candidate scoring over `[range_start, range_end)`, with bundle
/// bounds ending at `bound_end`.
fn select_candidates(
  data : Bytes,
  range_start : Int32,
  range_end : Int32,
  bound_end : Int32,
) -> Selection {
  let view = data[:]
  let state : ScoringState = { cache: [], budget_used: 0, truncated: false, }
  let candidates : Array[CandidateHeader] = []
  let mut chosen_offset = -1
  let mut chosen_score = -1
  let mut chosen_header : Header? = None
  let mut chosen_info : BlocksInfo? = None
  let mut chosen_error = ""
  let mut chosen_attempted = false
  let mut chosen_parse_failed = false
  let mut chosen_parsable = false
  let mut search_from = range_start
  while candidates.length() < MAX_CANDIDATE_HEADERS {
    let offset = find_bytes(
      view,
      b"UnityFS\x00"[:],
      search_from,
      range_end - search_from,
    )
    if offset < 0 {
      break
    }
    search_from = offset + 1
    let parsed = match
      (Ok(parse_header(view, offset, bound_end)) catch { _ => Err(()) }) {
      Ok(h) => Some(h)
      Err(_) => None
    }
    let mut score = 0
    let mut size_matches = false
    let mut flags_legal = false
    let mut blocks_info_parsable = false
    let mut cand_header : Header? = None
    let mut cand_info : BlocksInfo? = None
    let mut cand_error = ""
    let mut cand_attempted = false
    let mut cand_parse_failed = false
    match parsed {
      None => ()
      Some(h0) => {
        score += 1
        let remaining = (bound_end - offset).to_int64()
        if h0.size == remaining {
          size_matches = true
          score += 2
        }
        if (h0.flags & 0x3FU) <= 5U {
          flags_legal = true
          score += 1
        }
        let (info, err, attempted, parse_failed) = attempt_blocks_info(
          view, h0, bound_end, state,
        )
        cand_header = Some(h0)
        cand_info = info
        cand_error = err
        cand_attempted = attempted
        cand_parse_failed = parse_failed
        blocks_info_parsable = info is Some(_) ||
          (attempted && err == "" && cache_parsable(state, view, h0))
        // End-placed table with trailing bytes after the bundle:
        // the table sits at the declared bundle end, not the
        // physical end. Try that bound too and keep whichever
        // header actually locates a parsable table.
        if !blocks_info_parsable &&
          h0.blocks_info_at_end() &&
          h0.size > 0 &&
          h0.size <= remaining &&
          offset.to_int64() + h0.size != bound_end.to_int64() {
          let declared_end = offset + h0.size.to_int()
          match
            (Ok(parse_header(view, offset, declared_end)) catch {
              _ => Err(())
            }) {
            Ok(h2) => {
              let (info2, err2, attempted2, parse_failed2) = attempt_blocks_info(
                view, h2, declared_end, state,
              )
              if info2 is Some(_) ||
                (attempted2 && err2 == "" && cache_parsable(state, view, h2)) {
                cand_header = Some(h2)
                cand_info = info2
                cand_error = err2
                cand_attempted = attempted2
                cand_parse_failed = parse_failed2
                blocks_info_parsable = true
              }
            }
            Err(_) => ()
          }
        }
        if blocks_info_parsable {
          score += 2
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
    if score > chosen_score {
      chosen_score = score
      chosen_offset = offset
      chosen_header = cand_header
      chosen_info = cand_info
      chosen_error = cand_error
      chosen_attempted = cand_attempted
      chosen_parse_failed = cand_parse_failed
      chosen_parsable = blocks_info_parsable
    }
  }
  let mut truncated = state.truncated
  if candidates.length() >= MAX_CANDIDATE_HEADERS &&
    find_bytes(view, b"UnityFS\x00"[:], search_from, range_end - search_from) >=
    0 {
    truncated = true
  }
  // A cache-hit chosen candidate carries no retained table;
  // decompress it once now so diagnose/probe share the result.
  match chosen_header {
    Some(h) if chosen_parsable && chosen_info is None => {
      let bound = if h.blocks_info_at_end() &&
        h.size > 0 &&
        chosen_offset.to_int64() + h.size < bound_end.to_int64() {
        chosen_offset + h.size.to_int()
      } else {
        bound_end
      }
      let fresh : ScoringState = {
        cache: [],
        budget_used: 0,
        truncated: false,
      }
      let (info, err, attempted, parse_failed) = attempt_blocks_info(
        view, h, bound, fresh,
      )
      chosen_info = info
      chosen_error = err
      chosen_attempted = attempted
      chosen_parse_failed = parse_failed
    }
    _ => ()
  }
  // Splice detection: another plausible header outside the chosen
  // bundle's block-data region. Signatures inside the data region
  // are nested bundles in node payloads, not segments.
  let splice_offsets : Array[Int32] = []
  match (chosen_header, chosen_info) {
    (Some(h), Some(info)) => {
      let region_start = data_start_of(h).to_int64()
      let region_end = region_start + info.blocks_end()
      for c in candidates {
        if c.offset != chosen_offset &&
          c.score >= 4 &&
          !(c.offset.to_int64() >= region_start &&
          c.offset.to_int64() < region_end) {
          splice_offsets.push(c.offset)
        }
      }
    }
    (Some(h), None) => {
      // Table unreadable (e.g. zstd): the data region cannot be
      // located exactly, so fall back to the declared extent —
      // a plausible header inside it reads as nested payload,
      // one outside it as a splice segment.
      let region_start = data_start_of(h).to_int64()
      let region_end = if h.size > 0 {
        chosen_offset.to_int64() + h.size
      } else {
        bound_end.to_int64()
      }
      for c in candidates {
        if c.offset != chosen_offset &&
          c.score >= 4 &&
          !(c.offset.to_int64() >= region_start &&
          c.offset.to_int64() < region_end) {
          splice_offsets.push(c.offset)
        }
      }
    }
    _ =>
      for c in candidates {
        if c.offset != chosen_offset && c.score >= 4 {
          splice_offsets.push(c.offset)
        }
      }
  }
  {
    candidates,
    chosen_offset,
    chosen_score,
    header: chosen_header,
    blocks_info: chosen_info,
    blocks_info_error: chosen_error,
    blocks_info_attempted: chosen_attempted,
    blocks_info_parse_failed: chosen_parse_failed,
    bundle_end: bound_end,
    container_entry: None,
    container_entries: 0,
    webdata_error: "",
    no_embedded_bundle: false,
    legacy: false,
    gzip: false,
    candidates_truncated: truncated,
    splice_offsets,
  }
}

///|
/// Cache key for a candidate's block table: FNV-1a content hash
/// plus the sizes/method/format that determine parsing. Decoy
/// headers pointing at copies of the same table share one
/// decompression; the chosen table is always re-derived from its
/// own bytes, so a hash collision could only skew a decoy's
/// score, never the chosen bundle's contents.
fn table_cache_key(view : BytesView, h : Header) -> String {
  let start = h.blocks_info_offset
  let len = h.blocks_info_compressed_size.to_int()
  let mut hash : UInt64 = 14695981039346656037UL
  if start >= 0 && len >= 0 && start + len <= view.length() {
    for i in 0..<len {
      hash = (hash ^ view[start + i].to_uint().to_uint64()) * 1099511628211UL
    }
  }
  "\{hash}/\{h.blocks_info_compressed_size}/\{h.blocks_info_uncompressed_size}/\{h.blocks_info_compression().label()}/\{h.format_version}"
}

///|
/// Whether the cache holds a parsable verdict for this header's
/// table (a cache hit returns no table, so parsability is read
/// back from the cache entry).
fn cache_parsable(state : ScoringState, view : BytesView, h : Header) -> Bool {
  let key = table_cache_key(view, h)
  for (k, parsable, _, _) in state.cache {
    if k == key {
      return parsable
    }
  }
  false
}

///|
/// Probe a bundle: candidate headers, the chosen real header, and
/// the structural health of the winner. The verdict is exactly
/// `diagnose`'s verdict on the same selection, so `probe`,
/// `inspect`, `verify`, `doctor`, `extract` and `repair` never
/// disagree about which header is the bundle or whether it is a
/// splice.
pub fn probe(data : Bytes) -> ProbeReport {
  let sel = select_bundle(data)
  let diagnosed = diagnose_selected(data, sel)
  let verdict = diagnosed.verdict
  let error_codes = diagnosed.error_codes()
  // Name every data block in a method this toolkit does not
  // decode, so the extension is named in this report even when
  // the block table itself uses a plain method.
  let unsupported_blocks : Array[String] = []
  match sel.blocks_info {
    Some(info) =>
      for i, block in info.blocks {
        match block.compression() {
          Lzham | Zstd =>
            unsupported_blocks.push(
              "block \{i}: \{block.compression().label()}",
            )
          Unknown(n) =>
            unsupported_blocks.push("block \{i}: unknown compression \{n}")
          _ => ()
        }
      }
    None => ()
  }
  let file_size = data.length()
  match sel.header {
    None =>
      {
        file_size,
        candidates: sel.candidates,
        chosen_offset: sel.chosen_offset,
        block_info: "unknown",
        compression: "unknown",
        data_start: -1,
        block_count: 0,
        node_count: 0,
        block_sum_ok: false,
        first_block: "unknown",
        verdict,
        candidates_truncated: sel.candidates_truncated,
        splice_offsets: sel.splice_offsets,
        error_codes,
        unsupported_blocks,
      }
    Some(h) => {
      let data_start = data_start_of(h)
      let (block_count, node_count, block_sum_ok, first_block) = match
        sel.blocks_info {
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
          let sum_ok = expected_end == sel.bundle_end.to_int64() ||
            (
              expected_end < sel.bundle_end.to_int64() &&
              h.base.to_int64() +
              (expected_end - h.base.to_int64() + 15L) / 16L * 16L ==
              sel.bundle_end.to_int64()
            )
          (
            info.blocks.length(),
            info.nodes.length(),
            sum_ok,
            first_block_status(data[:], h, info, data_start),
          )
        }
      }
      {
        file_size,
        candidates: sel.candidates,
        chosen_offset: sel.chosen_offset,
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
        candidates_truncated: sel.candidates_truncated,
        splice_offsets: sel.splice_offsets,
        error_codes,
        unsupported_blocks,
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
  buf.write_string(
    "  \"candidates_truncated\": \{self.candidates_truncated},\n",
  )
  buf.write_string("  \"splice_offsets\": [")
  for i, offset in self.splice_offsets {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\{offset}")
  }
  buf.write_string("],\n")
  buf.write_string("  \"error_codes\": [")
  for i, code in self.error_codes {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\"\{json_escape(code)}\"")
  }
  buf.write_string("],\n")
  buf.write_string("  \"unsupported_blocks\": [")
  for i, name in self.unsupported_blocks {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\"\{json_escape(name)}\"")
  }
  buf.write_string("],\n")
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
    "candidate headers: \{self.candidates.length()} in first \{PROBE_WINDOW} bytes\{if self.candidates_truncated { " (scoring limit reached; more signatures unscored)" } else { "" }}\n",
  )
  for c in self.candidates {
    let marker = if c.offset == self.chosen_offset { " <- chosen" } else { "" }
    buf.write_string(
      "  offset \{c.offset}: score \{c.score}/6 (parsed=\{c.header_parsed}, size_matches=\{c.size_matches}, flags_legal=\{c.flags_legal}, block_table=\{c.blocks_info_parsable})\{marker}\n",
    )
  }
  if self.splice_offsets.length() > 0 {
    buf.write_string(
      "splice: other plausible headers at offsets \{self.splice_offsets.map(fn(o) { "\{o}" }).join(", ")}\n",
    )
  }
  buf.write_string(
    "block info: \{self.block_info}, compression: \{self.compression}, data start: \{self.data_start}\n",
  )
  buf.write_string(
    "blocks: \{self.block_count}, nodes: \{self.node_count}, block sum ok: \{self.block_sum_ok}, first block: \{self.first_block}\n",
  )
  if self.unsupported_blocks.length() > 0 {
    buf.write_string(
      "unsupported blocks: \{self.unsupported_blocks.join(", ")} (reported, not decoded)\n",
    )
  }
  if self.error_codes.length() > 0 {
    buf.write_string("error codes: \{self.error_codes.join(", ")}\n")
  }
  buf.to_string()
}
