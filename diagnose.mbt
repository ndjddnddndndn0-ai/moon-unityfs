///|
/// Severity of a diagnostic finding.
#derive(Debug, Eq)
pub(all) enum Severity {
  Pass
  Info
  Warn
  Error
}

///|
pub fn Severity::label(self : Severity) -> String {
  match self {
    Pass => "ok"
    Info => "info"
    Warn => "warn"
    Error => "error"
  }
}

///|
/// One diagnostic finding: a stable machine-readable code plus a
/// human-readable explanation.
#derive(Debug)
pub struct Finding {
  severity : Severity
  code : String
  message : String
}

///|
/// The result of inspecting a bundle: what was parsed, what was
/// found, and the overall verdict.
#derive(Debug)
pub struct Report {
  file_size : Int32
  /// Offset of the `UnityFS` signature, or -1 when absent.
  signature_offset : Int32
  header : Header?
  blocks_info : BlocksInfo?
  findings : Array[Finding]
  /// One of: ok, ok-with-warnings, repairable-fake-header, damaged,
  /// legacy-format, not-unityfs.
  verdict : String
}

///|
pub fn Report::has_errors(self : Report) -> Bool {
  for f in self.findings {
    if f.severity == Error {
      return true
    }
  }
  false
}

///|
/// How far into the file to search for the signature when detecting
/// fake-header prefixes. Real prefixes are small; 1 MiB is generous.
pub const SIGNATURE_SEARCH_LIMIT : Int32 = 1_048_576

///|
/// Largest plausible decompressed block-table size.
pub const MAX_BLOCKS_INFO_SIZE : Int64 = 67_108_864L

///|
/// Largest plausible single data block (Unity writes 128 KiB blocks).
pub const MAX_BLOCK_SIZE : Int64 = 67_108_864L

///|
fn starts_with(data : BytesView, prefix : BytesView) -> Bool {
  if data.length() < prefix.length() {
    return false
  }
  for i in 0..<prefix.length() {
    if data[i] != prefix[i] {
      return false
    }
  }
  true
}

///|
/// Inspect a bundle held in memory and produce a diagnostic report.
/// This function does not raise: every failure becomes a finding.
pub fn diagnose(data : Bytes) -> Report {
  let view = data[:]
  let file_size = data.length()
  let findings : Array[Finding] = []
  fn add(severity : Severity, code : String, message : String) -> Unit {
    findings.push({ severity, code, message, })
  }
  let mut signature_offset = find_bytes(
    view,
    b"UnityFS\x00"[:],
    0,
    SIGNATURE_SEARCH_LIMIT,
  )
  // A UnityWebData container legitimately precedes the embedded
  // bundle with its directory; that prefix must not be read as a
  // fake header (stripping it would destroy the container), and
  // the bundle's bounds are its directory entry, not the file.
  let mut container_entry : WebDataEntry? = None
  let mut bundle_end = file_size
  if is_webdata(data) {
    match parse_webdata(data) {
      Err(msg) => {
        add(
          Error,
          "WEBDATA_PARSE",
          "UnityWebData1.0 directory is malformed: \{msg}",
        )
        return {
          file_size,
          signature_offset,
          header: None,
          blocks_info: None,
          findings,
          verdict: "damaged",
        }
      }
      Ok(container) =>
        match container.bundle_entry(data) {
          None => {
            add(
              Info,
              "WEBDATA_CONTAINER",
              "UnityWebData1.0 container with \{container.entries.length()} entries; no entry holds a UnityFS bundle",
            )
            add(
              Warn,
              "NO_EMBEDDED_BUNDLE",
              "container directory is valid but contains no UnityFS bundle to check",
            )
            return {
              file_size,
              signature_offset: -1,
              header: None,
              blocks_info: None,
              findings,
              verdict: "ok-with-warnings",
            }
          }
          Some(entry) => {
            signature_offset = entry.offset.to_int()
            bundle_end = (entry.offset + entry.size).to_int()
            add(
              Info,
              "WEBDATA_CONTAINER",
              "UnityWebData1.0 container: \{container.entries.length()} entries, embedded bundle '\{entry.path}' at offset \{entry.offset} (\{entry.size} bytes); the directory is a legitimate container header, not a fake header",
            )
            container_entry = Some(entry)
          }
        }
    }
  }
  if signature_offset < 0 {
    if starts_with(view, b"UnityWeb"[:]) ||
      starts_with(view, b"UnityRaw"[:]) ||
      starts_with(view, b"UnityArchive"[:]) {
      add(
        Info,
        "LEGACY_SIGNATURE",
        "legacy UnityWeb/UnityRaw/UnityArchive container; UnityFS checks do not apply",
      )
      return {
        file_size,
        signature_offset,
        header: None,
        blocks_info: None,
        findings,
        verdict: "legacy-format",
      }
    }
    add(
      Error,
      "NO_SIGNATURE",
      "no UnityFS signature in the first \{SIGNATURE_SEARCH_LIMIT} bytes; the header may be replaced or the file is not a UnityFS bundle",
    )
    return {
      file_size,
      signature_offset,
      header: None,
      blocks_info: None,
      findings,
      verdict: "not-unityfs",
    }
  }
  if signature_offset > 0 && container_entry is None {
    add(
      Warn,
      "FAKE_HEADER_PREFIX",
      "UnityFS signature found at offset \{signature_offset}; \{signature_offset} junk bytes precede it (fake header). Stripping them repairs the bundle",
    )
  }
  let header = match
    (Ok(parse_header(view, signature_offset, bundle_end)) catch { e => Err(e) }) {
    Ok(h) => Some(h)
    Err(e) => {
      add(Error, "HEADER_PARSE", "header parse failed: \{e.message()}")
      None
    }
  }
  let mut blocks_info : BlocksInfo? = None
  match header {
    None => ()
    Some(h) => {
      if h.format_version < 6 || h.format_version > 9 {
        add(
          Warn,
          "UNKNOWN_FORMAT_VERSION",
          "format version \{h.format_version} is outside the known 6..9 range",
        )
      }
      let actual_size = match container_entry {
        Some(entry) => entry.size
        None => (file_size - signature_offset).to_int64()
      }
      if h.size > actual_size {
        add(
          Error,
          "TRUNCATED_FILE",
          "header declares \{h.size} bytes but only \{actual_size} are present",
        )
      } else if h.size < actual_size {
        add(
          Warn,
          "SIZE_MISMATCH",
          "header declares \{h.size} bytes, file holds \{actual_size}; trailing bytes or a patched size field",
        )
      }
      if h.blocks_info_compressed_size <= 0 ||
        h.blocks_info_uncompressed_size <= 0 {
        add(
          Error,
          "BAD_BLOCKS_INFO_SIZE",
          "block-table sizes must be positive (compressed \{h.blocks_info_compressed_size}, uncompressed \{h.blocks_info_uncompressed_size})",
        )
      }
      if h.blocks_info_uncompressed_size > MAX_BLOCKS_INFO_SIZE {
        add(
          Warn,
          "LARGE_BLOCKS_INFO",
          "decompressed block table would be \{h.blocks_info_uncompressed_size} bytes, above the \{MAX_BLOCKS_INFO_SIZE}-byte sanity cap",
        )
      }
      if (h.flags & 0x400U) != 0U || (h.flags & 0x1000U) != 0U {
        add(
          Info,
          "ENCRYPTION_FLAG",
          "header flags \{h.flags} include a known encryption bit; block data may be encrypted",
        )
      }
      if (h.flags & FLAG_BLOCK_INFO_PADDING) != 0U {
        add(
          Info,
          "PADDING_OR_ENCRYPTION_FLAG",
          "flag 0x200 is set: padding before block data on some engines, an encryption marker on others",
        )
      }
      let info_start = h.blocks_info_offset
      let info_end = info_start + h.blocks_info_compressed_size.to_int()
      if info_start < 0 || info_end > bundle_end {
        add(
          Error,
          "BLOCKS_INFO_OUT_OF_BOUNDS",
          "block table range [\{info_start}, \{info_end}) exceeds bundle end \{bundle_end}",
        )
      } else {
        let info_bytes = view[info_start:info_end]
        let decompressed = decompress_payload(
          h.blocks_info_compression(),
          info_bytes,
          h.blocks_info_uncompressed_size.to_int(),
        )
        match decompressed {
          Err(msg) =>
            add(
              Warn,
              "BLOCKS_INFO_UNREADABLE",
              "block table could not be read: \{msg}; header-only report",
            )
          Ok(raw) =>
            match
              (Ok(parse_blocks_info(raw[:], format_version=h.format_version)) catch {
                e => Err(e)
              }) {
              Ok(info) => blocks_info = Some(info)
              Err(e) =>
                add(
                  Error,
                  "BLOCKS_INFO_PARSE",
                  "block table parse failed: \{e.message()}",
                )
            }
        }
      }
    }
  }
  match blocks_info {
    None => ()
    Some(info) => {
      if info.blocks.length() == 0 {
        add(Warn, "EMPTY_BLOCKS", "block table lists no data blocks")
      }
      for i, b in info.blocks {
        if b.uncompressed_size > MAX_BLOCK_SIZE {
          add(
            Warn,
            "LARGE_BLOCK",
            "block \{i} decompresses to \{b.uncompressed_size} bytes, above the \{MAX_BLOCK_SIZE}-byte sanity cap",
          )
        }
        if b.compressed_size == 0 && b.uncompressed_size > 0 {
          add(
            Error,
            "EMPTY_BLOCK_DATA",
            "block \{i} has zero compressed size but \{b.uncompressed_size} uncompressed bytes",
          )
        }
        if b.offset < 0 {
          add(
            Error,
            "BLOCK_OFFSET_NEGATIVE",
            "block \{i} has negative data offset \{b.offset}",
          )
        }
        match b.compression() {
          Unknown(n) =>
            add(
              Error,
              "UNKNOWN_BLOCK_COMPRESSION",
              "block \{i} uses unknown compression \{n}",
            )
          _ => ()
        }
      }
      match header {
        None => ()
        Some(h) => {
          let data_start = data_start_of(h)
          let expected_end = data_start.to_int64() +
            info.blocks_end() +
            (if h.blocks_info_at_end() {
              h.blocks_info_compressed_size
            } else {
              0L
            })
          if expected_end > bundle_end.to_int64() {
            add(
              Error,
              "DATA_TRUNCATED",
              "blocks need \{expected_end} bytes but the bundle ends at \{bundle_end}",
            )
          }
        }
      }
      if info.nodes.length() == 0 {
        add(Warn, "EMPTY_DIRECTORY", "directory lists no files")
      }
      let total = info.total_uncompressed_size()
      let seen : Array[String] = []
      for node in info.nodes {
        if node.offset < 0 ||
          node.size < 0 ||
          node.offset > total ||
          node.size > total - node.offset {
          add(
            Error,
            "NODE_OUT_OF_RANGE",
            "node '\{node.path}' at offset \{node.offset} with size \{node.size} lies outside the \{total}-byte data stream",
          )
        }
        if node.path == "" {
          add(Warn, "EMPTY_NODE_PATH", "a directory node has an empty path")
        }
        if node.path.contains("..") || node.path.has_prefix("/") {
          add(
            Warn,
            "UNSAFE_NODE_PATH",
            "node path '\{node.path}' contains traversal or is absolute; extract with care",
          )
        }
        if seen.contains(node.path) {
          add(
            Warn,
            "DUPLICATE_NODE",
            "node path '\{node.path}' appears more than once",
          )
        } else {
          seen.push(node.path)
        }
      }
    }
  }
  let mut has_error = false
  let mut has_warn = false
  for f in findings {
    match f.severity {
      Error => has_error = true
      Warn => has_warn = true
      _ => ()
    }
  }
  let verdict = if has_error {
    "damaged"
  } else if signature_offset > 0 && container_entry is None {
    "repairable-fake-header"
  } else if has_warn {
    "ok-with-warnings"
  } else {
    add(Pass, "STRUCTURE_OK", "header, block table and directory checks passed")
    "ok"
  }
  { file_size, signature_offset, header, blocks_info, findings, verdict, }
}
