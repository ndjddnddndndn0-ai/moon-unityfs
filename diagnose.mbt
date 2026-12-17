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
/// One diagnostic finding: a legacy descriptive `code`, the stable
/// machine-readable `error_code` batch tooling branches on (see
/// `codes.mbt`), and a human-readable explanation.
#derive(Debug)
pub struct Finding {
  severity : Severity
  code : String
  error_code : String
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
/// Same window as `PROBE_WINDOW`: one selection rule for all commands.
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
/// Largest total decompressed block stream `doctor`/`extract`
/// will expand. A bundle claiming more is reported and refused
/// gracefully instead of expanding without bound.
pub const MAX_TOTAL_UNCOMPRESSED_SIZE : Int64 = 536_870_912L

///|
/// Inspect a bundle held in memory and produce a diagnostic report.
/// This function does not raise: every failure becomes a finding.
/// The header is chosen by the same candidate scoring `probe` and
/// `repair` use, so a decoy signature in a fake header never
/// hijacks the report and a splice is never read as one bundle.
pub fn diagnose(data : Bytes) -> Report {
  diagnose_selected(data, select_bundle(data))
}

///|
fn diagnose_selected(data : Bytes, sel : Selection) -> Report {
  let file_size = data.length()
  let findings : Array[Finding] = []
  fn add(severity : Severity, code : String, message : String) -> Unit {
    findings.push({
      severity,
      code,
      error_code: stable_error_code(code),
      message,
    })
  }
  fn report(
    signature_offset : Int32,
    header : Header?,
    blocks_info : BlocksInfo?,
    verdict : String,
  ) -> Report {
    { file_size, signature_offset, header, blocks_info, findings, verdict, }
  }
  if sel.webdata_error != "" {
    add(
      Error,
      "WEBDATA_PARSE",
      "UnityWebData1.0 directory is malformed: \{sel.webdata_error}",
    )
    return report(-1, None, None, "damaged")
  }
  if sel.no_embedded_bundle {
    add(
      Info,
      "WEBDATA_CONTAINER",
      "UnityWebData1.0 container with \{sel.container_entries} entries; no entry holds a UnityFS bundle",
    )
    add(
      Warn,
      "NO_EMBEDDED_BUNDLE",
      "container directory is valid but contains no UnityFS bundle to check",
    )
    return report(-1, None, None, "ok-with-warnings")
  }
  if sel.legacy {
    add(
      Info,
      "LEGACY_SIGNATURE",
      "legacy UnityWeb/UnityRaw/UnityArchive container; UnityFS checks do not apply",
    )
    return report(-1, None, None, "legacy-format")
  }
  if sel.gzip {
    add(
      Error,
      "GZIP_SHELL",
      "gzip shell (1f 8b 08) around the payload; the shell is named, not unwrapped (tracked in docs/ROADMAP.md), and the signature inside a stored gzip stream is never read as a fake header — decompress the shell first",
    )
    return report(-1, None, None, "not-unityfs")
  }
  let signature_offset = sel.chosen_offset
  if signature_offset < 0 {
    add(
      Error,
      "NO_SIGNATURE",
      "no UnityFS signature in the first \{PROBE_WINDOW} bytes; the header may be replaced or the file is not a UnityFS bundle",
    )
    return report(-1, None, None, "not-unityfs")
  }
  let bundle_end = sel.bundle_end
  match sel.container_entry {
    Some(entry) =>
      add(
        Info,
        "WEBDATA_CONTAINER",
        "UnityWebData1.0 container: \{sel.container_entries} entries, embedded bundle '\{entry.path}' at offset \{entry.offset} (\{entry.size} bytes); the directory is a legitimate container header, not a fake header",
      )
    None =>
      if signature_offset > 0 {
        add(
          Warn,
          "FAKE_HEADER_PREFIX",
          "UnityFS signature found at offset \{signature_offset}; \{signature_offset} junk bytes precede it (fake header prefix)",
        )
      }
  }
  if sel.candidates_truncated {
    add(
      Warn,
      "CANDIDATE_LIMIT",
      "candidate scoring stopped at the limit (\{MAX_CANDIDATE_HEADERS} candidates / table-decompression budget) with signatures unscored; the chosen header is the best of those scored, not a proven unique header",
    )
  }
  if sel.splice_offsets.length() > 0 {
    add(
      Error,
      "SPLICE_HEADERS",
      "other plausible UnityFS headers at offsets \{sel.splice_offsets.map(fn(o) { "\{o}" }).join(", ")} outside the chosen bundle's block-data region (two-segment splice or decoy segment); refusing to read one segment as the whole file",
    )
  }
  let header = sel.header
  match header {
    None =>
      add(
        Error,
        "HEADER_PARSE",
        "header at offset \{signature_offset} could not be parsed",
      )
    Some(_) => ()
  }
  let mut blocks_info : BlocksInfo? = None
  match header {
    None => ()
    Some(h) => {
      if h.format_version < 6 || h.format_version > 9 {
        // Unknown layouts are never guessed at: extracting a v10
        // table with v9 rules would silently misread it.
        add(
          Error,
          "UNKNOWN_FORMAT_VERSION",
          "format version \{h.format_version} is outside the known 6..9 range",
        )
      }
      let actual_size = (bundle_end - signature_offset).to_int64()
      let header_length = (h.header_end - h.base).to_int64()
      if h.size <= 0 || h.size < header_length {
        // A declared size that cannot even cover the header is
        // not a stale size field; it is the half-encrypted /
        // field-replaced signature, and repair must not
        // legitimise it by patching.
        add(
          Error,
          "DECLARED_SIZE_INVALID",
          "header declares \{h.size} bytes, which does not cover its own \{header_length}-byte header; the size field was replaced or the header is half-encrypted",
        )
      } else if h.size > actual_size {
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
          Error,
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
          "flag 0x200 is set: padding before block data on engines from 2020.3.34/2021.3.2/2022.1.1, an encryption marker on older ones; this header (engine version \{h.unity_version}, format v\{h.format_version}) is read as \{if padding_flag_applies(h) { "padding" } else { "encryption marker (no shift)" }}",
        )
      }
      let known_header_bits : UInt32 = 0x3FU |
        0x40U |
        0x80U |
        0x100U |
        0x200U |
        0x400U |
        0x1000U
      if (h.flags ^ (h.flags & known_header_bits)) != 0U {
        add(
          Warn,
          "UNKNOWN_HEADER_FLAGS",
          "header flags \{h.flags} carry unknown bits \{h.flags ^ (h.flags & known_header_bits)}; reported, not interpreted",
        )
      }
      // Compression bits 0..3 are the standard methods, 4 (LZHAM)
      // and 5 (zstd) are known non-standard extensions; anything
      // above that is not a method any engine writes. Combined
      // with a declared-size mismatch it is the half-encrypted
      // header signature from field surveys: magic and versions
      // plaintext, the numeric fields replaced.
      let compression_bits = h.flags & 0x3FU
      if compression_bits > 5U {
        add(
          Error,
          "FLAGS_INVALID",
          "header flags \{h.flags} carry compression bits \{compression_bits}, outside the known 0..5 range (0..3 standard, 4..5 extensions)",
        )
        if h.size != actual_size {
          add(
            Error,
            "ENCRYPTED_HEADER",
            "illegal compression bits plus a declared-size mismatch (\{h.size} declared, \{actual_size} present) match a half-encrypted header; static parsing ends here",
          )
        }
      }
      let comp_method = h.blocks_info_compression()
      let info_start = h.blocks_info_offset
      // Int64 range math: a declared size near 2^32 must not wrap
      // Int32 and slip past the bounds check.
      let info_end64 = info_start.to_int64() + h.blocks_info_compressed_size
      match comp_method {
        Lzham | Zstd =>
          add(
            Error,
            "UNSUPPORTED_BLOCKS_INFO_COMPRESSION",
            "block table uses \{comp_method.label()} compression, a known non-standard extension this toolkit reports but does not decode (unsupported); header-only report",
          )
        Unknown(n) =>
          add(
            Error,
            "UNSUPPORTED_BLOCKS_INFO_COMPRESSION",
            "block table uses unknown compression \{n}, which this toolkit does not decode (unsupported); header-only report",
          )
        _ =>
          if info_start < 0 ||
            h.blocks_info_compressed_size < 0 ||
            info_end64 > bundle_end.to_int64() {
            add(
              Error,
              "BLOCKS_INFO_OUT_OF_BOUNDS",
              "block table range [\{info_start}, \{info_end64}) exceeds bundle end \{bundle_end}",
            )
          } else if h.blocks_info_uncompressed_size > MAX_BLOCKS_INFO_SIZE {
            // Cap is enforced before decompression, not just
            // reported: a small file must not expand without bound.
            ()
          } else if h.format_version < 6 || h.format_version > 9 {
            // Unknown layout: the version finding above is the
            // report; the table is not read with v9 rules.
            ()
          } else {
            match sel.blocks_info {
              Some(info) => blocks_info = Some(info)
              None =>
                if sel.blocks_info_attempted && sel.blocks_info_error != "" {
                  // Decompressed-but-unparsable is its own code:
                  // the bytes arrived, the layout did not parse.
                  if sel.blocks_info_parse_failed {
                    add(
                      Error,
                      "BLOCKS_INFO_PARSE",
                      "block table decompressed but could not be parsed: \{sel.blocks_info_error}; header-only report",
                    )
                  } else {
                    add(
                      Error,
                      "BLOCKS_INFO_UNREADABLE",
                      "block table could not be read: \{sel.blocks_info_error}; header-only report",
                    )
                  }
                } else {
                  // Selection did not attempt this table (budget);
                  // attempt it once here for the report.
                  let state : ScoringState = {
                    cache: [],
                    budget_used: 0,
                    truncated: false,
                  }
                  let (info, err, _, parse_failed) = attempt_blocks_info(
                    data[:],
                    h,
                    bundle_end,
                    state,
                  )
                  match info {
                    Some(parsed) => blocks_info = Some(parsed)
                    None =>
                      if parse_failed {
                        add(
                          Error,
                          "BLOCKS_INFO_PARSE",
                          "block table decompressed but could not be parsed: \{err}; header-only report",
                        )
                      } else {
                        add(
                          Error,
                          "BLOCKS_INFO_UNREADABLE",
                          "block table could not be read: \{err}; header-only report",
                        )
                      }
                  }
                }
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
            Error,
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
          Lzham | Zstd =>
            add(
              Warn,
              "UNSUPPORTED_BLOCK_COMPRESSION",
              "block \{i} uses \{b.compression().label()}, a known non-standard extension this toolkit reports but does not decode",
            )
          None =>
            if b.compressed_size != b.uncompressed_size {
              add(
                Error,
                "UNCOMPRESSED_SIZE_MISMATCH",
                "block \{i} is stored uncompressed but compressed size \{b.compressed_size} != uncompressed size \{b.uncompressed_size}",
              )
            }
          _ => ()
        }
        if (
            b.flags.reinterpret_as_uint() ^
            (b.flags.reinterpret_as_uint() & 0x7FU)
          ) !=
          0U {
          add(
            Warn,
            "UNKNOWN_BLOCK_FLAGS",
            "block \{i} flags carry unknown bits \{b.flags.reinterpret_as_uint() ^ (b.flags.reinterpret_as_uint() & 0x7FU)} (0x40 is streamed); reported, not interpreted",
          )
        }
      }
      // v9 explicit offsets: writers emit them 16-byte aligned,
      // in order, non-overlapping. Anything else misreads data.
      match header {
        Some(h) if h.format_version >= 9 => {
          let mut prev_end : Int64 = 0
          for i, b in info.blocks {
            if b.offset % 16L != 0L {
              add(
                Error,
                "BLOCK_OFFSET_UNALIGNED",
                "block \{i} v9 offset \{b.offset} is not 16-byte aligned",
              )
            }
            if i > 0 && b.offset < prev_end {
              add(
                Error,
                "BLOCK_OFFSET_OVERLAP",
                "block \{i} v9 offset \{b.offset} overlaps or precedes the previous block ending at \{prev_end}",
              )
            }
            if b.offset + b.compressed_size > prev_end {
              prev_end = b.offset + b.compressed_size
            }
          }
        }
        _ => ()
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
          } else if expected_end < bundle_end.to_int64() &&
            h.base.to_int64() +
            (expected_end - h.base.to_int64() + 15L) / 16L * 16L !=
            bundle_end.to_int64() {
            // After an end-placed table, trailing bytes mean the
            // table is not at the physical end it claims: damage,
            // not a warning. Head-placed trailing bytes warn and
            // extract/repair refuse them.
            add(
              if h.blocks_info_at_end() {
                Error
              } else {
                Warn
              },
              "TRAILING_BYTES",
              "blocks end at \{expected_end} but the bundle ends at \{bundle_end}; \{bundle_end.to_int64() - expected_end} trailing bytes beyond 16-byte tail padding",
            )
          }
        }
      }
      if info.nodes.length() == 0 {
        add(Warn, "EMPTY_DIRECTORY", "directory lists no files")
      }
      let total = info.total_uncompressed_size()
      if total > MAX_TOTAL_UNCOMPRESSED_SIZE {
        add(
          Warn,
          "TOTAL_UNCOMPRESSED_TOO_LARGE",
          "blocks expand to \{total} bytes, above the \{MAX_TOTAL_UNCOMPRESSED_SIZE}-byte (512 MiB) doctor/extract cap; doctor stops at the cap and extract refuses",
        )
      }
      // Duplicate and prefix-conflict checks run on normalised
      // paths (`./a.txt` and `a.txt` are the same target) with
      // sort-based grouping: a 100k-node directory verifies in
      // about a second (debug build, measured), not O(n^2)
      // list scans.
      let keys : Array[String] = []
      for node in info.nodes {
        keys.push(normalized_node_path(node.path))
      }
      let dup_flags = duplicate_path_flags(keys)
      let sorted_keys = keys.copy()
      sorted_keys.sort()
      for i, node in info.nodes {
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
        } else if !is_safe_node_path(node.path) {
          // Same rule as extract: drive letters, backslashes,
          // colons, empty/`.`/`..` segments are unsafe; `.../x`
          // and `a..b` are ordinary names.
          add(
            Warn,
            "UNSAFE_NODE_PATH",
            "node path '\{node.path}' is unsafe to write under an output directory (traversal, absolute, drive, backslash or empty/dot segment); extract skips it",
          )
        }
        if (node.flags ^ (node.flags & NODE_FLAG_SERIALIZED)) != 0U {
          add(
            Warn,
            "UNKNOWN_NODE_FLAGS",
            "node '\{node.path}' flags \{node.flags} carry unknown bits \{node.flags ^ (node.flags & NODE_FLAG_SERIALIZED)} (0x04 is serialized); reported, not interpreted",
          )
        }
        if dup_flags[i] {
          add(
            Warn,
            "DUPLICATE_NODE",
            "node path '\{node.path}' appears more than once (normalised '\{keys[i]}')",
          )
        }
        // File/directory prefix conflict: an ancestor of this
        // node is itself a node, so both cannot be written.
        let segments = keys[i].split("/").collect()
        let mut ancestor = ""
        for s in 0..<(segments.length() - 1) {
          ancestor = if s == 0 {
            segments[s].to_owned()
          } else {
            ancestor + "/" + segments[s].to_owned()
          }
          if sorted_contains(sorted_keys, ancestor) {
            add(
              Warn,
              "NODE_PATH_PREFIX_CONFLICT",
              "node '\{node.path}' sits under node '\{ancestor}', which is also a file; both cannot be written",
            )
            break
          }
        }
      }
    }
  }
  let mut has_error = false
  let mut has_warn = false
  let mut has_trailing = false
  for f in findings {
    match f.severity {
      Error => has_error = true
      Warn => has_warn = true
      _ => ()
    }
    if f.code == "TRAILING_BYTES" {
      has_trailing = true
    }
  }
  // `repairable-fake-header` is only claimed when repair can
  // actually do it: a prefix to strip, no errors, and no trailing
  // bytes repair would refuse to legitimise. Garbage around a
  // bundle is `ok-with-warnings` with extract/repair refusing,
  // never a repairable claim repair then contradicts.
  let verdict = if has_error {
    "damaged"
  } else if signature_offset > 0 && sel.container_entry is None && !has_trailing {
    "repairable-fake-header"
  } else if has_warn {
    "ok-with-warnings"
  } else {
    add(Pass, "STRUCTURE_OK", "header, block table and directory checks passed")
    "ok"
  }
  report(signature_offset, header, blocks_info, verdict)
}

///|
/// Binary search in a `sort()`-ordered string array (MoonBit's
/// string order is length-first; any consistent total order
/// works for exact-membership search).
fn sorted_contains(sorted : Array[String], key : String) -> Bool {
  let mut lo = 0
  let mut hi = sorted.length() - 1
  while lo <= hi {
    let mid = (lo + hi) / 2
    if sorted[mid] == key {
      return true
    } else if sorted[mid] < key {
      lo = mid + 1
    } else {
      hi = mid - 1
    }
  }
  false
}

///|
/// Summarise a report's error findings for a refusal message:
/// up to three distinct-code findings as `CODE: message`,
/// joined, with a count of any remainder. Naming only the
/// first error would hide the actual blocker when an earlier
/// finding precedes it (illegal compression bits are reported
/// before the unknown block-table method they encode, and the
/// refusal must name that method as unsupported).
fn summarize_error_findings(findings : Array[Finding]) -> String {
  let parts : Array[String] = []
  let shown : Array[String] = []
  for f in findings {
    if f.severity == Error && !shown.contains(f.code) && parts.length() < 3 {
      shown.push(f.code)
      parts.push("\{f.code}: \{f.message}")
    }
  }
  let mut rest = 0
  for f in findings {
    if f.severity == Error && !shown.contains(f.code) {
      rest += 1
    }
  }
  let mut text = parts.join("; ")
  if rest > 0 {
    text = text + "; and \{rest} more error finding(s)"
  }
  text
}
