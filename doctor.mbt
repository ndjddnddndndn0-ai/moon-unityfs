///|
/// Health of one data block after a decompression attempt.
#derive(Debug)
pub struct BlockHealth {
  index : Int32
  /// Absolute offset of the compressed block in the file.
  offset : Int32
  compressed_size : Int64
  uncompressed_size : Int64
  /// Compression label from the block's own flag bits; zero
  /// bits mean stored uncompressed.
  compression : String
  /// "ok", "failed", or "unsupported" (a method this toolkit
  /// reports but does not decode, e.g. LZHAM — a tooling limit,
  /// not bundle damage).
  status : String
  detail : String
}

///|
/// Per-block decompression health for a whole bundle, plus the
/// failure-pattern verdict from docs/field-notes.md: where blocks
/// fail says more than that they fail.
#derive(Debug)
pub struct DoctorReport {
  file_size : Int32
  verdict : String
  blocks : Array[BlockHealth]
  ok_count : Int32
  failed_count : Int32
  unsupported_count : Int32
  /// "none" (no failures), "first-only" (first-block encryption
  /// suspect), "last-only" (truncation), "all" (whole-file
  /// encryption or wrong compression), "scattered" (per-block
  /// flags or individual bad blocks), or "unknown" (header or
  /// block table unreadable, so no block could be checked).
  pattern : String
  /// Plain-language reading of the pattern and the next step.
  interpretation : String
}

///|
/// Classify the failure pattern from per-block statuses.
/// Unsupported blocks never count as failures. A single failed
/// block in a one-block bundle is "all", not first/last-only:
/// with one block there is no distribution to read.
fn classify_pattern(blocks : Array[BlockHealth]) -> String {
  let total = blocks.length()
  let mut unsupported = 0
  for b in blocks {
    if b.status == "unsupported" {
      unsupported += 1
    }
  }
  let failed : Array[Int32] = []
  for b in blocks {
    if b.status == "failed" {
      failed.push(b.index)
    }
  }
  if failed.length() == 0 && unsupported > 0 {
    "unsupported"
  } else if failed.length() == 0 {
    "none"
  } else if failed.length() == total {
    "all"
  } else if failed.length() == 1 && failed[0] == 0 {
    "first-only"
  } else if failed.length() == 1 && failed[0] == total - 1 {
    "last-only"
  } else {
    "scattered"
  }
}

///|
fn pattern_interpretation(pattern : String) -> String {
  match pattern {
    "none" => "every checked block decompresses; container data is healthy"
    "unsupported" =>
      "no block failed, but some use a compression method this " +
      "toolkit reports without decoding; those blocks are unverified"
    "first-only" =>
      "only the first block fails: first-block encryption suspect, " +
      "or the data-stream start is miscomputed"
    "last-only" =>
      "only the last block fails: truncation suspect — re-download " +
      "before suspecting encryption"
    "all" =>
      "every block fails: whole-file encryption, or the compression " +
      "method is being read wrong"
    "scattered" =>
      "failures are scattered: per-block compression flags or " +
      "individual bad blocks"
    _ => "header or block table unreadable; no block could be checked"
  }
}

///|
/// Check one block at `offset`. Range errors are failures (the
/// bytes are not there); unsupported methods are reported, never
/// counted as damage.
fn check_block(
  view : BytesView,
  _header : Header,
  index : Int32,
  block : Block,
  offset : Int32,
) -> BlockHealth {
  let comp_method = block.compression()
  if block.compressed_size < 0 ||
    block.compressed_size > view.length().to_int64() ||
    block.uncompressed_size < 0 ||
    block.uncompressed_size > MAX_BLOCK_SIZE {
    return {
      index,
      offset,
      compressed_size: block.compressed_size,
      uncompressed_size: block.uncompressed_size,
      compression: comp_method.label(),
      status: "failed",
      detail: "block sizes (compressed \{block.compressed_size}, uncompressed \{block.uncompressed_size}) are outside plausible bounds",
    }
  }
  let comp_size = block.compressed_size.to_int()
  let base : BlockHealth = {
    index,
    offset,
    compressed_size: block.compressed_size,
    uncompressed_size: block.uncompressed_size,
    compression: comp_method.label(),
    status: "failed",
    detail: "",
  }
  if offset < 0 ||
    comp_size < 0 ||
    offset > view.length() ||
    comp_size > view.length() - offset {
    return {
      ..base,
      detail: "block range [\{offset}, \{offset + comp_size}) exceeds " +
      "file size \{view.length()}",
    }
  }
  let raw = view[offset:offset + comp_size]
  match comp_method {
    None =>
      if block.compressed_size == block.uncompressed_size {
        { ..base, status: "ok", detail: "stored uncompressed", }
      } else {
        {
          ..base,
          detail: "uncompressed block holds \{comp_size} bytes, " +
          "declares \{block.uncompressed_size}",
        }
      }
    Lz4 | Lz4hc | Lzma =>
      match
        decompress_payload(comp_method, raw, block.uncompressed_size.to_int()) {
        Ok(_) =>
          {
            ..base,
            status: "ok",
            detail: "\{comp_method.label()} decompresses cleanly",
          }
        Err(msg) => { ..base, detail: msg, }
      }
    _ =>
      {
        ..base,
        status: "unsupported",
        detail: "\{comp_method.label()} blocks are reported, not decoded",
      }
  }
}

///|
/// Decompress every data block and classify the failure pattern.
/// The header and block table come from `diagnose`, so fake-header
/// bundles are checked at their real offsets; when either is
/// unreadable the pattern is "unknown" and no block is guessed at.
pub fn doctor(data : Bytes) -> DoctorReport {
  let report = diagnose(data)
  fn empty_report(
    pattern : String,
    interpretation : String,
    unsupported : Int32,
  ) -> DoctorReport {
    {
      file_size: data.length(),
      verdict: report.verdict,
      blocks: [],
      ok_count: 0,
      failed_count: 0,
      unsupported_count: unsupported,
      pattern,
      interpretation,
    }
  }
  let header = match report.header {
    Some(h) => h
    None => {
      // A gzip shell is named here as in inspect
      // (`E_GZIP_SHELL`), not folded into a generic
      // not-unityfs: the next step differs (decompress the
      // shell first).
      let mut gzip = false
      for f in report.findings {
        if f.code == "GZIP_SHELL" {
          gzip = true
        }
      }
      return empty_report(
        "unknown",
        if gzip {
          "gzip shell (E_GZIP_SHELL): the payload is wrapped in gzip, " +
          "which this toolkit names but does not unwrap; decompress " +
          "the shell first — no block could be checked"
        } else {
          match report.verdict {
            "legacy-format" =>
              "legacy container; UnityFS block checks do not apply"
            "not-unityfs" =>
              "not a UnityFS bundle (see inspect findings); no block could be checked"
            _ => pattern_interpretation("unknown")
          }
        },
        0,
      )
    }
  }
  let info = match report.blocks_info {
    Some(i) => i
    None => {
      // A block table in a method this toolkit does not decode
      // is `unsupported` and named, not a generic unknown.
      let comp_method = header.blocks_info_compression()
      match comp_method {
        Lzham | Zstd | Unknown(_) => {
          let name = match comp_method {
            Unknown(n) => "unknown compression \{n}"
            _ => comp_method.label()
          }
          return empty_report(
            "unsupported",
            "block table uses \{name} compression, which this toolkit reports without decoding; no block could be checked",
            1,
          )
        }
        _ =>
          return empty_report("unknown", pattern_interpretation("unknown"), 0)
      }
    }
  }
  let view = data[:]
  let data_start = data_start_of(header)
  let blocks : Array[BlockHealth] = []
  let mut expanded : Int64 = 0
  let mut cap_hit = false
  for index, block in info.blocks {
    let pos = block_file_offset(data_start, block, view.length())
    if !cap_hit &&
      block.uncompressed_size > 0 &&
      expanded + block.uncompressed_size > MAX_TOTAL_UNCOMPRESSED_SIZE {
      cap_hit = true
    }
    if cap_hit {
      // Total-expansion cap: report the remaining blocks as not
      // decompressed instead of expanding without bound.
      blocks.push({
        index,
        offset: pos,
        compressed_size: block.compressed_size,
        uncompressed_size: block.uncompressed_size,
        compression: block.compression().label(),
        status: "failed",
        detail: "not decompressed: total expansion would exceed the \{MAX_TOTAL_UNCOMPRESSED_SIZE}-byte (512 MiB) doctor cap",
      })
    } else {
      if block.uncompressed_size > 0 {
        expanded += block.uncompressed_size
      }
      blocks.push(check_block(view, header, index, block, pos))
    }
  }
  let mut ok_count = 0
  let mut failed_count = 0
  let mut unsupported_count = 0
  for b in blocks {
    match b.status {
      "ok" => ok_count += 1
      "failed" => failed_count += 1
      _ => unsupported_count += 1
    }
  }
  let pattern = if blocks.length() == 0 {
    "unknown"
  } else {
    classify_pattern(blocks)
  }
  let mut interpretation = if blocks.length() == 0 {
    "block table lists no data blocks; nothing to check"
  } else {
    pattern_interpretation(pattern)
  }
  if cap_hit {
    interpretation = interpretation +
      "; expansion stopped at the 512 MiB doctor cap"
  }
  if report.verdict != "ok" && pattern == "none" {
    // Healthy blocks do not override structural findings.
    interpretation = interpretation +
      "; structural verdict is \{report.verdict} — see inspect findings"
  }
  {
    file_size: data.length(),
    verdict: report.verdict,
    blocks,
    ok_count,
    failed_count,
    unsupported_count,
    pattern,
    interpretation,
  }
}

///|
/// Render the doctor report as JSON for tooling.
pub fn DoctorReport::to_json(self : DoctorReport) -> String {
  let buf = StringBuilder()
  buf.write_string("{\n")
  buf.write_string("  \"file_size\": \{self.file_size},\n")
  buf.write_string("  \"verdict\": \"\{json_escape(self.verdict)}\",\n")
  buf.write_string("  \"pattern\": \"\{json_escape(self.pattern)}\",\n")
  buf.write_string(
    "  \"interpretation\": \"\{json_escape(self.interpretation)}\",\n",
  )
  buf.write_string(
    "  \"ok\": \{self.ok_count}, \"failed\": \{self.failed_count}, " +
    "\"unsupported\": \{self.unsupported_count},\n",
  )
  buf.write_string("  \"blocks\": [")
  for i, b in self.blocks {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string(
      "{\"index\": \{b.index}, \"offset\": \{b.offset}, " +
      "\"compressed_size\": \{b.compressed_size}, " +
      "\"uncompressed_size\": \{b.uncompressed_size}, " +
      "\"compression\": \"\{json_escape(b.compression)}\", " +
      "\"status\": \"\{json_escape(b.status)}\", " +
      "\"detail\": \"\{json_escape(b.detail)}\"}",
    )
  }
  buf.write_string("]\n")
  buf.write_string("}\n")
  buf.to_string()
}

///|
/// Render the doctor report as plain text for terminal use.
pub fn DoctorReport::to_text(self : DoctorReport) -> String {
  let buf = StringBuilder()
  buf.write_string("verdict: \{self.verdict}\n")
  buf.write_string("pattern: \{self.pattern} — \{self.interpretation}\n")
  buf.write_string(
    "blocks: \{self.blocks.length()} " +
    "(ok \{self.ok_count}, failed \{self.failed_count}, " +
    "unsupported \{self.unsupported_count})\n",
  )
  for b in self.blocks {
    buf.write_string(
      "  block \{b.index} @\{b.offset} \{b.compression} " +
      "\{b.compressed_size} -> \{b.uncompressed_size} bytes: " +
      "\{b.status} (\{b.detail})\n",
    )
  }
  buf.to_string()
}
