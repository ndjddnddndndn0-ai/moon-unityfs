///|
/// One-line summary of a single file for batch surveys: enough to
/// build version/compression/placement histograms over thousands
/// of bundles without touching asset data.
#derive(Debug)
pub struct ScanSummary {
  size : Int32
  verdict : String
  signature_offset : Int32
  /// Block-table compression label, or "unknown" when no header
  /// parsed.
  compression : String
  /// "head", "tail", or "unknown".
  block_info : String
  /// Distinct stable error codes of warning/error findings
  /// (see `codes.mbt`); empty for a healthy bundle.
  error_codes : Array[String]
  /// Distinct data-block methods this toolkit reports but does
  /// not decode (`zstd`, `lzham`, `unknown(37)`), named even
  /// when the block table itself uses a plain method — the
  /// `compression` field above describes the table only.
  unsupported_compression : Array[String]
}

///|
/// Summarize one bundle in memory at `diagnose` level: header and
/// block table only, no block decompression, no asset data. This
/// is the per-file step `scan` runs over a directory; at a few
/// milliseconds per bundle it surveys 10,000 files in seconds.
pub fn scan_summary(data : Bytes) -> ScanSummary {
  let report = diagnose(data)
  let (compression, block_info) = match report.header {
    None => ("unknown", "unknown")
    Some(h) =>
      (
        h.blocks_info_compression().label(),
        if h.blocks_info_at_end() {
          "tail"
        } else {
          "head"
        },
      )
  }
  let unsupported_compression : Array[String] = []
  match report.blocks_info {
    Some(info) =>
      for block in info.blocks {
        match block.compression() {
          Lzham | Zstd | Unknown(_) => {
            let label = block.compression().label()
            if !unsupported_compression.contains(label) {
              unsupported_compression.push(label)
            }
          }
          _ => ()
        }
      }
    None => ()
  }
  {
    size: report.file_size,
    verdict: report.verdict,
    signature_offset: report.signature_offset,
    compression,
    block_info,
    error_codes: report.error_codes(),
    unsupported_compression,
  }
}

///|
/// Render the summary as one JSON object (a JSONL line when the
/// caller adds the newline), tagged with the file's path.
pub fn ScanSummary::to_json_line(self : ScanSummary, path : String) -> String {
  let buf = StringBuilder()
  buf.write_string(
    "{\"path\": \"\{json_escape(path)}\", \"size\": \{self.size}, \"verdict\": \"\{json_escape(self.verdict)}\", \"signature_offset\": \{self.signature_offset}, \"compression\": \"\{json_escape(self.compression)}\", \"block_info\": \"\{json_escape(self.block_info)}\", \"error_codes\": [",
  )
  for i, code in self.error_codes {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\"\{json_escape(code)}\"")
  }
  buf.write_string("], \"unsupported_compression\": [")
  for i, name in self.unsupported_compression {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\"\{json_escape(name)}\"")
  }
  buf.write_string("]}")
  buf.to_string()
}

///|
/// Render the summary as one plain-text line for terminal use.
pub fn ScanSummary::to_text_line(self : ScanSummary, path : String) -> String {
  let buf = StringBuilder()
  buf.write_string(
    "\{path}\t\{self.size}\t\{self.verdict}\tsig=\{self.signature_offset}\t\{self.compression}\t\{self.block_info}",
  )
  if self.unsupported_compression.length() > 0 {
    buf.write_string("\tunsupported=\{self.unsupported_compression.join(",")}")
  }
  if self.error_codes.length() > 0 {
    buf.write_string("\tcodes=\{self.error_codes.join(",")}")
  }
  buf.to_string()
}
