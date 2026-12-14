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
  {
    size: report.file_size,
    verdict: report.verdict,
    signature_offset: report.signature_offset,
    compression,
    block_info,
  }
}

///|
/// Render the summary as one JSON object (a JSONL line when the
/// caller adds the newline), tagged with the file's path.
pub fn ScanSummary::to_json_line(self : ScanSummary, path : String) -> String {
  "{\"path\": \"\{json_escape(path)}\", \"size\": \{self.size}, \"verdict\": \"\{json_escape(self.verdict)}\", \"signature_offset\": \{self.signature_offset}, \"compression\": \"\{json_escape(self.compression)}\", \"block_info\": \"\{json_escape(self.block_info)}\"}"
}

///|
/// Render the summary as one plain-text line for terminal use.
pub fn ScanSummary::to_text_line(self : ScanSummary, path : String) -> String {
  "\{path}\t\{self.size}\t\{self.verdict}\tsig=\{self.signature_offset}\t\{self.compression}\t\{self.block_info}"
}
