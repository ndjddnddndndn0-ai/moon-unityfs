///|
/// Stable error codes for batch tooling.
///
/// Every diagnostic finding carries two codes: `code`, the legacy
/// descriptive name kept for compatibility, and `error_code`, the
/// stable machine-readable code batch tooling should branch on.
/// Error and warning findings use the `E_` prefix, informational
/// findings `I_`, and the all-clear finding `OK_`. Once published,
/// a stable code never changes meaning; new findings get new codes
/// appended here, never a recycled one.
///
/// The registry below is the single source of truth: `diagnose`
/// resolves every finding through it, and the mutation harness
/// asserts no emitted finding ever resolves to `E_UNKNOWN`.
fn finding_code_registry() -> Array[(String, String)] {
  [
    ("STRUCTURE_OK", "OK_STRUCTURE"),
    ("WEBDATA_CONTAINER", "I_WEBDATA_CONTAINER"),
    ("LEGACY_SIGNATURE", "I_LEGACY_FORMAT"),
    ("ENCRYPTION_FLAG", "I_ENCRYPTION_FLAG"),
    ("PADDING_OR_ENCRYPTION_FLAG", "I_PADDING_OR_ENCRYPTION_FLAG"),
    ("NO_SIGNATURE", "E_MAGIC"),
    ("FAKE_HEADER_PREFIX", "E_FAKE_HEADER"),
    ("HEADER_PARSE", "E_HEADER_PARSE"),
    ("UNKNOWN_FORMAT_VERSION", "E_FORMAT_VERSION"),
    ("TRUNCATED_FILE", "E_TRUNCATED"),
    ("SIZE_MISMATCH", "E_FILESIZE_MISMATCH"),
    ("BAD_BLOCKS_INFO_SIZE", "E_BLOCKS_INFO_SIZE"),
    ("LARGE_BLOCKS_INFO", "E_BLOCKS_INFO_TOO_LARGE"),
    ("FLAGS_INVALID", "E_FLAGS_INVALID"),
    ("ENCRYPTED_HEADER", "E_ENCRYPTED_HEADER"),
    ("BLOCKS_INFO_OUT_OF_BOUNDS", "E_BLOCKS_INFO_OOB"),
    ("BLOCKS_INFO_UNREADABLE", "E_BLOCKS_INFO_UNREADABLE"),
    ("BLOCKS_INFO_PARSE", "E_BLOCKS_INFO_PARSE"),
    ("EMPTY_BLOCKS", "E_NO_BLOCKS"),
    ("LARGE_BLOCK", "E_BLOCK_TOO_LARGE"),
    ("EMPTY_BLOCK_DATA", "E_BLOCK_EMPTY"),
    ("BLOCK_OFFSET_NEGATIVE", "E_BLOCK_OFFSET"),
    ("UNKNOWN_BLOCK_COMPRESSION", "E_BLOCK_COMPRESSION"),
    ("DATA_TRUNCATED", "E_BLOCK_SUM"),
    ("EMPTY_DIRECTORY", "E_NO_NODES"),
    ("NODE_OUT_OF_RANGE", "E_NODE_OOB"),
    ("EMPTY_NODE_PATH", "E_NODE_PATH_EMPTY"),
    ("UNSAFE_NODE_PATH", "E_NODE_PATH_UNSAFE"),
    ("DUPLICATE_NODE", "E_NODE_DUPLICATE"),
    ("WEBDATA_PARSE", "E_WEBDATA_PARSE"),
    ("NO_EMBEDDED_BUNDLE", "E_NO_EMBEDDED_BUNDLE"),
    ("UNKNOWN_HEADER_FLAGS", "E_HEADER_FLAGS_UNKNOWN"),
    ("UNSUPPORTED_BLOCK_COMPRESSION", "E_BLOCK_COMPRESSION_UNSUPPORTED"),
    ("UNCOMPRESSED_SIZE_MISMATCH", "E_BLOCK_SIZE_MISMATCH"),
    ("UNKNOWN_BLOCK_FLAGS", "E_BLOCK_FLAGS_UNKNOWN"),
    ("BLOCK_OFFSET_UNALIGNED", "E_BLOCK_OFFSET_UNALIGNED"),
    ("BLOCK_OFFSET_OVERLAP", "E_BLOCK_OFFSET_OVERLAP"),
    ("TRAILING_BYTES", "E_TRAILING_BYTES"),
    ("GZIP_SHELL", "E_GZIP_SHELL"),
    ("SPLICE_HEADERS", "E_SPLICE"),
    ("CANDIDATE_LIMIT", "E_CANDIDATE_LIMIT"),
    ("DECLARED_SIZE_INVALID", "E_DECLARED_SIZE"),
    (
      "UNSUPPORTED_BLOCKS_INFO_COMPRESSION", "E_BLOCKS_INFO_COMPRESSION_UNSUPPORTED",
    ),
    ("UNKNOWN_NODE_FLAGS", "E_NODE_FLAGS_UNKNOWN"),
    ("NODE_PATH_PREFIX_CONFLICT", "E_NODE_PATH_CONFLICT"),
    ("TOTAL_UNCOMPRESSED_TOO_LARGE", "E_TOTAL_SIZE_CAP"),
  ]
}

///|
/// Resolve a legacy finding code to its stable error code.
/// Unregistered codes resolve to `E_UNKNOWN` instead of raising,
/// so a future finding can never crash batch tooling; the test
/// suite and mutation harness treat `E_UNKNOWN` as a bug.
pub fn stable_error_code(code : String) -> String {
  for (legacy, stable) in finding_code_registry() {
    if legacy == code {
      return stable
    }
  }
  "E_UNKNOWN"
}

///|
/// Every registered (legacy code, stable error code) pair, in
/// registry order. Tooling can enumerate the full vocabulary —
/// for example to build a histogram schema before scanning.
pub fn all_finding_codes() -> Array[(String, String)] {
  finding_code_registry()
}

///|
/// Distinct stable codes of the report's warning and error
/// findings, in first-seen order: the branch keys for batch
/// tooling. Informational and pass findings are excluded, so a
/// healthy bundle yields an empty array.
pub fn Report::error_codes(self : Report) -> Array[String] {
  let codes : Array[String] = []
  for f in self.findings {
    if (f.severity == Warn || f.severity == Error) &&
      !codes.contains(f.error_code) {
      codes.push(f.error_code)
    }
  }
  codes
}
