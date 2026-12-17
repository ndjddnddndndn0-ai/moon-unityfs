///|
/// Outcome of a repair attempt: the repaired bytes, what was done,
/// and the verdict of re-diagnosing the repaired bundle.
#derive(Debug)
pub struct RepairResult {
  data : Bytes
  actions : Array[String]
  verdict : String
  /// Findings from re-diagnosing the repaired bundle, so a
  /// non-ok verdict always names what remains (e.g. a zstd
  /// data block) instead of leaving callers to guess.
  findings : Array[Finding]
}

///|
fn write_i64_be(arr : Array[Byte], offset : Int32, value : Int64) -> Unit {
  for i in 0..<8 {
    arr[offset + i] = ((value >> (56 - i * 8)) & 0xFFL).to_int().to_byte()
  }
}

///|
/// Repair the two header defects that are safe to fix mechanically:
///
/// 1. A fake-header prefix: junk bytes before the real `UnityFS`
///    signature are stripped. The real header is the one candidate
///    scoring chooses (the same selection `diagnose`/`probe` use),
///    so a decoy signature in the prefix is stripped with it.
/// 2. A stale declared size: the header `size` field is patched to
///    the actual bundle length, but only when the block layout
///    ends exactly at the physical end (modulo 16-byte tail
///    padding) and the declared size at least covers the header.
///
/// Anything else — a splice (another plausible header outside the
/// chosen bundle's data region; signatures inside the data region
/// are nested payloads and do not block repair), trailing bytes,
/// a non-positive or sub-header declared size, a legacy or gzip
/// shell, a UnityWebData directory — is reported, not guessed at.
/// The repaired bytes are re-diagnosed and the verdict is returned
/// so callers can see what remains.
pub fn repair(data : Bytes) -> Result[RepairResult, String] {
  let sel = select_bundle(data)
  if sel.container_entry is Some(_) ||
    sel.no_embedded_bundle ||
    sel.webdata_error != "" {
    return Err(
      "UnityWebData1.0 container: the directory before the embedded bundle is legitimate, not a fake header; stripping it would destroy the container, so there is nothing to repair here",
    )
  }
  if sel.legacy {
    return Err(
      "legacy UnityWeb/UnityRaw/UnityArchive container: repair does not convert legacy formats",
    )
  }
  if sel.gzip {
    return Err(
      "gzip shell: unwrapping is tracked, not implemented; decompress the shell first, then repair the bundle inside",
    )
  }
  if sel.splice_offsets.length() > 0 {
    return Err(
      "multiple plausible UnityFS headers (splice or decoy) at offsets \{sel.splice_offsets.map(fn(o) { "\{o}" }).join(", ")}; refusing to guess which segment is the bundle — see probe output",
    )
  }
  let offset = sel.chosen_offset
  if offset < 0 {
    return Err(
      "no UnityFS signature found; the header may be replaced or encrypted, which this tool does not guess at",
    )
  }
  if sel.candidates_truncated && sel.chosen_score < 6 {
    return Err(
      "candidate scoring hit its limit (\{MAX_CANDIDATE_HEADERS} candidates / table-decompression budget) before proving a unique header; refusing to repair from a partial scan — see probe output",
    )
  }
  let header = match sel.header {
    Some(h) => h
    None =>
      return Err(
        "header at offset \{offset} could not be parsed; header repair cannot fix this",
      )
  }
  if header.size <= 0 ||
    header.size < (header.header_end - header.base).to_int64() {
    return Err(
      "declared size \{header.size} does not cover the header itself; refusing to legitimise a replaced size field by patching it",
    )
  }
  let actions : Array[String] = []
  let stripped : Bytes = if offset > 0 {
    actions.push("stripped \{offset} fake-header prefix bytes")
    let buf = Buffer()
    buf.write_bytesview(data[offset:])
    buf.to_bytes()
  } else {
    data
  }
  let stripped_header = match
    (Ok(parse_header(stripped[:], 0, stripped.length())) catch { e => Err(e) }) {
    Ok(h) => h
    Err(e) =>
      return Err("header still unparsable after stripping: \{e.message()}")
  }
  // Size patching is only safe when the block layout ends
  // exactly at the physical end (modulo 16-byte tail padding):
  // otherwise patching would legitimise truncation, trailing
  // garbage, or a splice. Diagnose findings are the evidence.
  let before = diagnose(stripped)
  for f in before.findings {
    if f.code == "TRAILING_BYTES" || f.code == "DATA_TRUNCATED" {
      return Err(
        "declared size disagrees with the block layout (\{f.code}); refusing to patch the size field over possible truncation or trailing data",
      )
    }
    if f.severity == Error &&
      f.code != "FAKE_HEADER_PREFIX" &&
      f.code != "TRUNCATED_FILE" {
      // Name up to three distinct-code errors: the first alone
      // can hide the blocker (illegal compression bits precede
      // the unknown block-table method they encode, which the
      // refusal must name as unsupported).
      return Err(
        "bundle has structural errors (\{summarize_error_findings(before.findings)}); header repair cannot fix this",
      )
    }
  }
  let mut out = stripped
  if stripped_header.size != stripped.length().to_int64() {
    let arr : Array[Byte] = []
    for b in stripped {
      arr.push(b)
    }
    write_i64_be(
      arr,
      stripped_header.size_field_offset,
      stripped.length().to_int64(),
    )
    actions.push(
      "patched declared size \{stripped_header.size} -> \{stripped.length()}",
    )
    out = Bytes::from_array(arr)
  }
  if actions.length() == 0 {
    actions.push("no header repair needed")
  }
  let after = diagnose(out)
  Ok({ data: out, actions, verdict: after.verdict, findings: after.findings, })
}
