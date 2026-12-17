///|
fn json_escape(s : String) -> String {
  let buf = StringBuilder()
  for ch in s {
    match ch {
      '"' => buf.write_string("\\\"")
      '\\' => buf.write_string("\\\\")
      '\n' => buf.write_string("\\n")
      '\r' => buf.write_string("\\r")
      '\t' => buf.write_string("\\t")
      c if c.to_int() < 0x20 => {
        let hex : Array[Char] = [
          '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e',
          'f',
        ]
        let v = c.to_int()
        buf.write_string("\\u00")
        buf.write_char(hex[v >> 4])
        buf.write_char(hex[v & 0xF])
      }
      c => buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn hex_bytes(data : Bytes) -> String {
  let hex : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let buf = StringBuilder()
  for b in data {
    let v = b.to_int()
    buf.write_char(hex[v >> 4])
    buf.write_char(hex[v & 0xF])
  }
  buf.to_string()
}

///|
/// Render the report as JSON for tooling and CI checks.
pub fn Report::to_json(self : Report) -> String {
  let buf = StringBuilder()
  buf.write_string("{\n")
  buf.write_string("  \"file_size\": \{self.file_size},\n")
  buf.write_string("  \"signature_offset\": \{self.signature_offset},\n")
  buf.write_string("  \"verdict\": \"\{json_escape(self.verdict)}\",\n")
  match self.header {
    None => buf.write_string("  \"header\": null,\n")
    Some(h) => {
      buf.write_string("  \"header\": {\n")
      buf.write_string("    \"format_version\": \{h.format_version},\n")
      buf.write_string(
        "    \"player_version\": \"\{json_escape(h.player_version)}\",\n",
      )
      buf.write_string(
        "    \"unity_version\": \"\{json_escape(h.unity_version)}\",\n",
      )
      buf.write_string("    \"size\": \{h.size},\n")
      buf.write_string(
        "    \"blocks_info_compressed_size\": \{h.blocks_info_compressed_size},\n",
      )
      buf.write_string(
        "    \"blocks_info_uncompressed_size\": \{h.blocks_info_uncompressed_size},\n",
      )
      buf.write_string("    \"flags\": \{h.flags},\n")
      buf.write_string(
        "    \"blocks_info_compression\": \"\{h.blocks_info_compression().label()}\",\n",
      )
      buf.write_string("    \"blocks_info_offset\": \{h.blocks_info_offset}\n")
      buf.write_string("  },\n")
    }
  }
  match self.blocks_info {
    None => buf.write_string("  \"blocks_info\": null,\n")
    Some(info) => {
      buf.write_string("  \"blocks_info\": {\n")
      buf.write_string("    \"hash\": \"\{hex_bytes(info.hash)}\",\n")
      buf.write_string("    \"blocks\": [")
      for i, b in info.blocks {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(
          "{\"uncompressed_size\": \{b.uncompressed_size}, \"compressed_size\": \{b.compressed_size}, \"offset\": \{b.offset}, \"flags\": \{b.flags}, \"compression\": \"\{b.compression().label()}\"}",
        )
      }
      buf.write_string("],\n")
      buf.write_string("    \"nodes\": [")
      for i, node in info.nodes {
        if i > 0 {
          buf.write_string(", ")
        }
        buf.write_string(
          "{\"path\": \"\{json_escape(node.path)}\", \"offset\": \{node.offset}, \"size\": \{node.size}, \"flags\": \{node.flags}, \"serialized\": \{node.is_serialized()}}",
        )
      }
      buf.write_string("]\n")
      buf.write_string("  },\n")
    }
  }
  buf.write_string("  \"findings\": [")
  for i, f in self.findings {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string(
      "{\"severity\": \"\{f.severity.label()}\", \"code\": \"\{json_escape(f.code)}\", \"error_code\": \"\{json_escape(f.error_code)}\", \"message\": \"\{json_escape(f.message)}\"}",
    )
  }
  buf.write_string("]\n")
  buf.write_string("}\n")
  buf.to_string()
}

///|
/// Render the report as plain text for terminal use.
pub fn Report::to_text(self : Report) -> String {
  let buf = StringBuilder()
  buf.write_string("verdict: \{self.verdict}\n")
  buf.write_string("file size: \{self.file_size} bytes\n")
  buf.write_string("signature offset: \{self.signature_offset}\n")
  match self.header {
    None => buf.write_string("header: <unparsed>\n")
    Some(h) => {
      buf.write_string(
        "header: format v\{h.format_version}, player \{h.player_version}, unity \{h.unity_version}\n",
      )
      buf.write_string(
        "declared size: \{h.size}, block table: \{h.blocks_info_compressed_size} -> \{h.blocks_info_uncompressed_size} bytes (\{h.blocks_info_compression().label()}) at offset \{h.blocks_info_offset}\n",
      )
    }
  }
  match self.blocks_info {
    None => buf.write_string("blocks: <unparsed>\n")
    Some(info) => {
      buf.write_string(
        "blocks: \{info.blocks.length()} block(s), \{info.total_compressed_size()} -> \{info.total_uncompressed_size()} bytes\n",
      )
      buf.write_string("nodes: \{info.nodes.length()} file(s)\n")
      for node in info.nodes {
        buf.write_string(
          "  \{node.path}  offset=\{node.offset} size=\{node.size}\{if node.is_serialized() { " [serialized]" } else { "" }}\n",
        )
      }
    }
  }
  buf.write_string("findings:\n")
  for f in self.findings {
    buf.write_string(
      "  [\{f.severity.label()}] \{f.error_code} (\{f.code}): \{f.message}\n",
    )
  }
  buf.to_string()
}
