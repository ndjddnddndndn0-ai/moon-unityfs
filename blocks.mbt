///|
/// One data block: sizes, compression and placement. Blocks
/// decompress one by one and concatenate into the stream the
/// directory offsets refer to.
#derive(Debug)
pub struct Block {
  uncompressed_size : Int64
  compressed_size : Int64
  flags : Int32
  /// Offset of the compressed data relative to the data-stream
  /// start. Format version 9 stores this explicitly per block
  /// (blocks are 16-byte aligned, so padding can sit between
  /// them); earlier versions pack blocks contiguously, so the
  /// offset is the cumulative compressed size of prior blocks.
  offset : Int64
}

///|
pub fn Block::compression(self : Block) -> Compression {
  Compression::from_bits(self.flags.reinterpret_as_uint())
}

///|
/// Effective compression of a data block, from the block's own
/// flag bits only: zero bits mean the block is stored
/// uncompressed. The header's compression bits describe the
/// block table, never the data blocks, so they are not inherited
/// — a zero-flag payload that happens to decode as the header
/// method must still be returned byte-for-byte. The `header`
/// parameter is retained for API compatibility and ignored.
pub fn Block::effective_compression(
  self : Block,
  _header : Header,
) -> Compression {
  self.compression()
}

///|
/// Decompress one block-table or data-block payload with the
/// given method. Uncompressed, LZ4/LZ4HC and LZMA are decoded by
/// the pure-MoonBit decoders; LZHAM and unknown comp_methods are
/// reported as unsupported, never guessed at.
pub fn decompress_payload(
  comp_method : Compression,
  raw : BytesView,
  expected_size : Int32,
) -> Result[Bytes, String] {
  match comp_method {
    None =>
      if expected_size < 0 || raw.length() != expected_size {
        // Stored-uncompressed payloads are byte-for-byte: a size
        // disagreement is damage, never a cue to truncate or pad
        // silently.
        Err(
          "uncompressed payload holds \{raw.length()} bytes, declares \{expected_size}",
        )
      } else {
        let buf = Buffer()
        buf.write_bytesview(raw[0:expected_size])
        Ok(buf.to_bytes())
      }
    Lz4 | Lz4hc => lz4_decompress(raw, expected_size)
    Lzma => lzma_decompress(raw, expected_size)
    Lzham => Err("lzham decompression is not supported")
    Zstd => Err("zstd decompression is not supported")
    Unknown(n) => Err("unknown compression \{n}")
  }
}

///|
/// One named file inside the bundle (a `CAB-<hash>` serialized file or
/// a `.resS` / `.resource` stream). Offsets are relative to the
/// concatenated decompressed block stream.
#derive(Debug)
pub struct Node {
  offset : Int64
  size : Int64
  flags : UInt32
  path : String
}

///|
/// Node flag marking a serialized file (as opposed to a raw stream).
pub const NODE_FLAG_SERIALIZED : UInt32 = 0x04U

///|
pub fn Node::is_serialized(self : Node) -> Bool {
  (self.flags & NODE_FLAG_SERIALIZED) != 0U
}

///|
/// The decompressed block table: content hash, blocks and directory.
#derive(Debug)
pub struct BlocksInfo {
  hash : Bytes
  blocks : Array[Block]
  nodes : Array[Node]
}

///|
pub fn BlocksInfo::total_uncompressed_size(self : BlocksInfo) -> Int64 {
  let mut total : Int64 = 0
  for b in self.blocks {
    total += b.uncompressed_size
  }
  total
}

///|
pub fn BlocksInfo::total_compressed_size(self : BlocksInfo) -> Int64 {
  let mut total : Int64 = 0
  for b in self.blocks {
    total += b.compressed_size
  }
  total
}

///|
/// End of the last block relative to the data-stream start:
/// max(offset + compressed_size) over all blocks. Unlike the
/// compressed-size sum this accounts for inter-block alignment
/// padding in format v9. Saturates instead of overflowing on
/// corrupt offsets, so range checks against the file size stay
/// meaningful.
pub fn BlocksInfo::blocks_end(self : BlocksInfo) -> Int64 {
  let mut end : Int64 = 0
  for b in self.blocks {
    if b.offset >= 0 && b.compressed_size >= 0 {
      let block_end = if b.offset > 4611686018427387903L - b.compressed_size {
        4611686018427387903L
      } else {
        b.offset + b.compressed_size
      }
      if block_end > end {
        end = block_end
      }
    }
  }
  end
}

///|
/// Sanity caps so a corrupt count cannot make the parser allocate or
/// loop without bound. Real bundles stay far below these.
pub const MAX_BLOCKS : Int32 = 1_000_000

///|
pub const MAX_NODES : Int32 = 1_000_000

///|
/// Parse a decompressed block table. `format_version` comes from
/// the header: version 9 block entries carry an extra i64 data
/// offset after the flags; earlier versions do not, and their
/// blocks pack contiguously.
pub fn parse_blocks_info(
  data : BytesView,
  format_version~ : Int32 = 8,
) -> BlocksInfo raise ParseError {
  let r = Reader::new(data)
  let hash_view = r.read_bytes(16, "blocks_info.hash")
  let hash_buf = Buffer()
  hash_buf.write_bytesview(hash_view)
  let hash = hash_buf.to_bytes()
  let block_count = r.read_i32_be("blocks_info.block_count")
  if block_count < 0 || block_count > MAX_BLOCKS {
    raise Implausible("block_count=\{block_count}")
  }
  let blocks : Array[Block] = []
  let mut packed_offset : Int64 = 0
  for _ in 0..<block_count {
    let uncompressed_size = r.read_u32_be("block.uncompressed_size")
    let compressed_size = r.read_u32_be("block.compressed_size")
    let flags = r.read_u16_be("block.flags")
    let offset = if format_version >= 9 {
      r.read_i64_be("block.offset")
    } else {
      packed_offset
    }
    packed_offset += compressed_size.to_int64()
    blocks.push({
      uncompressed_size: uncompressed_size.to_int64(),
      compressed_size: compressed_size.to_int64(),
      flags,
      offset,
    })
  }
  let node_count = r.read_i32_be("blocks_info.node_count")
  if node_count < 0 || node_count > MAX_NODES {
    raise Implausible("node_count=\{node_count}")
  }
  let nodes : Array[Node] = []
  for _ in 0..<node_count {
    let offset = r.read_i64_be("node.offset")
    let size = r.read_i64_be("node.size")
    let flags = r.read_u32_be("node.flags")
    let path = r.read_cstring("node.path", limit=1024)
    nodes.push({ offset, size, flags, path, })
  }
  if r.position() != data.length() {
    // Exact consumption: trailing bytes mean the table layout was
    // misread (e.g. a v9 table read as v8 leaves the offset fields
    // behind and the directory silently empty).
    raise Implausible(
      "block table has \{data.length() - r.position()} trailing bytes",
    )
  }
  { hash, blocks, nodes, }
}
