///|
/// One data block: sizes and compression. Blocks decompress one by
/// one and concatenate into the stream the directory offsets refer to.
#derive(Debug)
pub struct Block {
  uncompressed_size : Int64
  compressed_size : Int64
  flags : Int32
}

///|
pub fn Block::compression(self : Block) -> Compression {
  Compression::from_bits(self.flags.reinterpret_as_uint())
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
/// Sanity caps so a corrupt count cannot make the parser allocate or
/// loop without bound. Real bundles stay far below these.
pub const MAX_BLOCKS : Int32 = 1_000_000

///|
pub const MAX_NODES : Int32 = 1_000_000

///|
/// Parse a decompressed block table.
pub fn parse_blocks_info(data : BytesView) -> BlocksInfo raise ParseError {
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
  for _ in 0..<block_count {
    let uncompressed_size = r.read_u32_be("block.uncompressed_size")
    let compressed_size = r.read_u32_be("block.compressed_size")
    let flags = r.read_u16_be("block.flags")
    blocks.push({
      uncompressed_size: uncompressed_size.to_int64(),
      compressed_size: compressed_size.to_int64(),
      flags,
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
  { hash, blocks, nodes, }
}
