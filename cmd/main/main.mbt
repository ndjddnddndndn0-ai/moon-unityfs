///|
/// moon-unityfs CLI: inspect, verify and repair UnityFS bundles.
///
/// Exit codes: 0 = the command's checks passed (verdict `ok`),
/// 1 = findings remain (any non-`ok` verdict, failed or
/// unsupported blocks, partial extraction), 2 = usage or I/O
/// error. `verify`/`inspect`/`probe` check structure; `doctor`
/// additionally decompresses every block. `scan` is a survey and
/// exits 0 when the survey itself completed; skipped entries are
/// reported on stderr so `--jsonl` stdout stays pure JSONL.
/// Files at or above 2 GiB are refused (inputs must be under
/// 2 GiB): the library works on in-memory bytes with Int32
/// offsets. `extract` streams block by block, so its peak is
/// one decompressed block plus per-node write buffers, not
/// the whole expanded stream.
fn usage_text() -> String {
  "moon-unityfs — UnityFS container health checks\n" +
  "\n" +
  "usage:\n" +
  "  moon-unityfs inspect <file> [--json]   full diagnostic report\n" +
  "  moon-unityfs probe <file> [--json]     candidate headers + health sheet\n" +
  "  moon-unityfs verify <file>             verdict only, for scripts\n" +
  "  moon-unityfs repair <in> <out>         strip fake header / fix size\n" +
  "  moon-unityfs extract <file> <outdir>   write node payloads to a directory\n" +
  "  moon-unityfs scan <dir> [--jsonl]      batch survey + histogram\n" +
  "  moon-unityfs doctor <file> [--json]    per-block health + pattern\n" +
  "\n" +
  "exit codes: 0 checks passed (verdict ok), 1 findings remain, " +
  "2 usage or I/O error; scan exits 0 when the survey completed.\n" +
  "--help (alone, or after a command) exits 0; any other --help " +
  "placement is a usage error. Use -- before an operand that " +
  "starts with dashes (e.g. verify -- --weird.bundle).\n" +
  "limits: input files under 2 GiB (exactly 2 GiB is refused); " +
  "doctor/extract expand at most 512 MiB of block data.\n"
}

///|
fn usage_error() -> Unit {
  eprintln(usage_text().trim_end())
  @env.exit(2)
}

///|
/// Largest input file the CLI will read (2 GiB - 1).
const MAX_FILE_SIZE : Int64 = 2_147_483_647L

///|
fn read_or_exit(path : String) -> Bytes {
  let kind = @fs.kind(path) catch { _ => Unknown }
  if kind != Regular && kind != Unknown {
    eprintln("error: \{path} is not a regular file")
    @env.exit(2)
  }
  let size = @fs.file_size(path) catch { _ => -1L }
  if size > MAX_FILE_SIZE {
    eprintln(
      "error: \{path} is \{size} bytes, at or above the 2 GiB input limit (inputs must be under 2 GiB)",
    )
    @env.exit(2)
  }
  @fs.read_file_to_bytes(path) catch {
    _ => {
      eprintln("error: cannot read \{path}")
      @env.exit(2)
      b""
    }
  }
}

///|
/// Join a directory and a name with exactly one separator.
fn join_path(dir : String, name : String) -> String {
  if dir == "" {
    name
  } else if dir.has_suffix("/") {
    dir + name
  } else {
    dir + "/" + name
  }
}

///|
/// Recursively collect regular-file paths under `dir`. Skipped
/// entries (symlinked directories, non-regular files such as
/// FIFOs/devices/sockets, broken links, non-UTF-8 names) are
/// reported on stderr, never stdout, and never opened — opening
/// a FIFO would hang the survey.
fn collect_files(dir : String, out : Array[String]) -> Unit {
  let entries = @fs.read_dir(dir) catch {
    _ => {
      eprintln("error: cannot read directory \{dir}")
      @env.exit(2)
      []
    }
  }
  for name in entries {
    let path = join_path(dir, name)
    if name.contains("\u{FFFD}") {
      // read_dir decodes names lossily, so a replacement
      // character usually means the on-disk name is not valid
      // UTF-8 and cannot be reopened through a String path —
      // but a legitimately named U+FFFD file decodes the same
      // way. Probe with lstat: if the decoded path really
      // exists it is that legit file and is surveyed; only a
      // path that does not exist is the lossy decoding of a
      // non-UTF-8 name, skipped loudly on stderr instead of
      // polluting JSONL with a phantom path.
      let probe = @fs.kind(path, follow_symlink=false) catch { _ => Unknown }
      if probe == Unknown {
        eprintln("skipped non-UTF-8 filename: \{path}")
        continue
      }
    }
    let no_follow = @fs.kind(path, follow_symlink=false) catch { _ => Unknown }
    let followed = @fs.kind(path) catch { _ => Unknown }
    if followed == Directory {
      if no_follow == SymLink {
        // Never follow symlinked directories: a link cycle would
        // recurse until path-length limits, rescanning the tree.
        eprintln("skipped symlinked directory: \{path}")
      } else {
        collect_files(path, out)
      }
    } else if followed == Regular {
      out.push(path)
    } else {
      eprintln("skipped non-regular file: \{path}")
    }
  }
}

///|
/// Lexically normalise a path for same-file comparison: collapse
/// `.` and `..` segments and duplicate separators. Symlink and
/// hardlink aliases are caught separately via file identity.
fn normalize_path(path : String) -> String {
  let absolute = path.has_prefix("/")
  let parts : Array[String] = []
  for segment in path.split("/") {
    if segment == "" || segment == "." {
      continue
    } else if segment == ".." {
      if parts.length() > 0 && parts[parts.length() - 1] != ".." {
        parts.pop() |> ignore
      } else if !absolute {
        parts.push(segment.to_owned())
      }
    } else {
      parts.push(segment.to_owned())
    }
  }
  (if absolute { "/" } else { "" }) + parts.join("/")
}

///|
/// Whether two paths name the same file: equal after lexical
/// normalisation, or equal file identity when both exist (covers
/// symlink and hardlink aliases).
fn same_file(a : String, b : String) -> Bool {
  if normalize_path(a) == normalize_path(b) {
    return true
  }
  let ia = @fs.identity(a) catch { _ => None }
  let ib = @fs.identity(b) catch { _ => None }
  match (ia, ib) {
    (Some(x), Some(y)) => x == y
    _ => false
  }
}

///|
/// Whether writing `outdir/node_path` would pass through a
/// pre-existing symlink (a directory component or the final
/// target), escaping the output directory the user chose.
fn escapes_via_symlink(outdir : String, node_path : String) -> Bool {
  let mut current = outdir
  for segment in node_path.split("/") {
    current = join_path(current, segment.to_owned())
    let kind = @fs.kind(current, follow_symlink=false) catch { _ => Unknown }
    if kind == SymLink {
      return true
    }
  }
  false
}

///|
/// Create `path` and any missing parent directories (`a/b/c`).
/// Returns false when a component exists as a non-directory or
/// cannot be created.
fn ensure_dir_chain(path : String) -> Bool {
  if path == "" {
    return false
  }
  let mut current = if path.has_prefix("/") { "/" } else { "" }
  for segment in path.split("/") {
    if segment == "" || segment == "." {
      continue
    }
    current = join_path(current, segment.to_owned())
    if @fs.path_exists(current) {
      let is_dir = @fs.is_dir(current) catch { _ => false }
      if !is_dir {
        return false
      }
    } else {
      let created = try {
        @fs.create_dir(current)
        true
      } catch {
        _ => @fs.is_dir(current) catch { _ => false }
      }
      if !created {
        return false
      }
    }
  }
  true
}

///|
#borrow(path, buf)
extern "C" fn c_stat(path : Bytes, buf : Bytes) -> Int32 = "stat"

///|
/// Encode a string as NUL-terminated UTF-8 bytes for the C
/// `stat` call.
fn c_string_bytes(s : String) -> Bytes {
  let arr : Array[Byte] = []
  let chars = s.to_array()
  let mut i = 0
  while i < chars.length() {
    let mut cp = chars[i].to_int()
    if cp >= 0xD800 && cp <= 0xDBFF && i + 1 < chars.length() {
      let lo = chars[i + 1].to_int()
      if lo >= 0xDC00 && lo <= 0xDFFF {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
        i += 1
      }
    }
    if cp < 0x80 {
      arr.push(cp.to_byte())
    } else if cp < 0x800 {
      arr.push((0xC0 | (cp >> 6)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp < 0x10000 {
      arr.push((0xE0 | (cp >> 12)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      arr.push((0xF0 | (cp >> 18)).to_byte())
      arr.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      arr.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      arr.push((0x80 | (cp & 0x3F)).to_byte())
    }
    i += 1
  }
  arr.push(0)
  Bytes::from_array(arr)
}

///|
/// Hardlink count of an existing regular file, or 0 when it
/// cannot be determined. `moonbitlang/x/fs` exposes no link
/// count, so this reads `st_nlink` (offset 16, after st_dev and
/// st_ino) from the Linux `struct stat`, sanity-checked against
/// `st_mode` (offset 24) being a regular file; on any other
/// layout the mode check fails and the caller falls back to
/// unlink-and-recreate, which never truncates a shared inode.
fn hardlink_count(path : String) -> Int32 {
  let buf = Bytes::make(144, 0)
  if c_stat(c_string_bytes(path), buf) != 0 {
    return 0
  }
  let mut mode : Int64 = 0
  for i in 0..<4 {
    mode = mode | (buf[24 + i].to_int().to_int64() << (i * 8))
  }
  if (mode & 61440L) != 32768L {
    return 0
  }
  let mut nlink : Int64 = 0
  for i in 0..<8 {
    nlink = nlink | (buf[16 + i].to_int().to_int64() << (i * 8))
  }
  if nlink < 1 || nlink > 10_000_000L {
    return 0
  }
  nlink.to_int()
}

///|
/// Why writing the repair output at `path` would be unsafe, or
/// "" when it is safe. The output side gets the same treatment
/// as an extract target: a pre-placed symlink to an existing
/// file (or FIFO/device/directory) is refused rather than
/// written through, a hardlink to another name is refused
/// rather than truncating the shared inode, and a FIFO is
/// refused up front instead of hanging on open. A broken
/// symlink is refused too: following it would create a file
/// at a path the user did not name as the output. A plain
/// existing regular file may be overwritten.
fn repair_output_refusal(path : String) -> String {
  let no_follow = @fs.kind(path, follow_symlink=false) catch { _ => Unknown }
  match no_follow {
    Unknown => ""
    SymLink =>
      "error: repair output \{path} is a symlink; refusing to write through it"
    Regular =>
      if hardlink_count(path) > 1 {
        "error: repair output \{path} is a hardlink; refusing to truncate the shared file"
      } else {
        ""
      }
    _ => "error: repair output \{path} is not a regular file"
  }
}

///|
/// Increment `key` in a small association list used for histograms.
fn bump(counts : Array[(String, Int32)], key : String) -> Unit {
  for i in 0..<counts.length() {
    if counts[i].0 == key {
      counts[i] = (key, counts[i].1 + 1)
      return
    }
  }
  counts.push((key, 1))
}

///|
fn histogram_text(title : String, counts : Array[(String, Int32)]) -> String {
  let buf = StringBuilder()
  buf.write_string(title)
  for (key, n) in counts {
    buf.write_string(" \{key}=\{n}")
  }
  buf.to_string()
}

///|
fn histogram_json(counts : Array[(String, Int32)]) -> String {
  let buf = StringBuilder()
  buf.write_string("{")
  for i, (key, n) in counts {
    if i > 0 {
      buf.write_string(", ")
    }
    buf.write_string("\"\{key}\": \{n}")
  }
  buf.write_string("}")
  buf.to_string()
}

///|
/// Lexicographic path order (String's default order compares
/// length first, which scrambles directory listings).
fn compare_paths(a : String, b : String) -> Int32 {
  let av = a.to_array()
  let bv = b.to_array()
  let n = Int32::min(av.length(), bv.length())
  for i in 0..<n {
    if av[i] != bv[i] {
      return av[i].to_int() - bv[i].to_int()
    }
  }
  av.length() - bv.length()
}

///|
/// Flags the CLI knows in any command; one of these in an
/// operand slot (without a `--` separator) is a usage error,
/// never a filename. Any other dash-leading token in an
/// operand slot is a filename (`--weird.bundle` included).
fn is_known_flag(token : String) -> Bool {
  token == "--json" || token == "--jsonl" || token == "--help" || token == "-h"
}

///|
/// Parse the tokens after the command strictly: exactly
/// `operand_count` operands and, when `flag_name` is non-empty,
/// that flag once after the operands. `--` ends flag parsing:
/// every later token is an operand, even `--help`. Anything
/// else — surplus operands, unknown flags in flag position,
/// a repeated or misplaced flag — is a usage error.
fn parse_operands(
  args : Array[String],
  flag_name : String,
  operand_count : Int32,
) -> (Array[String], Bool) {
  let operands : Array[String] = []
  let mut flag = false
  let mut literal = false
  for i in 2..<args.length() {
    let token = args[i]
    if !literal && token == "--" {
      literal = true
    } else if !literal && flag_name != "" && token == flag_name {
      if flag || operands.length() != operand_count {
        usage_error()
      }
      flag = true
    } else if !literal && is_known_flag(token) {
      usage_error()
    } else {
      operands.push(token)
    }
  }
  if operands.length() != operand_count {
    usage_error()
  }
  (operands, flag)
}

///|
fn main {
  let args = @env.args()
  if args.length() < 2 {
    usage_error()
  }
  let command = args[1]
  let known = command == "inspect" ||
    command == "probe" ||
    command == "verify" ||
    command == "repair" ||
    command == "extract" ||
    command == "scan" ||
    command == "doctor"
  // Help is exact-form only: `--help`/`-h`/`help` alone,
  // `help <command>`, or `<command> --help`/`-h`. A help token
  // anywhere else (`inspect f extra --help`, `--help extra`)
  // is a usage error, never a successful help print that
  // swallows surplus arguments.
  let help_form = (
      args.length() == 2 &&
      (command == "--help" || command == "-h" || command == "help")
    ) ||
    (
      args.length() == 3 &&
      command == "help" &&
      (
        args[2] == "inspect" ||
        args[2] == "probe" ||
        args[2] == "verify" ||
        args[2] == "repair" ||
        args[2] == "extract" ||
        args[2] == "scan" ||
        args[2] == "doctor"
      )
    ) ||
    (args.length() == 3 && known && (args[2] == "--help" || args[2] == "-h"))
  if help_form {
    println(usage_text().trim_end())
    return
  }
  if !known {
    usage_error()
  }
  match command {
    "inspect" => {
      let (operands, json) = parse_operands(args, "--json", 1)
      let data = read_or_exit(operands[0])
      let report = @unityfs.diagnose(data)
      if json {
        println(report.to_json().trim_end())
      } else {
        println(report.to_text().trim_end())
      }
      if report.verdict != "ok" {
        @env.exit(1)
      }
    }
    "probe" => {
      let (operands, json) = parse_operands(args, "--json", 1)
      let data = read_or_exit(operands[0])
      let result = @unityfs.probe(data)
      if json {
        println(result.to_json().trim_end())
      } else {
        println(result.to_text().trim_end())
      }
      if result.verdict != "ok" {
        @env.exit(1)
      }
    }
    "doctor" => {
      let (operands, json) = parse_operands(args, "--json", 1)
      let data = read_or_exit(operands[0])
      let result = @unityfs.doctor(data)
      if json {
        println(result.to_json().trim_end())
      } else {
        println(result.to_text().trim_end())
      }
      // Doctor fails on block health: failed/unsupported
      // blocks, an unknown pattern, or a damaged/not-unityfs/
      // legacy verdict. Structural warnings alone (empty
      // directory, fake-header prefix) are inspect's exit-1
      // territory; healthy blocks still pass doctor.
      if result.failed_count > 0 ||
        result.unsupported_count > 0 ||
        result.pattern == "unknown" ||
        result.verdict == "damaged" ||
        result.verdict == "not-unityfs" ||
        result.verdict == "legacy-format" {
        @env.exit(1)
      }
    }
    "verify" => {
      let (operands, _) = parse_operands(args, "", 1)
      let data = read_or_exit(operands[0])
      let report = @unityfs.diagnose(data)
      println(report.verdict)
      if report.verdict != "ok" {
        @env.exit(1)
      }
    }
    "repair" => {
      let (operands, _) = parse_operands(args, "", 2)
      let input = operands[0]
      let output = operands[1]
      if same_file(input, output) {
        eprintln(
          "error: repair never edits in place; choose a different output",
        )
        @env.exit(2)
      }
      // Output-side safety, checked before any work and again
      // before writing: a pre-placed symlink/hardlink/FIFO
      // output is refused, never written through or hung on.
      let refusal = repair_output_refusal(output)
      if refusal != "" {
        eprintln(refusal)
        @env.exit(2)
      }
      let data = read_or_exit(input)
      match @unityfs.repair(data) {
        Err(msg) => {
          println("repair failed: \{msg}")
          @env.exit(1)
        }
        Ok(result) => {
          if result.verdict == "damaged" {
            for action in result.actions {
              println("- \{action}")
            }
            for f in result.findings {
              println(
                "  [\{f.severity.label()}] \{f.error_code} (\{f.code}): \{f.message}",
              )
            }
            println("verdict after repair: damaged; output not written")
            @env.exit(1)
          }
          let refusal2 = repair_output_refusal(output)
          if refusal2 != "" {
            eprintln(refusal2)
            @env.exit(2)
          }
          // Link count unknown on this platform: unlink and
          // recreate so a shared inode is never truncated
          // through this name (same fallback as extract).
          let existing = @fs.kind(output, follow_symlink=false) catch {
            _ => Unknown
          }
          if existing == Regular && hardlink_count(output) == 0 {
            let removed = try {
              @fs.remove_file(output)
              true
            } catch {
              _ => false
            }
            if !removed {
              eprintln("error: cannot write \{output}")
              @env.exit(2)
            }
          }
          @fs.write_bytes_to_file(output, result.data) catch {
            _ => {
              eprintln("error: cannot write \{output}")
              @env.exit(2)
            }
          }
          for action in result.actions {
            println("- \{action}")
          }
          println("verdict after repair: \{result.verdict}")
          if result.verdict != "ok" {
            for f in result.findings {
              println(
                "  [\{f.severity.label()}] \{f.error_code} (\{f.code}): \{f.message}",
              )
            }
          }
          // Findings remain: a repaired bundle that still
          // carries warnings exits 1, like every other
          // command's non-ok verdict. The output is written;
          // only the exit code reports the remainder.
          if result.verdict != "ok" {
            @env.exit(1)
          }
        }
      }
    }
    "extract" => {
      let (operands, _) = parse_operands(args, "", 2)
      let input = operands[0]
      let outdir = operands[1]
      let data = read_or_exit(input)
      // Streaming extract: blocks decompress one at a time and
      // node slices are appended as they arrive, so peak
      // memory is one block plus write buffers — never the
      // whole expanded stream. Per-node decisions (duplicate,
      // unsafe, symlink escape, input identity, hardlink,
      // non-regular target) are made up front in directory
      // order; a placeholder file is created for a new target
      // so file/directory prefix conflicts resolve in that
      // same order, while a pre-existing regular file is only
      // truncated when its first chunk actually arrives.
      let targets : Array[String] = []
      let paths : Array[String] = []
      let messages : Array[String] = []
      let writable : Array[Bool] = []
      let started : Array[Bool] = []
      let created : Array[Bool] = []
      let needs_unlink : Array[Bool] = []
      let failed : Array[Bool] = []
      let mut incomplete = false
      let mut outdir_failed = false
      let result = @unityfs.extract_stream(
        data,
        fn(nodes) {
          if !ensure_dir_chain(outdir) {
            outdir_failed = true
            return false
          }
          // Duplicate detection over safe nodes only: an
          // unsafe path (`./a.txt`) is skipped and must not
          // poison the seen set, or the later safe `a.txt`
          // would be refused as its duplicate and nothing
          // would be written. Unsafe nodes get a sentinel key
          // that can never collide with a real normalised
          // path (node paths cannot contain NUL).
          let keys : Array[String] = []
          for i, node in nodes {
            if @unityfs.is_safe_node_path(node.path) {
              keys.push(@unityfs.normalized_node_path(node.path))
            } else {
              keys.push("\u{0}unsafe-\{i}")
            }
          }
          let dup_flags = @unityfs.duplicate_path_flags(keys)
          for i, node in nodes {
            let target = join_path(outdir, node.path)
            targets.push(target)
            paths.push(node.path)
            messages.push("")
            writable.push(false)
            started.push(false)
            created.push(false)
            needs_unlink.push(false)
            failed.push(false)
            if dup_flags[i] {
              messages[i] = "duplicate node path, not overwriting: \{node.path}"
              incomplete = true
            } else if !@unityfs.is_safe_node_path(node.path) {
              messages[i] = "skipped unsafe path: \{node.path}"
              incomplete = true
            } else if escapes_via_symlink(outdir, node.path) {
              messages[i] = "skipped path escaping via symlink: \{node.path}"
              incomplete = true
            } else if same_file(input, target) {
              // The node would overwrite the bundle being
              // extracted (same path, symlink or hardlink
              // alias): refuse that node, keep the input.
              messages[i] = "refused node path overwriting the input file: \{node.path}"
              incomplete = true
            } else {
              let segments = node.path.split("/").collect()
              let mut parent = outdir
              for j in 0..<(segments.length() - 1) {
                parent = join_path(parent, segments[j].to_owned())
              }
              if !ensure_dir_chain(parent) {
                messages[i] = "could not write node path: \{node.path}"
                incomplete = true
              } else {
                let existing = @fs.kind(target, follow_symlink=false) catch {
                  _ => Unknown
                }
                if existing == Unknown {
                  // New target: create the placeholder now so
                  // a later prefix-conflicting node sees the
                  // file, exactly as sequential writing would.
                  let made = try {
                    @fs.write_file(target, b""[:], sync=NoSync)
                    true
                  } catch {
                    _ => false
                  }
                  if made {
                    writable[i] = true
                    started[i] = true
                    created[i] = true
                    messages[i] = "wrote \{target} (\{node.size} bytes)"
                  } else {
                    messages[i] = "could not write node path: \{node.path}"
                    incomplete = true
                  }
                } else {
                  let followed = @fs.kind(target) catch { _ => Unknown }
                  if followed != Regular {
                    // FIFO/device/socket/directory target:
                    // refuse instead of hanging on open or
                    // truncating.
                    messages[i] = "skipped non-regular target: \{node.path}"
                    incomplete = true
                  } else if hardlink_count(target) > 1 {
                    messages[i] = "refused hardlink target, not overwriting: \{node.path}"
                    incomplete = true
                  } else {
                    writable[i] = true
                    // Link count unknown: unlink-and-recreate
                    // at first chunk, never truncate a
                    // possibly shared inode.
                    needs_unlink[i] = hardlink_count(target) == 0
                    messages[i] = "wrote \{target} (\{node.size} bytes)"
                  }
                }
              }
            }
          }
          true
        },
        fn(i, chunk) {
          if i < writable.length() && writable[i] && !failed[i] {
            let wrote = try {
              if needs_unlink[i] && !started[i] {
                @fs.remove_file(targets[i])
                needs_unlink[i] = false
              }
              @fs.write_file(targets[i], chunk, append=started[i], sync=NoSync)
              true
            } catch {
              _ => false
            }
            if wrote {
              started[i] = true
            } else {
              failed[i] = true
              incomplete = true
              messages[i] = "could not write node path: \{paths[i]}"
            }
          }
        },
      )
      match result {
        Err(msg) => {
          // A block failed mid-stream: remove every file this
          // run created or truncated, so a refused extract
          // leaves no partial payloads behind. Targets never
          // started (including pre-existing files) are
          // untouched.
          for i in 0..<targets.length() {
            if created[i] || (writable[i] && started[i]) {
              @fs.remove_file(targets[i]) catch {
                _ => ()
              }
            }
          }
          if outdir_failed {
            eprintln("error: cannot create \{outdir}")
            @env.exit(2)
          }
          println("extract failed: \{msg}")
          @env.exit(1)
        }
        Ok(_) => {
          for message in messages {
            println(message)
          }
          if incomplete {
            println("extract incomplete: some nodes were not written")
            @env.exit(1)
          }
        }
      }
    }
    "scan" => {
      let (operands, jsonl) = parse_operands(args, "--jsonl", 1)
      let dir = operands[0]
      let files : Array[String] = []
      collect_files(dir, files)
      files.sort_by(compare_paths)
      let verdicts : Array[(String, Int32)] = []
      let compressions : Array[(String, Int32)] = []
      let placements : Array[(String, Int32)] = []
      let error_codes : Array[(String, Int32)] = []
      let mut scanned = 0
      for path in files {
        let size = @fs.file_size(path) catch { _ => -1L }
        if size > MAX_FILE_SIZE {
          eprintln("skipped file at or above the 2 GiB input limit: \{path}")
          continue
        }
        let data = @fs.read_file_to_bytes(path) catch {
          _ => {
            eprintln("skipped unreadable: \{path}")
            continue
          }
        }
        let summary = @unityfs.scan_summary(data)
        scanned += 1
        bump(verdicts, summary.verdict)
        bump(compressions, summary.compression)
        bump(placements, summary.block_info)
        for code in summary.error_codes {
          bump(error_codes, code)
        }
        if jsonl {
          println(summary.to_json_line(path))
        } else {
          println(summary.to_text_line(path))
        }
      }
      if jsonl {
        println(
          "{\"summary\": {\"files\": \{scanned}, \"verdicts\": \{histogram_json(verdicts)}, \"compression\": \{histogram_json(compressions)}, \"block_info\": \{histogram_json(placements)}, \"error_codes\": \{histogram_json(error_codes)}}}",
        )
      } else {
        println("---")
        println("files: \{scanned}")
        println(histogram_text("verdicts:", verdicts))
        println(histogram_text("compression:", compressions))
        println(histogram_text("block_info:", placements))
        println(histogram_text("error_codes:", error_codes))
      }
    }
    _ => usage_error()
  }
}
