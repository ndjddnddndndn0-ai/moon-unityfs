///|
/// moon-unityfs CLI: inspect, verify and repair UnityFS bundles.
///
/// Exit codes: 0 = healthy (or repaired to healthy), 1 = findings
/// with errors remain, 2 = usage or I/O error.
fn usage() -> Unit {
  println("moon-unityfs — UnityFS container health checks")
  println("")
  println("usage:")
  println("  moon-unityfs inspect <file> [--json]   full diagnostic report")
  println(
    "  moon-unityfs probe <file> [--json]     candidate headers + health sheet",
  )
  println("  moon-unityfs verify <file>             verdict only, for scripts")
  println(
    "  moon-unityfs repair <in> <out>         strip fake header / fix size",
  )
  println(
    "  moon-unityfs extract <file> <outdir>   write node payloads to a directory",
  )
  println("  moon-unityfs scan <dir> [--jsonl]      batch survey + histogram")
  println("  moon-unityfs doctor <file> [--json]    per-block health + pattern")
}

///|
fn read_or_exit(path : String) -> Bytes {
  @fs.read_file_to_bytes(path) catch {
    _ => {
      println("error: cannot read \{path}")
      @env.exit(2)
      b""
    }
  }
}

///|
/// Recursively collect file paths under `dir`, sorted for stable
/// output. Unreadable entries are skipped with a note on stdout.
fn collect_files(dir : String, out : Array[String]) -> Unit {
  let entries = @fs.read_dir(dir) catch {
    _ => {
      println("error: cannot read directory \{dir}")
      @env.exit(2)
      []
    }
  }
  for name in entries {
    let path = dir + "/" + name
    let is_dir = @fs.is_dir(path) catch { _ => false }
    if is_dir {
      collect_files(path, out)
    } else {
      out.push(path)
    }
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
fn main {
  let args = @env.args()
  if args.length() < 3 {
    usage()
    @env.exit(2)
  }
  let command = args[1]
  match command {
    "inspect" => {
      let data = read_or_exit(args[2])
      let report = @unityfs.diagnose(data)
      if args.contains("--json") {
        println(report.to_json())
      } else {
        println(report.to_text())
      }
      if report.has_errors() {
        @env.exit(1)
      }
    }
    "probe" => {
      let data = read_or_exit(args[2])
      let result = @unityfs.probe(data)
      if args.contains("--json") {
        println(result.to_json())
      } else {
        println(result.to_text())
      }
      if result.verdict == "damaged" || result.verdict == "not-unityfs" {
        @env.exit(1)
      }
    }
    "doctor" => {
      let data = read_or_exit(args[2])
      let result = @unityfs.doctor(data)
      if args.contains("--json") {
        println(result.to_json())
      } else {
        println(result.to_text())
      }
      if result.failed_count > 0 || result.pattern == "unknown" {
        @env.exit(1)
      }
    }
    "verify" => {
      let data = read_or_exit(args[2])
      let report = @unityfs.diagnose(data)
      println(report.verdict)
      if report.has_errors() {
        @env.exit(1)
      }
    }
    "repair" => {
      if args.length() < 4 {
        usage()
        @env.exit(2)
      }
      let data = read_or_exit(args[2])
      match @unityfs.repair(data) {
        Err(msg) => {
          println("repair failed: \{msg}")
          @env.exit(1)
        }
        Ok(result) => {
          @fs.write_bytes_to_file(args[3], result.data) catch {
            _ => {
              println("error: cannot write \{args[3]}")
              @env.exit(2)
            }
          }
          for action in result.actions {
            println("- \{action}")
          }
          println("verdict after repair: \{result.verdict}")
          if result.verdict == "damaged" {
            @env.exit(1)
          }
        }
      }
    }
    "extract" => {
      if args.length() < 4 {
        usage()
        @env.exit(2)
      }
      let data = read_or_exit(args[2])
      let outdir = args[3]
      match @unityfs.extract_nodes(data) {
        Err(msg) => {
          println("extract failed: \{msg}")
          @env.exit(1)
        }
        Ok(nodes) => {
          if !@fs.path_exists(outdir) {
            @fs.create_dir(outdir) catch {
              _ => {
                println("error: cannot create \{outdir}")
                @env.exit(2)
              }
            }
          }
          for node in nodes {
            if !@unityfs.is_safe_node_path(node.path) {
              println("skipped unsafe path: \{node.path}")
            } else {
              let target = outdir + "/" + node.path
              let segments = node.path.split("/").collect()
              let mut dir = outdir
              for i in 0..<(segments.length() - 1) {
                dir = dir + "/" + segments[i].to_owned()
                if !@fs.path_exists(dir) {
                  @fs.create_dir(dir) catch {
                    _ => ()
                  }
                }
              }
              @fs.write_bytes_to_file(target, node.data) catch {
                _ => {
                  println("error: cannot write \{target}")
                  @env.exit(2)
                }
              }
              println("wrote \{target} (\{node.data.length()} bytes)")
            }
          }
        }
      }
    }
    "scan" => {
      let dir = args[2]
      let jsonl = args.contains("--jsonl")
      let files : Array[String] = []
      collect_files(dir, files)
      files.sort_by(compare_paths)
      let verdicts : Array[(String, Int32)] = []
      let compressions : Array[(String, Int32)] = []
      let placements : Array[(String, Int32)] = []
      let mut scanned = 0
      for path in files {
        let data = @fs.read_file_to_bytes(path) catch {
          _ => {
            println("skipped unreadable: \{path}")
            continue
          }
        }
        let summary = @unityfs.scan_summary(data)
        scanned += 1
        bump(verdicts, summary.verdict)
        bump(compressions, summary.compression)
        bump(placements, summary.block_info)
        if jsonl {
          println(summary.to_json_line(path))
        } else {
          println(summary.to_text_line(path))
        }
      }
      if jsonl {
        println(
          "{\"summary\": {\"files\": \{scanned}, \"verdicts\": \{histogram_json(verdicts)}, \"compression\": \{histogram_json(compressions)}, \"block_info\": \{histogram_json(placements)}}}",
        )
      } else {
        println("---")
        println("files: \{scanned}")
        println(histogram_text("verdicts:", verdicts))
        println(histogram_text("compression:", compressions))
        println(histogram_text("block_info:", placements))
      }
    }
    _ => {
      usage()
      @env.exit(2)
    }
  }
}
