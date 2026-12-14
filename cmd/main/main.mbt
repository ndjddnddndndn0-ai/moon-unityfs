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
    _ => {
      usage()
      @env.exit(2)
    }
  }
}
