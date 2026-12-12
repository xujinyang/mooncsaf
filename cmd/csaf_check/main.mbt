///|
fn emit(value : Json) -> Unit {
  println(value.stringify())
}

///|
fn[T] stop(issue : @base.Diagnostic) -> T {
  emit({ "valid": false, "diagnostics": @json.to_json([issue]) })
  @env.exit(2)
}

///|
fn[T] usage() -> T {
  stop(
    @base.diagnostic(
      "arguments", "", "csaf-check validate FILE [--profile NAME] [--format json|md] | harness-eval FILE | cpe-match SOURCE TARGET | triage --assets FILE --advisories FILE...",
    ),
  )
}

///|
async fn read_file(path : String) -> String {
  try {
    let input = @fs.open(path, mode=ReadOnly)
    defer input.close()
    let size = input.size()
    if size < 0L || size > @base.limits().bytes.to_int64() {
      stop(@base.diagnostic("limit.bytes", "", "File too large"))
    }
    @utf8.decode(input.read_exactly(size.to_int()))
  } catch {
    _ => stop(@base.diagnostic("io", "", "Cannot read UTF-8 input: " + path))
  }
}

///|
fn output(report : @base.Report, format : String, harness : Bool) -> Unit {
  if format == "json" {
    emit({
      "valid": report.valid(),
      "diagnostics": @json.to_json(report.diagnostics),
    })
  } else {
    println(if report.valid() { "# Valid" } else { "# Invalid" })
    for issue in report.diagnostics {
      let pointer = issue.pointer
        .replace_all(old="\n", new=" ")
        .replace_all(old="`", new="'")
      println(
        "- **\{issue.severity} \{issue.rule}** \{pointer}: \{issue.message}",
      )
    }
  }
  if !harness && !report.valid() {
    @env.exit(1)
  }
}

///|
async fn main {
  match @env.args()[1:] {
    ["cpe-match", source, target] =>
      try {
        let left = @cpe23.parse(source)
        let right = @cpe23.parse(target)
        let relation = @cpe23.compare_wfn(left, right)
        let label = match relation {
          Equal => "Equal"
          Superset => "Superset"
          Subset => "Subset"
          Disjoint => "Disjoint"
        }
        emit({
          "relation": label,
          "source": left.formatted(),
          "target": right.formatted(),
        })
      } catch {
        @cpe23.Syntax(msg) => stop(@base.diagnostic("cpe.syntax", "", msg))
        @cpe23.Undefined(msg) =>
          stop(@base.diagnostic("cpe.undefined", "", msg))
      }
    ["harness-eval", path] =>
      output(@csaf.validate(read_file(path)), "json", true)
    ["validate", path, .. options] => {
      let mut format = "json"
      let mut profile = ""
      for rest = options {
        match rest {
          ["--format", value, .. tail] if value == "json" || value == "md" => {
            format = value
            continue tail
          }
          ["--profile", value, .. tail] => {
            profile = value
            continue tail
          }
          [] => break
          _ => usage()
        }
      }
      let source = read_file(path)
      output(@csaf.validate(source, profile~), format, false)
    }
    _ => usage()
  }
}
