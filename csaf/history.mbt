///|
priv struct Version {
  number : Array[Int32]
  prerelease : String
  build : Bool
}

///|
fn version(input : String, path : String, out : @base.Report) -> Version {
  let parts = input.split("+").collect()
  let (main, pre) = parts[0].split_once("-").unwrap_or((parts[0], ""))
  let numbers = main.split(".").collect()
  let mut valid = (
      numbers.length() == 3 || (numbers.length() == 1 && @base.digits(input))
    ) &&
    parts.length() <= 2
  let values = [0, 0, 0]
  for index, value in numbers {
    if index >= 3 ||
      !@base.digits(value) ||
      (value.length() > 1 && value.has_prefix("0")) {
      valid = false
      break
    }
    values[index] = @string.parse_int(value, radix=10) catch {
      _ => {
        valid = false
        0
      }
    }
  }
  if parts[0].contains("-") && pre.is_empty() {
    valid = false
  }
  for tag in [pre, parts.get(1).unwrap_or("x")] {
    if tag.is_empty() && !pre.is_empty() {
      valid = false
    }
    if !tag.is_empty() &&
      tag
      .split(".")
      .any(fn(part) {
        part.is_empty() ||
        !part
        .iter()
        .all(fn(ch) {
          ch.is_ascii_digit() || ch.is_ascii_alphabetic() || ch == '-'
        })
      }) {
      valid = false
    }
  }
  if (parts.length() > 1 && parts[1].is_empty()) ||
    pre
    .split(".")
    .any(fn(part) {
      part.length() > 1 && part.has_prefix("0") && @base.digits(part)
    }) {
    valid = false
  }
  if !valid {
    out.add("structure", path, "Invalid or out-of-range version")
  }
  { number: values, prerelease: pre.to_owned(), build: parts.length() > 1, }
}

///|
priv struct Entry {
  path : String
  date : String
  revision : Version
}

///|
fn history(tracking : Json, out : @base.Report) -> Unit {
  let prefix = "/document/tracking"
  let current = @base.text(tracking, "version")
  let published = @base.text(tracking, "status") != "draft"
  let doc = version(current, prefix + "/version", out)
  if published && (doc.number[0] == 0 || !doc.prerelease.is_empty()) {
    out.add(
      "6.1.17",
      prefix + "/status",
      "Zero or prerelease version requires draft status",
    )
  }
  if published && !doc.prerelease.is_empty() {
    out.add(
      "6.1.20",
      prefix + "/version",
      "Published version includes a prerelease",
    )
  }
  let entries : Array[Entry] = []
  let seen : Map[String, Bool] = Map([])
  for index, item in @base.items(tracking, "revision_history") {
    let path = prefix + "/revision_history/\{index}/number"
    let raw = @base.text(item, "number")
    let revision = version(raw, path, out)
    let key = @json.to_json(revision.number).stringify()
    if seen.contains(key) {
      out.add("6.1.22", path, "Duplicate revision number")
    }
    seen[key] = true
    if raw.contains(".") != current.contains(".") {
      out.add("6.1.30", path, "Mixed integer and semantic versions")
    }
    if published && revision.number[0] == 0 {
      out.add("6.1.18", path, "Zero major version in published history")
    }
    if !revision.prerelease.is_empty() {
      out.add("6.1.19", path, "Prerelease in history")
    }
    if revision.build {
      out.add("6.2.4", path, "Build metadata in history")
    }
    let date = @base.instant(@base.text(item, "date")).unwrap_or("")
    entries.push({ path, date, revision, })
  }
  if entries.is_empty() {
    return
  }
  entries.sort_by(fn(left, right) {
    let order = left.date.compare(right.date)
    if order != 0 {
      order
    } else {
      left.revision.number.compare(right.revision.number)
    }
  })
  let mut previous = [0, 0, 0]
  for item in entries {
    let current_number = item.revision.number
    if current_number < previous {
      out.add("6.1.14", item.path, "Version decreases in chronological order")
    }
    if current_number[0] - previous[0] > 1 {
      out.add("6.1.21", item.path, "Missing major revision")
    }
    previous = current_number
  }
  let last = entries[entries.length() - 1]
  if doc.number != last.revision.number ||
    (published && doc.prerelease != last.revision.prerelease) {
    out.add(
      "6.1.16",
      prefix + "/version",
      "Version differs from latest revision",
    )
  }
  if @base.instant(@base.text(tracking, "initial_release_date")).unwrap_or("") <
    entries[0].date {
    out.add(
      "6.2.5",
      prefix + "/initial_release_date",
      "Initial release predates first revision",
    )
  }
  if @base.instant(@base.text(tracking, "current_release_date")).unwrap_or("") <
    last.date {
    out.add(
      "6.2.6",
      prefix + "/current_release_date",
      "Release predates latest revision",
    )
  }
}
