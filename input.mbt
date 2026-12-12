///|
#derive(Eq, Debug)
pub(all) struct Limits {
  bytes : Int32
  depth : Int32
  branches : Int32
  products : Int32
  vulnerabilities : Int32
  nodes : Int32
}

///|
pub fn limits(
  bytes~ : Int32 = 4194304,
  depth~ : Int32 = 96,
  branches~ : Int32 = 32,
  products~ : Int32 = 10000,
  vulnerabilities~ : Int32 = 5000,
  nodes~ : Int32 = 200000,
) -> Limits {
  { bytes, depth, branches, products, vulnerabilities, nodes, }
}

///|
#derive(Eq, Debug, ToJson)
pub(all) struct Diagnostic {
  rule : String
  pointer : String
  severity : String
  message : String
}

///|
pub fn diagnostic(
  rule : String,
  pointer : String,
  message : String,
) -> Diagnostic {
  let severity = if rule.has_prefix("6.2.") {
    "warning"
  } else if rule.has_prefix("6.3.") {
    "info"
  } else {
    "error"
  }
  { rule, pointer, severity, message, }
}

///|
#derive(ToJson)
pub struct Report {
  diagnostics : Array[Diagnostic]
  priv mut exhausted : Bool
}

///|
pub fn report() -> Report {
  { diagnostics: [], exhausted: false, }
}

///|
pub fn Report::add(
  self : Report,
  rule : String,
  pointer : String,
  message : String,
) -> Unit {
  if self.diagnostics.length() < 2048 {
    self.diagnostics.push(diagnostic(rule, pointer, message))
  } else if !self.exhausted {
    self.exhausted = true
    self.diagnostics.push(
      diagnostic("limit.diagnostics", "", "Too many diagnostics"),
    )
  }
}

///|
pub fn Report::valid(self : Report) -> Bool {
  !self.diagnostics.iter().any(fn(item) { item.severity == "error" })
}

///|
pub fn field(item : Json, name : String) -> Json {
  if item is Object(obj) {
    obj.get(name).unwrap_or(@json.null)
  } else {
    @json.null
  }
}

///|
pub fn text(item : Json, name : String) -> String {
  if field(item, name) is String(value) {
    value
  } else {
    ""
  }
}

///|
pub fn items(item : Json, name : String) -> Array[Json] {
  if field(item, name) is Array(values) {
    values
  } else {
    []
  }
}

///|
pub fn strings(item : Json, name : String) -> Array[String] {
  items(item, name).filter_map(fn(value) {
    if value is String(word) {
      Some(word)
    } else {
      None
    }
  })
}

///|
pub fn segment(key : String) -> String {
  key.replace_all(old="~", new="~0").replace_all(old="/", new="~1")
}

///|
pub fn digits(part : StringView) -> Bool {
  !part.is_empty() && part.iter().all(fn(ch) { ch.is_ascii_digit() })
}

///|
pub fn pointer(root : Json, path : String) -> Result[Json, Diagnostic] {
  if path == "" {
    return Ok(root)
  }
  fn bad() {
    Err(diagnostic("pointer", path, "Invalid or unresolved JSON Pointer"))
  }
  if !path.has_prefix("/") || path.length() > 8192 {
    return bad()
  }
  let mut cursor = root
  for raw in path[1:].split("/") {
    let clean = raw.replace_all(old="~1", new="/")
    if clean.replace_all(old="~0", new="").contains("~") {
      return bad()
    }
    let key = clean.replace_all(old="~0", new="~").to_owned()
    let next = match cursor {
      Object(obj) => obj.get(key)
      Array(values) => {
        if !digits(key) || (key.has_prefix("0") && key.length() > 1) {
          return bad()
        }
        let index = @string.parse_int(key) catch { _ => return bad() }
        values.get(index)
      }
      _ => None
    }
    guard next is Some(value) else { return bad() }
    cursor = value
  }
  Ok(cursor)
}

///|
pub fn decode(
  source : String,
  bounds~ : Limits = limits(),
) -> Result[Json, Diagnostic] {
  if source.length() > bounds.bytes ||
    @utf8.encode(source).length() > bounds.bytes {
    return Err(diagnostic("limit.bytes", "", "Document byte limit exceeded"))
  }
  let mut quoted = false
  let mut escaped = false
  let mut nesting = 0
  let mut count = 1
  let mut width = 0
  for ch in source {
    if quoted {
      if escaped {
        escaped = false
      } else if ch == '\\' {
        escaped = true
      } else if ch == '"' {
        quoted = false
      }
      width += 1
      if width > 65536 {
        return Err(diagnostic("limit.string", "", "String token too long"))
      }
    } else if ch == '"' {
      quoted = true
      width = 0
    } else if ch == ']' || ch == '}' {
      nesting -= 1
    } else if ch == ',' || ch == '[' || ch == '{' || ch == ':' {
      if ch == '[' || ch == '{' {
        nesting += 1
      }
      if nesting > bounds.depth.min(128) {
        return Err(diagnostic("limit.depth", "", "JSON nesting limit exceeded"))
      }
      count += 1
      if count > bounds.nodes {
        return Err(diagnostic("limit.nodes", "", "JSON token budget exceeded"))
      }
    }
  }
  Ok(@json.parse(source, reject_duplicate_keys=true)) catch {
    _ => Err(diagnostic("json", "", "Malformed JSON or duplicate key"))
  }
}
