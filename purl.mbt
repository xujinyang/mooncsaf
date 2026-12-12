///|
fn identifier(word : StringView) -> Bool {
  !word.is_empty() &&
  word
  .iter()
  .all(fn(ch) {
    ch.is_ascii_digit() || ch.is_ascii_alphabetic() || "._-+".contains_char(ch)
  }) &&
  !word.to_array()[0].is_ascii_digit()
}

///|
pub fn purl(value : String) -> String? {
  if !value.has_prefix("pkg:") || value.length() > 4096 {
    return None
  }
  let mut escape = 0
  for ch in value {
    if escape > 0 {
      if !ch.is_ascii_hexdigit() {
        return None
      }
      escape -= 1
    } else if ch == '%' {
      escape = 2
    } else if !ch.is_ascii_graphic() || "\\<>\"".contains_char(ch) {
      return None
    }
  }
  if escape > 0 {
    return None
  }
  let fragments = value[4:].split("#").collect()
  if fragments.length() > 2 {
    return None
  }
  if fragments.length() == 2 &&
    fragments[1]
    .split("/")
    .any(fn(part) { part == "" || part == "." || part == ".." }) {
    return None
  }
  let query = fragments[0].split("?").collect()
  if query.length() > 2 {
    return None
  }
  let path = query[0].split("@").collect()
  if path.length() > 2 || (path.length() == 2 && path[1].is_empty()) {
    return None
  }
  guard path[0].split_once("/") is Some((kind, pkg_path)) &&
    identifier(kind) &&
    !pkg_path
    .split("/")
    .any(fn(part) { part == "" || part == "." || part == ".." }) else {
    return None
  }
  let mut result = "pkg:" +
    kind.to_lower().to_owned() +
    "/" +
    pkg_path.to_owned()
  if path.length() == 2 {
    result += "@" + path[1].to_owned()
  }
  if query.length() == 2 {
    let keys : Map[String, Bool] = Map([])
    let pairs = []
    for term in query[1].split("&") {
      guard term.split_once("=") is Some((key, val)) &&
        identifier(key) &&
        !val.is_empty() else {
        return None
      }
      let label = key.to_lower().to_owned()
      if keys.contains(label) {
        return None
      }
      keys[label] = true
      pairs.push(label + "=" + val.to_owned())
    }
    pairs.sort_by(fn(left, right) { left.lexical_compare(right) })
    result += "?" + pairs.join("&")
  }
  if fragments.length() == 2 {
    result += "#" + fragments[1].to_owned()
  }
  Some(result)
}
