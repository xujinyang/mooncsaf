///|
let lexicon : Array[String] = [
  "security", "vulnerability", "vulnerabilities", "advisory", "authentication", "unauthenticated",
  "component", "researchers", "product", "products", "attacker", "privileges", "summary",
  "severity", "release", "version", "affected", "remediation", "information", "available",
  "configuration", "application", "software", "hardware", "malicious", "mitigation",
  "execution", "authorization", "validation", "disclosure", "description", "investigation",
]

///|
fn near_word(word : String, expected : String) -> Bool {
  if word.length() != expected.length() {
    return false
  }
  let mut first = -1
  let mut second = -1
  for index in 0..<word.length() {
    if word[index] == expected[index] {
      continue
    }
    if first < 0 {
      first = index
    } else if second < 0 {
      second = index
    } else {
      return false
    }
  }
  first >= 0 &&
  (
    second < 0 ||
    (
      second == first + 1 &&
      word[first] == expected[second] &&
      word[second] == expected[first]
    )
  )
}

///|
fn typo(text : String) -> Bool {
  for token in text.split(" ") {
    let word = token.trim(chars=".,:;()!?\"\n").to_lower().to_owned()
    if word.length() >= 7 &&
      word.length() <= 20 &&
      !lexicon.contains(word) &&
      lexicon.iter().any(fn(expected) { near_word(word, expected) }) {
      return true
    }
  }
  false
}

///|
fn audit_text(
  node : Json,
  path : String,
  english : Bool,
  statuses : Map[String, Int32],
  out : @base.Report,
) -> Unit {
  if path.length() > 2048 {
    out.add("limit.pointer", "", "Pointer length limit exceeded")
    return
  }
  match node {
    Object(obj) => {
      let own = @base.text(node, "category") == "self"
      for key, child in obj {
        let at = path + "/" + @base.segment(key)
        if child is String(value) {
          if ["url", "uri", "namespace"].contains(key) {
            check_url(value, at, own, statuses, out)
          }
          if english &&
            ["name", "summary", "text", "title", "details", "description"].contains(
              key,
            ) &&
            typo(value) {
            out.add("6.3.8", at, "Possible spelling error")
          }
        } else {
          audit_text(child, at, english, statuses, out)
        }
      }
    }
    Array(items) =>
      for index, item in items {
        let at = path + "/\{index}"
        if item is String(url) &&
          (path.has_suffix("/urls") || path.has_suffix("/sbom_urls")) {
          check_url(url, at, false, statuses, out)
        } else {
          audit_text(item, at, english, statuses, out)
        }
      }
    _ => ()
  }
}

///|
fn check_url(
  url : String,
  path : String,
  own : Bool,
  statuses : Map[String, Int32],
  out : @base.Report,
) -> Unit {
  guard url.split_once("://") is Some((scheme, rest)) &&
    (scheme == "http" || scheme == "https") else {
    return
  }
  let host = rest.split("/").collect()[0].split(":").collect()[0].to_lower()
  let bad = match statuses.get(url) {
    Some(code) => code >= 400 || (!own && code < 200) || code <= 0
    None => host.is_empty() || host == "invalid" || host.has_suffix(".invalid")
  }
  if bad {
    out.add(
      if own {
        "6.3.7"
      } else {
        "6.3.6"
      },
      path,
      "Invalid host or unsuccessful supplied HTTP status",
    )
  }
}
