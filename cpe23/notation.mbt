///|
fn attribute(
  pair : StringView,
  fields : Map[String, Value],
) -> Unit raise Invalid {
  guard pair.split_once("=") is Some((name, raw)) else {
    raise Syntax("missing WFN assignment")
  }
  let key = name.trim().to_owned()
  if fields.contains(key) || !names.contains(key) {
    raise Syntax("duplicate or unknown attribute")
  }
  let value = raw.trim()
  if value == "ANY" {
    fields[key] = Any
  } else if value == "NA" {
    fields[key] = Na
  } else if value.length() >= 2 &&
    value.has_prefix("\"") &&
    value.has_suffix("\"") {
    fields[key] = Text(value[1:value.length() - 1].to_owned())
  } else {
    raise Syntax("expected quoted WFN value, ANY or NA")
  }
}

///|
fn notation(text : String) -> Wfn raise Invalid {
  if !text.has_suffix("]") {
    raise Syntax("unclosed WFN")
  }
  let fields : Map[String, Value] = Map([])
  let body = text[5:text.length() - 1].to_owned()
  if body.is_blank() {
    return wfn(fields)
  }
  let mut start = 0
  let mut quoted = false
  let mut escaped = false
  for index, ch in body {
    if escaped {
      escaped = false
    } else if ch == '\\' {
      escaped = true
    } else if ch == '"' {
      quoted = !quoted
    } else if !quoted && ch == ',' {
      attribute(body[start:index], fields)
      start = index + 1
    }
  }
  if quoted || escaped {
    raise Syntax("unterminated WFN string")
  }
  attribute(body[start:], fields)
  wfn(fields)
}

///|
pub fn Wfn::notation(self : Wfn) -> String {
  let entries = []
  for index, value in self.fields {
    let encoded = match value {
      Any => "ANY"
      Na => "NA"
      Text(text) => "\"" + text + "\""
    }
    entries.push(names[index] + "=" + encoded)
  }
  "wfn:[" + entries.join(",") + "]"
}
