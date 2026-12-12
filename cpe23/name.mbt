///|
#derive(Eq, Debug)
pub(all) enum Value {
  Any
  Na
  Text(String)
}

///|
#derive(Eq, Debug)
pub struct Wfn {
  priv fields : Array[Value]
}

///|
#derive(Debug)
pub(all) suberror Invalid {
  Syntax(String)
  Undefined(String)
}

///|
let names : Array[String] = [
  "part", "vendor", "product", "version", "update", "edition", "language", "sw_edition",
  "target_sw", "target_hw", "other",
]

///|
pub fn Wfn::get(self : Wfn, name : String) -> Value? {
  for index, key in names {
    if key == name {
      return Some(self.fields[index])
    }
  }
  None
}

///|
fn plain(ch : Char) -> Bool {
  ch.is_ascii_alphabetic() || ch.is_ascii_digit() || ch == '_'
}

///|
fn literal(out : StringBuilder, ch : Char) -> Unit {
  if !plain(ch) {
    out.write_char('\\')
  }
  out.write_char(ch)
}

///|
fn validate(text : String) -> Unit raise Invalid {
  if text.is_empty() || text.length() > 1024 || text == "*" {
    raise Syntax("empty, too long or bare star")
  }
  let mut escape = false
  let mut body = false
  let mut suffix = false
  let mut star = false
  let mut count = 0
  for ch in text {
    if !ch.is_ascii_graphic() {
      raise Syntax("non-graphic character")
    }
    if !escape && (ch == '*' || ch == '?') {
      if star || (ch == '*' && count > 0) {
        raise Syntax("mixed wildcard run")
      }
      star = ch == '*'
      count += 1
      suffix = body
    } else if !escape && ch == '\\' {
      escape = true
    } else {
      if suffix || (escape && plain(ch)) || (!escape && !plain(ch)) {
        raise Syntax("invalid quoting or embedded wildcard")
      }
      body = true
      escape = false
      star = false
      count = 0
    }
  }
  if escape {
    raise Syntax("dangling escape")
  }
}

///|
fn build(fields : Array[Value]) -> Wfn raise Invalid {
  if fields.length() != 11 {
    raise Syntax("expected eleven attributes")
  }
  for index, value in fields {
    if value is Text(word) {
      validate(word)
      if index == 0 && !["a", "h", "o"].contains(word.to_lower()) {
        raise Syntax("invalid part")
      }
      if index == 6 {
        let parts = word.split("\\-").collect()
        if parts.length() > 2 ||
          !(parts[0].length() is (2 | 3)) ||
          !parts[0].iter().all(fn(ch) { ch.is_ascii_alphabetic() }) {
          raise Syntax("invalid language")
        }
        if parts.length() == 2 {
          let region = parts[1]
          if !((
              region.length() == 2 &&
              region.iter().all(fn(ch) { ch.is_ascii_alphabetic() })
            ) ||
            (
              region.length() == 3 &&
              region.iter().all(fn(ch) { ch.is_ascii_digit() })
            )) {
            raise Syntax("invalid region")
          }
        }
      }
    }
  }
  { fields, }
}

///|
pub fn wfn(attributes : Map[String, Value]) -> Wfn raise Invalid {
  for key, _ in attributes {
    if !names.contains(key) {
      raise Syntax("unknown attribute")
    }
  }
  build(names.map(fn(key) { attributes.get(key).unwrap_or(Any) }))
}

///|
fn fs_value(text : String) -> Value raise Invalid {
  if text == "*" {
    return Any
  }
  if text == "-" {
    return Na
  }
  let out = StringBuilder()
  let mut escape = false
  for ch in text {
    if escape {
      if !ch.is_ascii_punctuation() {
        raise Syntax("invalid escaped character")
      }
      literal(out, ch)
      escape = false
    } else if ch == '\\' {
      escape = true
    } else if ch == '-' || ch == '.' {
      literal(out, ch)
    } else {
      out.write_char(ch)
    }
  }
  if escape {
    raise Syntax("unterminated escape")
  }
  Text(out.to_string())
}

///|
fn unbind_fs(text : String) -> Wfn raise Invalid {
  let values = []
  let mut start = 8
  let mut escaped = false
  for index, ch in text {
    if index < start {
      continue
    }
    if escaped {
      escaped = false
    } else if ch == '\\' {
      escaped = true
    } else if ch == ':' {
      values.push(fs_value(text[start:index].to_owned()))
      start = index + 1
    }
  }
  values.push(fs_value(text[start:].to_owned()))
  build(values)
}

///|
fn uri_value(text : String) -> Value raise Invalid {
  if text.is_empty() {
    return Any
  }
  if text == "-" {
    return Na
  }
  let out = StringBuilder()
  let chars = text.to_array()
  let mut pos = 0
  while pos < chars.length() {
    let ch = chars[pos]
    if ch == '%' {
      guard pos + 2 < chars.length() &&
        chars[pos + 1].is_ascii_hexdigit() &&
        chars[pos + 2].is_ascii_hexdigit() else {
        raise Syntax("invalid percent triplet")
      }
      let code = @string.parse_int(
        String::from_array(chars[pos + 1:pos + 3]),
        radix=16,
      ) catch {
        _ => raise Syntax("bad triplet")
      }
      match code {
        1 => out.write_char('?')
        2 => out.write_char('*')
        _ => {
          guard code.to_char() is Some(decoded) &&
            decoded.is_ascii_punctuation() else {
            raise Syntax("invalid URI escape")
          }
          literal(out, decoded)
        }
      }
      pos += 3
    } else {
      if !plain(ch) && !".-~".contains_char(ch) {
        raise Syntax("invalid URI character")
      }
      literal(out, ch)
      pos += 1
    }
  }
  Text(out.to_string())
}

///|
fn unbind_uri(text : String) -> Wfn raise Invalid {
  let fields = Array::make(11, Any)
  for index, part in text[5:].split(":").collect() {
    if index >= 7 {
      raise Syntax("too many URI components")
    }
    if index == 5 && part.has_prefix("~") {
      let packed = part.split("~").collect()
      if packed.length() != 6 {
        raise Syntax("invalid packed edition")
      }
      for offset, slot in [5, 7, 8, 9, 10] {
        fields[slot] = uri_value(packed[offset + 1].to_owned())
      }
    } else {
      fields[index] = uri_value(part.to_owned())
    }
  }
  build(fields)
}

///|
pub fn parse(text : String) -> Wfn raise Invalid {
  if text.length() > 32768 {
    raise Syntax("name too long")
  }
  if text.has_prefix("wfn:[") {
    notation(text)
  } else if text.has_prefix("cpe:2.3:") {
    unbind_fs(text)
  } else if text.length() >= 5 && text[:5].to_lower() == "cpe:/" {
    unbind_uri(text)
  } else {
    raise Syntax("unrecognized CPE binding")
  }
}

///|
fn encode(value : Value, uri : Bool) -> String {
  match value {
    Any => if uri { "" } else { "*" }
    Na => "-"
    Text(word) => {
      let out = StringBuilder()
      let mut escaped = false
      for ch in word {
        if escaped {
          if ch == '.' || (ch == '-' && word != "\\-") || ch == '_' {
            out.write_char(ch)
          } else if uri {
            out.write_string("%" + ch.to_int().to_string(radix=16))
          } else {
            literal(out, ch)
          }
          escaped = false
        } else if ch == '\\' {
          escaped = true
        } else if uri && ch == '*' {
          out.write_string("%02")
        } else if uri && ch == '?' {
          out.write_string("%01")
        } else {
          out.write_char(ch)
        }
      }
      out.to_string()
    }
  }
}

///|
pub fn Wfn::formatted(self : Wfn) -> String {
  "cpe:2.3:" + self.fields.map(fn(value) { encode(value, false) }).join(":")
}

///|
pub fn Wfn::uri(self : Wfn) -> String {
  let parts = self.fields.map(fn(value) { encode(value, true) })
  if parts[7:].iter().any(fn(part) { part != "" }) {
    parts[5] = "~" +
      [parts[5], parts[7], parts[8], parts[9], parts[10]].join("~")
  }
  "cpe:/" + parts[:7].join(":").trim_end(chars=":").to_owned()
}
