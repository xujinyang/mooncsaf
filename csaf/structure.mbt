///|
#derive(@json.FromJson, ToJson)
pub struct Cvss {
  version : String
  vectorString : String
  baseScore : Double
  baseSeverity : String?
  temporalScore : Double?
  environmentalScore : Double?
}

///|
priv struct Field {
  kind : String
  required : Bool
  multiple : Bool
  minimum : Int32
  date : Bool
  choices : Array[String]
}

///|
fn shape(node : Json, kind : String, path : String, out : @base.Report) -> Unit {
  if kind == "Cvss" {
    return
  }
  guard node is Object(obj) && shapes.get(kind) is Some(fields) else {
    out.add("structure", path, "Expected object")
    return
  }
  if kind == "Branch" && obj.contains("product") == obj.contains("branches") {
    out.add("structure", path, "Choose a product or child branches")
  }
  if kind == "Score" && !obj.contains("cvss_v2") && !obj.contains("cvss_v3") {
    out.add("structure", path, "Expected a CVSS object")
  }
  if ["ProductTree", "Helper", "ProductStatus", "Vulnerability", "Distribution"].contains(
      kind,
    ) &&
    obj.is_empty() {
    out.add("structure", path, "Empty object")
  }
  for key, spec in fields {
    if spec.required && !obj.contains(key) {
      out.add("structure", path + "/" + key, "Missing required property")
    }
  }
  let mut previous = ""
  for key, child in obj {
    let pointer = path + "/" + @base.segment(key)
    if key.lexical_compare(previous) < 0 {
      out.add("6.2.13", pointer, "Property is out of alphabetical order")
    }
    previous = key
    guard fields.get(key) is Some(spec) else {
      out.add("6.2.20", pointer, "Unknown CSAF property")
      continue
    }
    if spec.multiple {
      guard child is Array(elements) else {
        out.add("structure", pointer, "Expected array")
        continue
      }
      if elements.length() < spec.minimum {
        out.add("structure", pointer, "Array below minimum size")
      }
      for index, item in elements {
        let at = pointer + "/" + index.to_string()
        if spec.kind != "String" {
          shape(item, spec.kind, at, out)
        } else if !(item is String(word) && !word.is_empty()) {
          out.add("structure", at, "Expected non-empty string")
        }
      }
    } else if spec.kind == "String" {
      guard child is String(word) else {
        out.add("structure", pointer, "Expected string")
        continue
      }
      if word.length() < spec.minimum ||
        (!spec.choices.is_empty() && !spec.choices.contains(word)) {
        out.add("structure", pointer, "Invalid string value")
      }
      if spec.date && @base.instant(word) is None {
        out.add("structure", pointer, "Invalid timestamp")
      }
    } else {
      shape(child, spec.kind, pointer, out)
    }
  }
}

///|
pub fn parse(
  source : String,
  bounds~ : @base.Limits = @base.limits(),
) -> Result[Advisory, @base.Diagnostic] {
  let root = match @base.decode(source, bounds~) {
    Ok(value) => value
    Err(issue) => return Err(issue)
  }
  let out = @base.report()
  inspect_document(root, "", bounds, out, Map([]))
  for issue in out.diagnostics {
    if issue.severity == "error" {
      return Err(issue)
    }
  }
  Ok(@json.from_json(root)) catch {
    _ => Err(@base.diagnostic("structure", "", "Cannot decode CSAF record"))
  }
}

///|
pub fn validate(
  source : String,
  profile~ : String = "",
  bounds~ : @base.Limits = @base.limits(),
  http_status~ : Map[String, Int32] = Map([]),
) -> @base.Report {
  let out = @base.report()
  match @base.decode(source, bounds~) {
    Err(issue) => out.diagnostics.push(issue)
    Ok(root) => inspect_document(root, profile, bounds, out, http_status)
  }
  out
}
