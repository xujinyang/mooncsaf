///|
pub struct Product {
  id : String
  identifiers : Map[String, String]
  hashes : Map[String, String]
  subcomponents : Array[Product]
}

///|
pub struct Statement {
  vulnerability : String
  aliases : Array[String]
  products : Array[Product]
  timestamp : String
  status : @base.Status
  justification : String
  impact_statement : String
  action_statement : String
}

///|
pub struct Document {
  id : String
  author : String
  timestamp : String
  version : Int32
  statements : Array[Statement]
}

///|
let justifications : Array[String] = [
  "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
]

///|
fn string_map(
  node : Json,
  key : String,
  path : String,
  out : @base.Report,
) -> Map[String, String] {
  let result : Map[String, String] = Map([])
  let entries = @base.field(node, key)
  if entries is Null {
    return result
  }
  guard entries is Object(obj) else {
    out.add("openvex.product", path + "/" + key, "Expected an identifier map")
    return result
  }
  for name, value in obj {
    if value is String(word) && !word.is_blank() {
      result[name] = word
    } else {
      out.add(
        "openvex.product",
        path + "/" + key + "/" + @base.segment(name),
        "Expected nonempty string",
      )
    }
  }
  result
}

///|
fn check_id(
  key : String,
  value : String,
  path : String,
  out : @base.Report,
) -> Unit {
  if key == "purl" || value.has_prefix("pkg:") {
    if @base.purl(value) is None {
      out.add("openvex.purl", path, "Invalid Package URL")
    }
  } else if key == "cpe23" || key == "cpe22" || value.has_prefix("cpe:") {
    ignore(@cpe23.parse(value)) catch {
      _ => out.add("openvex.cpe", path, "Invalid CPE identifier")
    }
  }
}

///|
fn component(
  node : Json,
  path : String,
  nested : Bool,
  out : @base.Report,
) -> Product {
  let id = @base.text(node, "@id")
  let identifiers = string_map(node, "identifiers", path, out)
  let hashes = string_map(node, "hashes", path, out)
  if id.is_blank() && identifiers.is_empty() && hashes.is_empty() {
    out.add("openvex.product", path, "Product has no identity")
  }
  check_id("@id", id, path + "/@id", out)
  for key, value in identifiers {
    check_id(key, value, path + "/identifiers/" + @base.segment(key), out)
  }
  let subcomponents = []
  if !(@base.field(node, "subcomponents") is Null) {
    if nested || !(@base.field(node, "subcomponents") is Array(_)) {
      out.add(
        "openvex.product",
        path + "/subcomponents",
        "Expected one level of subcomponents",
      )
    } else {
      for index, child in @base.items(node, "subcomponents") {
        subcomponents.push(
          component(child, path + "/subcomponents/\{index}", true, out),
        )
      }
    }
  }
  { id, identifiers, hashes, subcomponents, }
}

///|
fn read_document(
  root : Json,
  bounds : @base.Limits,
  out : @base.Report,
) -> Document {
  let id = @base.text(root, "@id")
  let author = @base.text(root, "author")
  let timestamp = @base.text(root, "timestamp")
  if @base.text(root, "@context") != "https://openvex.dev/ns/v0.2.0" {
    out.add("openvex.context", "/@context", "Expected OpenVEX 0.2.0 context")
  }
  if !id.contains(":") || id.iter().any(fn(ch) { ch.is_whitespace() }) {
    out.add("openvex.id", "/@id", "Expected document IRI")
  }
  if author.is_blank() {
    out.add("openvex.author", "/author", "Author required")
  }
  if @base.instant(timestamp) is None {
    out.add("openvex.timestamp", "/timestamp", "Invalid timestamp")
  }
  if !(@base.field(root, "last_updated") is Null) &&
    @base.instant(@base.text(root, "last_updated")) is None {
    out.add("openvex.timestamp", "/last_updated", "Invalid update timestamp")
  }
  let version = if @base.field(root, "version") is Number(num, ..) &&
    num >= 1.0 &&
    num <= 2147483647.0 &&
    num.round() == num {
    num.to_int()
  } else {
    out.add("openvex.version", "/version", "Expected positive integer")
    0
  }
  let records = @base.items(root, "statements")
  let statements : Array[Statement] = []
  if records.is_empty() {
    out.add(
      "openvex.statements", "/statements", "At least one statement required",
    )
  }
  let mut count = 0
  for index, item in records {
    let path = "/statements/\{index}"
    if index >= bounds.vulnerabilities {
      out.add("limit.statements", path, "Too many statements")
      break
    }
    let vuln = @base.field(item, "vulnerability")
    let vulnerability = @base.text(vuln, "name")
    let aliases = @base.strings(vuln, "aliases")
    if vulnerability.is_blank() {
      out.add(
        "openvex.vulnerability",
        path + "/vulnerability/name",
        "Missing name",
      )
    }
    let when = if @base.field(item, "timestamp") is Null {
      timestamp
    } else {
      @base.text(item, "timestamp")
    }
    if @base.instant(when) is None {
      out.add(
        "openvex.timestamp",
        path + "/timestamp",
        "Invalid effective timestamp",
      )
    }
    for key in ["last_updated", "action_statement_timestamp"] {
      if !(@base.field(item, key) is Null) &&
        @base.instant(@base.text(item, key)) is None {
        out.add("openvex.timestamp", path + "/" + key, "Invalid timestamp")
      }
    }
    let products = []
    for pos, entry in @base.items(item, "products") {
      count += 1 + @base.items(entry, "subcomponents").length()
      if count > bounds.products {
        out.add("limit.products", path + "/products", "Too many products")
        break
      }
      products.push(component(entry, path + "/products/\{pos}", false, out))
    }
    if products.is_empty() {
      out.add(
        "openvex.products",
        path + "/products",
        "Standalone statement requires products",
      )
    }
    let justification = @base.text(item, "justification")
    let impact_statement = @base.text(item, "impact_statement")
    let action_statement = @base.text(item, "action_statement")
    for key in ["justification", "impact_statement", "action_statement"] {
      if !(@base.field(item, key) is Null) && @base.text(item, key).is_blank() {
        out.add("openvex.text", path + "/" + key, "Expected nonempty string")
      }
    }
    let status : @base.Status = match @base.text(item, "status") {
      "affected" => Affected
      "not_affected" => NotAffected
      "fixed" => Fixed
      "under_investigation" => UnderInvestigation
      _ => {
        out.add("openvex.status", path + "/status", "Unknown status")
        continue
      }
    }
    if status == NotAffected &&
      justification.is_blank() &&
      impact_statement.is_blank() {
      out.add(
        "openvex.impact",
        path + "/impact_statement",
        "Provide a justification or impact statement",
      )
    }
    if !justification.is_empty() &&
      (status != NotAffected || !justifications.contains(justification)) {
      out.add(
        "openvex.justification",
        path + "/justification",
        "Unknown or misplaced justification",
      )
    }
    if status == Affected && action_statement.is_blank() {
      out.add(
        "openvex.action",
        path + "/action_statement",
        "Affected product needs an action statement",
      )
    }
    statements.push({
      vulnerability,
      aliases,
      products,
      timestamp: when,
      status,
      justification,
      impact_statement,
      action_statement,
    })
  }
  { id, author, timestamp, version, statements, }
}

///|
pub fn validate(
  source : String,
  bounds~ : @base.Limits = @base.limits(),
) -> @base.Report {
  let out = @base.report()
  match @base.decode(source, bounds~) {
    Err(issue) => out.diagnostics.push(issue)
    Ok(root) => ignore(read_document(root, bounds, out))
  }
  out
}

///|
pub fn parse(
  source : String,
  bounds~ : @base.Limits = @base.limits(),
) -> Result[Document, @base.Diagnostic] {
  let out = @base.report()
  match @base.decode(source, bounds~) {
    Err(issue) => Err(issue)
    Ok(root) => {
      let doc = read_document(root, bounds, out)
      if out.diagnostics.get(0) is Some(issue) {
        Err(issue)
      } else {
        Ok(doc)
      }
    }
  }
}

///|
pub fn Document::project(self : Document) -> Array[@base.VexStatement] {
  let result : Array[@base.VexStatement] = []
  for index, item in self.statements {
    for pos, product in item.products {
      let seen : Map[String, Bool] = Map([])
      for key in ["@id", "purl", "cpe23", "cpe22"] {
        let value = if key == "@id" {
          product.id
        } else {
          product.identifiers.get(key).unwrap_or("")
        }
        if seen.contains(value) ||
          !(value.has_prefix("pkg:") || value.has_prefix("cpe:")) {
          continue
        }
        seen[value] = true
        result.push({
          format: "openvex",
          document_id: self.id,
          publisher: self.author,
          timestamp: item.timestamp,
          pointer: "/statements/\{index}",
          product: value,
          product_path: "/statements/\{index}/products/\{pos}",
          vulnerability_id: item.vulnerability,
          status: item.status,
          justification: item.justification,
          impact_statement: item.impact_statement,
          action_statement: item.action_statement,
        })
      }
    }
  }
  result
}
