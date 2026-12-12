///|
let profiles : Array[String] = [
  "csaf_base", "csaf_security_incident_response", "csaf_informational_advisory",
  "csaf_security_advisory", "csaf_vex",
]

///|
fn filename(id : String) -> String {
  let out = StringBuilder()
  let mut replacement = false
  for ch in id.to_lower() {
    if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '+' || ch == '-' {
      out.write_char(ch)
      replacement = false
    } else if !replacement {
      out.write_char('_')
      replacement = true
    }
  }
  out.to_string() + ".json"
}

///|
fn check_meta(meta : Json, category : String, out : @base.Report) -> Unit {
  let lang = @base.text(meta, "lang")
  let original = @base.text(meta, "source_lang")
  if lang == "" {
    out.add("6.2.12", "/document/lang", "Document language missing")
  } else {
    language(lang, "/document/lang", out)
  }
  if !original.is_empty() {
    language(original, "/document/source_lang", out)
    if lang.to_lower() == original.to_lower() {
      out.add(
        "6.1.28", "/document/source_lang", "Source and target language coincide",
      )
    }
  } else if @base.text(@base.field(meta, "publisher"), "category") ==
    "translator" {
    out.add(
      "6.1.15", "/document/source_lang", "Translator requires source language",
    )
  }
  let label = @base.text(
    @base.field(@base.field(meta, "distribution"), "tlp"),
    "label",
  )
  if !["WHITE", "GREEN", "AMBER", "RED"].contains(label) {
    out.add(
      "6.2.10", "/document/distribution/tlp/label", "Missing or invalid TLP",
    )
  }
  let tracking = @base.field(meta, "tracking")
  history(tracking, out)
  let suffix = "/" + filename(@base.text(tracking, "id"))
  let refs = @base.items(meta, "references")
  if !refs
    .iter()
    .any(fn(item) {
      let url = @base.text(item, "url")
      @base.text(item, "category") == "self" &&
      url.has_prefix("https://") &&
      url.has_suffix(suffix)
    }) {
    out.add("6.2.11", "/document/references", "No canonical self URL")
  }
  if !profiles.contains(category) {
    let normalized = String::from_iter(
      category
      .to_lower()
      .iter()
      .filter(fn(ch) { !ch.is_whitespace() && ch != '-' && ch != '_' }),
    )
    if category.to_lower().has_prefix("csaf_") ||
      profiles[1:]
      .iter()
      .any(fn(name) {
        let compact = name.replace_all(old="_", new="")
        normalized == compact || normalized == compact[4:].to_owned()
      }) {
      out.add(
        "6.1.26", "/document/category", "Reserved or ambiguous profile name",
      )
    }
  }
}

///|
fn inspect_document(
  root : Json,
  requested : String,
  bounds : @base.Limits,
  out : @base.Report,
  http_status : Map[String, Int32],
) -> Unit {
  let vulns = @base.items(root, "vulnerabilities")
  if vulns.length() > bounds.vulnerabilities {
    out.add(
      "limit.vulnerabilities", "/vulnerabilities", "Too many vulnerabilities",
    )
    return
  }
  shape(root, "Advisory", "", out)
  let meta = @base.field(root, "document")
  let declared = @base.text(meta, "category")
  check_meta(meta, declared, out)
  if !requested.is_empty() &&
    (
      !profiles.contains(requested) ||
      (requested != "csaf_base" && requested != declared)
    ) {
    out.add(
      "profile", "/document/category", "Unknown or mismatched requested profile",
    )
  }
  let profile = if requested != "" &&
    requested != "csaf_base" &&
    profiles.contains(requested) {
    requested
  } else {
    declared
  }
  let vex = profile == "csaf_vex"
  let advisory = profile == "csaf_security_advisory"
  let tree = @base.field(root, "product_tree")
  if profile == "csaf_informational_advisory" ||
    profile == "csaf_security_incident_response" {
    if !@base.items(meta, "notes")
      .iter()
      .any(fn(note) {
        ["description", "details", "general", "summary"].contains(
          @base.text(note, "category"),
        )
      }) {
      out.add("6.1.27.1", "/document/notes", "Missing descriptive note")
    }
    if !@base.items(meta, "references")
      .iter()
      .any(fn(item) { @base.text(item, "category") == "external" }) {
      out.add("6.1.27.2", "/document/references", "Missing external reference")
    }
    if profile == "csaf_informational_advisory" &&
      !(@base.field(root, "vulnerabilities") is Null) {
      out.add(
        "6.1.27.3", "/vulnerabilities", "Informational advisories exclude vulnerabilities",
      )
    }
  }
  if vex || advisory {
    if tree is Null {
      out.add("6.1.27.4", "/product_tree", "Required product tree missing")
    }
    if vulns.is_empty() {
      out.add(
        "6.1.27.11", "/vulnerabilities", "Required vulnerabilities missing",
      )
    }
  }
  let graph = catalog(tree, bounds, out)
  let cves : Map[String, Bool] = Map([])
  for index, vuln in vulns {
    let path = "/vulnerabilities/\{index}"
    let cve = @base.text(vuln, "cve")
    if cve.is_empty() {
      out.add("6.3.3", path + "/cve", "Missing CVE")
    } else {
      if !is_cve(cve) {
        out.add("structure", path + "/cve", "Invalid CVE syntax")
      }
      if cves.contains(cve) {
        out.add("6.1.23", path + "/cve", "Repeated CVE")
      }
      cves[cve] = true
    }
    let cwe = @base.field(vuln, "cwe")
    if cwe is Null {
      out.add("6.3.4", path + "/cwe", "Missing CWE")
    } else if !matches_cwe(@base.text(cwe, "id"), @base.text(cwe, "name")) {
      out.add(
        "6.1.11",
        path + "/cwe",
        "Unrecognized CWE ID/name pair in snapshot",
      )
    }
    for pos, item in @base.items(vuln, "ids") {
      if is_cve(@base.text(item, "text")) {
        out.add("6.2.17", path + "/ids/\{pos}/text", "Use the cve field")
      }
    }
    if (advisory || vex) && @base.items(vuln, "notes").is_empty() {
      out.add("6.1.27.5", path + "/notes", "Missing vulnerability notes")
    }
    if advisory && @base.field(vuln, "product_status") is Null {
      out.add("6.1.27.6", path + "/product_status", "Missing product status")
    }
    if vex && cve == "" && @base.items(vuln, "ids").is_empty() {
      out.add("6.1.27.8", path, "Missing vulnerability identifier")
    }
    check_vulnerability(vuln, path, graph, vex)
  }
  if profile != "csaf_informational_advisory" {
    for key, path in graph.definitions {
      if !graph.used.contains(key) {
        out.add("6.2.1", path + "/product_id", "Unused product ID")
      }
    }
  }
  let lang = @base.text(meta, "lang").to_lower()
  let english = lang == "en" || lang.has_prefix("en-")
  if lang != "" && !english {
    out.add("6.3.8", "/document/lang", "No spelling lexicon for this language")
  }
  audit_text(root, "", english, http_status, out)
}

///|
fn is_cve(word : String) -> Bool {
  let parts = word.split("-").collect()
  parts.length() == 3 &&
  parts[0] == "CVE" &&
  parts[1].length() == 4 &&
  @base.digits(parts[1]) &&
  parts[2].length() >= 4 &&
  @base.digits(parts[2])
}
