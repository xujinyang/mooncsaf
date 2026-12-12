///|
let v3metrics : Map[String, String] = {
  "AV": "NALP",
  "AC": "LH",
  "PR": "NLH",
  "UI": "NR",
  "S": "UC",
  "C": "NLH",
  "I": "NLH",
  "A": "NLH",
  "E": "XUPFH",
  "RL": "XOTWU",
  "RC": "XURC",
  "CR": "XLMH",
  "IR": "XLMH",
  "AR": "XLMH",
  "MAV": "XNALP",
  "MAC": "XLH",
  "MPR": "XNLH",
  "MUI": "XNR",
  "MS": "XUC",
  "MC": "XNLH",
  "MI": "XNLH",
  "MA": "XNLH",
}

///|
let v2metrics : Map[String, String] = {
  "AV": "LAN",
  "AC": "HML",
  "Au": "MSN",
  "C": "NPC",
  "I": "NPC",
  "A": "NPC",
  "E": "ND,U,POC,F,H",
  "RL": "ND,OF,TF,W,U",
  "RC": "ND,UC,UR,C",
  "CDP": "ND,N,L,LM,MH,H",
  "TD": "ND,N,L,M,H",
  "CR": "ND,L,M,H",
  "IR": "ND,L,M,H",
  "AR": "ND,L,M,H",
}

///|
fn metrics(
  vector : String,
  version : String,
  v2 : Bool,
) -> Map[String, String]? {
  let fields : Map[String, String] = Map([])
  let valid = if v2 { v2metrics } else { v3metrics }
  for index, pair in vector.split("/").collect() {
    if index == 0 && !v2 {
      if pair != ("CVSS:" + version)[:] {
        return None
      }
      continue
    }
    guard pair.split_once(":") is Some((name, code)) &&
      valid.get(name.to_owned()) is Some(allowed) &&
      !fields.contains(name.to_owned()) else {
      return None
    }
    if allowed.contains(",") {
      if !allowed.split(",").contains(code) {
        return None
      }
    } else if code.length() != 1 || !allowed.contains(code) {
      return None
    }
    fields[name.to_owned()] = code.to_owned()
  }
  let required = if v2 {
    ["AV", "AC", "Au", "C", "I", "A"]
  } else {
    ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
  }
  if !required.iter().all(fn(key) { fields.contains(key) }) {
    return None
  }
  Some(fields)
}

///|
fn base_score(
  metric : Map[String, String],
  v2 : Bool,
  environment~ : String = "",
) -> Double {
  fn weight(key : String) -> Double {
    let multiplier = if environment == "" {
      1.0
    } else {
      match metric.get(key + "R").unwrap_or("") {
        "L" => 0.5
        "H" => if v2 { 1.51 } else { 1.5 }
        _ => 1.0
      }
    }
    multiplier *
    (match metric[key] {
      "L" => 0.22
      "H" => 0.56
      "P" => 0.275
      "C" => 0.660
      _ => 0.0
    })
  }
  let raw = 1.0 -
    (1.0 - weight("C")) * (1.0 - weight("I")) * (1.0 - weight("A"))
  let impact = if environment == "" {
    raw
  } else if v2 {
    raw.min(10.0 / 10.41)
  } else {
    raw.min(0.915)
  }
  if impact <= 0.0 {
    return 0.0
  }
  if v2 {
    let access = match metric["AV"] {
      "L" => 0.395
      "A" => 0.646
      _ => 1.0
    }
    let complexity = match metric["AC"] {
      "H" => 0.35
      "M" => 0.61
      _ => 0.71
    }
    let auth = match metric["Au"] {
      "M" => 0.45
      "S" => 0.56
      _ => 0.704
    }
    return ((
        0.6 * 10.41 * impact + 0.4 * 20.0 * access * complexity * auth - 1.5
      ) *
      1.176 *
      10.0).round() /
      10.0
  }
  let changed = metric["S"] == "C"
  let damage = if changed && environment == "3.1" {
    7.52 * (impact - 0.029) - 3.25 * @math.pow(impact * 0.9731 - 0.02, 13.0)
  } else if changed {
    7.52 * (impact - 0.029) - 3.25 * @math.pow(impact - 0.02, 15.0)
  } else {
    6.42 * impact
  }
  let access = match metric["AV"] {
    "N" => 0.85
    "A" => 0.62
    "L" => 0.55
    _ => 0.2
  }
  let complexity = if metric["AC"] == "L" { 0.77 } else { 0.44 }
  let privilege = match metric["PR"] {
    "N" => 0.85
    "L" => if changed { 0.68 } else { 0.62 }
    _ => if changed { 0.50 } else { 0.27 }
  }
  let interaction = if metric["UI"] == "N" { 0.85 } else { 0.62 }
  let adjusted = (damage + 8.22 * access * complexity * privilege * interaction) *
    (if changed { 1.08 } else { 1.0 })
  ((adjusted.min(10.0) * 100000.0).round() / 10000.0).ceil() / 10.0
}

///|
fn severity(score : Double) -> String {
  if score == 0.0 {
    "NONE"
  } else if score < 4.0 {
    "LOW"
  } else if score < 7.0 {
    "MEDIUM"
  } else if score < 9.0 {
    "HIGH"
  } else {
    "CRITICAL"
  }
}

///|
fn check_cvss(
  item : Json,
  path : String,
  v2 : Bool,
  fixed : Bool,
  out : @base.Report,
) -> Unit {
  let ver = @base.text(item, "version")
  let label = @base.text(item, "baseSeverity")
  if ver == "3.0" {
    out.add("6.3.2", path + "/version", "CVSS 3.0 instead of 3.1")
  }
  let version_ok = if v2 {
    ver == "2.0"
  } else {
    (ver == "3.1" || ver == "3.0") &&
    ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"].contains(label)
  }
  guard version_ok &&
    @base.field(item, "baseScore") is Number(score, ..) &&
    score >= 0.0 &&
    score <= 10.0 &&
    metrics(@base.text(item, "vectorString"), ver, v2) is Some(metric) else {
    out.add("6.1.8", path, "Invalid CVSS object or vector")
    return
  }
  let computed = base_score(metric, v2)
  if score != computed || (!v2 && label != severity(computed)) {
    out.add(
      "6.1.9",
      path + "/baseScore",
      "CVSS base calculation or severity mismatch",
    )
  }
  explicit_metrics(item, metric, path, v2, out)
  let factor = temporal_factor(metric, v2)
  let temporal = rounded(computed * factor, v2)
  let environmental = environmental_score(metric, ver, factor)
  for (key, value) in [("temporal", temporal), ("environmental", environmental)] {
    if @base.field(item, key + "Score") is Number(actual, ..) && actual != value {
      out.add("6.1.9", path + "/" + key + "Score", "CVSS score mismatch")
    }
    if !v2 &&
      @base.field(item, key + "Severity") is String(actual) &&
      actual != severity(value) {
      out.add("6.1.9", path + "/" + key + "Severity", "CVSS severity mismatch")
    }
  }
  if fixed && environmental != 0.0 {
    out.add("6.2.19", path, "Fixed product without zero environmental score")
  }
}
