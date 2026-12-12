///|
let v2fields : Map[String, (String, Map[String, String])] = {
  "accessComplexity": ("AC", { "HIGH": "H", "MEDIUM": "M", "LOW": "L" }),
  "accessVector": (
    "AV",
    { "NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L" },
  ),
  "authentication": ("Au", { "MULTIPLE": "M", "SINGLE": "S", "NONE": "N" }),
  "availabilityImpact": ("A", { "NONE": "N", "PARTIAL": "P", "COMPLETE": "C" }),
  "availabilityRequirement": (
    "AR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "ND" },
  ),
  "collateralDamagePotential": (
    "CDP",
    {
      "NONE": "N",
      "LOW": "L",
      "LOW_MEDIUM": "LM",
      "MEDIUM_HIGH": "MH",
      "HIGH": "H",
      "NOT_DEFINED": "ND",
    },
  ),
  "confidentialityImpact": (
    "C",
    { "NONE": "N", "PARTIAL": "P", "COMPLETE": "C" },
  ),
  "confidentialityRequirement": (
    "CR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "ND" },
  ),
  "exploitability": (
    "E",
    {
      "UNPROVEN": "U",
      "PROOF_OF_CONCEPT": "POC",
      "FUNCTIONAL": "F",
      "HIGH": "H",
      "NOT_DEFINED": "ND",
    },
  ),
  "integrityImpact": ("I", { "NONE": "N", "PARTIAL": "P", "COMPLETE": "C" }),
  "integrityRequirement": (
    "IR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "ND" },
  ),
  "remediationLevel": (
    "RL",
    {
      "OFFICIAL_FIX": "OF",
      "TEMPORARY_FIX": "TF",
      "WORKAROUND": "W",
      "UNAVAILABLE": "U",
      "NOT_DEFINED": "ND",
    },
  ),
  "reportConfidence": (
    "RC",
    {
      "UNCONFIRMED": "UC",
      "UNCORROBORATED": "UR",
      "CONFIRMED": "C",
      "NOT_DEFINED": "ND",
    },
  ),
  "targetDistribution": (
    "TD",
    { "NONE": "N", "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "ND" },
  ),
}

///|
let v3fields : Map[String, (String, Map[String, String])] = {
  "attackComplexity": ("AC", { "HIGH": "H", "LOW": "L" }),
  "attackVector": (
    "AV",
    { "NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P" },
  ),
  "availabilityImpact": ("A", { "NONE": "N", "LOW": "L", "HIGH": "H" }),
  "availabilityRequirement": (
    "AR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "confidentialityImpact": ("C", { "NONE": "N", "LOW": "L", "HIGH": "H" }),
  "confidentialityRequirement": (
    "CR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "exploitCodeMaturity": (
    "E",
    {
      "UNPROVEN": "U",
      "PROOF_OF_CONCEPT": "P",
      "FUNCTIONAL": "F",
      "HIGH": "H",
      "NOT_DEFINED": "X",
    },
  ),
  "integrityImpact": ("I", { "NONE": "N", "LOW": "L", "HIGH": "H" }),
  "integrityRequirement": (
    "IR",
    { "LOW": "L", "MEDIUM": "M", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "modifiedAttackComplexity": (
    "MAC",
    { "HIGH": "H", "LOW": "L", "NOT_DEFINED": "X" },
  ),
  "modifiedAttackVector": (
    "MAV",
    {
      "NETWORK": "N",
      "ADJACENT_NETWORK": "A",
      "LOCAL": "L",
      "PHYSICAL": "P",
      "NOT_DEFINED": "X",
    },
  ),
  "modifiedAvailabilityImpact": (
    "MA",
    { "NONE": "N", "LOW": "L", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "modifiedConfidentialityImpact": (
    "MC",
    { "NONE": "N", "LOW": "L", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "modifiedIntegrityImpact": (
    "MI",
    { "NONE": "N", "LOW": "L", "HIGH": "H", "NOT_DEFINED": "X" },
  ),
  "modifiedPrivilegesRequired": (
    "MPR",
    { "HIGH": "H", "LOW": "L", "NONE": "N", "NOT_DEFINED": "X" },
  ),
  "modifiedScope": (
    "MS",
    { "UNCHANGED": "U", "CHANGED": "C", "NOT_DEFINED": "X" },
  ),
  "modifiedUserInteraction": (
    "MUI",
    { "NONE": "N", "REQUIRED": "R", "NOT_DEFINED": "X" },
  ),
  "privilegesRequired": ("PR", { "HIGH": "H", "LOW": "L", "NONE": "N" }),
  "remediationLevel": (
    "RL",
    {
      "OFFICIAL_FIX": "O",
      "TEMPORARY_FIX": "T",
      "WORKAROUND": "W",
      "UNAVAILABLE": "U",
      "NOT_DEFINED": "X",
    },
  ),
  "reportConfidence": (
    "RC",
    { "UNKNOWN": "U", "REASONABLE": "R", "CONFIRMED": "C", "NOT_DEFINED": "X" },
  ),
  "scope": ("S", { "UNCHANGED": "U", "CHANGED": "C" }),
  "userInteraction": ("UI", { "NONE": "N", "REQUIRED": "R" }),
}

///|
fn explicit_metrics(
  item : Json,
  metric : Map[String, String],
  path : String,
  v2 : Bool,
  out : @base.Report,
) -> Unit {
  guard item is Object(obj) else { return }
  let fields = if v2 { v2fields } else { v3fields }
  let mut previous = ""
  for field, raw in obj {
    let at = path + "/" + @base.segment(field)
    if field.lexical_compare(previous) < 0 {
      out.add("6.2.13", at, "CVSS property out of order")
    }
    previous = field
    if field == "version" || field == "vectorString" {
      continue
    }
    if ["baseScore", "temporalScore", "environmentalScore"].contains(field) {
      if !(raw is Number(score, ..) && score >= 0.0 && score <= 10.0) {
        out.add("6.1.8", at, "Invalid score")
      }
      continue
    }
    if !v2 &&
      ["baseSeverity", "temporalSeverity", "environmentalSeverity"].contains(
        field,
      ) {
      if !(raw is String(label) &&
        ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"].contains(label)) {
        out.add("6.1.8", at, "Invalid severity")
      }
      continue
    }
    guard fields.get(field) is Some((key, options)) else {
      out.add("6.2.20", at, "Unknown CVSS property")
      continue
    }
    guard raw is String(value) && options.get(value) is Some(code) else {
      out.add("6.1.8", at, "Invalid CVSS metric value")
      continue
    }
    if metric.get(key) is Some(expected) && expected != code {
      out.add("6.1.10", at, "CVSS metric contradicts vector")
    } else {
      metric[key] = code
    }
  }
}

///|
fn temporal_factor(metric : Map[String, String], v2 : Bool) -> Double {
  let maturity = match metric.get("E").unwrap_or("") {
    "U" => if v2 { 0.85 } else { 0.91 }
    "POC" => 0.9
    "P" => 0.94
    "F" => if v2 { 0.95 } else { 0.97 }
    _ => 1.0
  }
  let remediation = match metric.get("RL").unwrap_or("") {
    "OF" => 0.87
    "O" => 0.95
    "TF" => 0.90
    "T" => 0.96
    "W" => if v2 { 0.95 } else { 0.97 }
    _ => 1.0
  }
  let confidence = match metric.get("RC").unwrap_or("") {
    "UC" => 0.90
    "UR" => 0.95
    "U" => 0.92
    "R" => 0.96
    _ => 1.0
  }
  maturity * remediation * confidence
}

///|
fn rounded(score : Double, v2 : Bool) -> Double {
  if v2 {
    (score * 10.0).round() / 10.0
  } else {
    ((score * 100000.0).round() / 10000.0).ceil() / 10.0
  }
}

///|
fn environmental_score(
  metric : Map[String, String],
  version : String,
  factor : Double,
) -> Double {
  let v2 = version == "2.0"
  let adjusted = metric.copy()
  if !v2 {
    for key in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] {
      if metric.get("M" + key) is Some(code) && code != "X" {
        adjusted[key] = code
      }
    }
  }
  let temporal = rounded(
    base_score(adjusted, v2, environment=version) * factor,
    v2,
  )
  if !v2 {
    return temporal
  }
  let collateral = match metric.get("CDP").unwrap_or("") {
    "L" => 0.1
    "LM" => 0.3
    "MH" => 0.4
    "H" => 0.5
    _ => 0.0
  }
  let target = match metric.get("TD").unwrap_or("") {
    "N" => 0.0
    "L" => 0.25
    "M" => 0.75
    _ => 1.0
  }
  rounded((temporal + (10.0 - temporal) * collateral) * target, true)
}
