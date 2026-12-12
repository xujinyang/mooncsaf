///|
priv struct Projection {
  products : Map[String, Product]
  groups : Map[String, Array[String]]
  relations : Map[String, Relationship]
  mut budget : Int32
}

///|
fn Projection::collect(self : Projection, branches : Array[Branch]) -> Unit {
  let pending = branches.copy()
  while pending.pop() is Some(branch) {
    if branch.product is Some(product) {
      self.products[product.product_id] = product
    }
    if branch.branches is Some(children) {
      pending.append(children)
    }
  }
}

///|
fn Projection::subjects(
  self : Projection,
  product_id : String,
) -> Result[(String, Array[String]), @base.Diagnostic] {
  let chain = []
  let seen : Map[String, Bool] = Map([])
  for current = product_id {
    if seen.contains(current) {
      return Err(
        @base.diagnostic(
          "6.1.3", "/product_tree/relationships", "Cyclic relationship",
        ),
      )
    }
    if chain.length() >= 64 || self.budget <= 0 {
      return Err(
        @base.diagnostic(
          "limit.relationships", "/product_tree/relationships", "Expansion budget exhausted",
        ),
      )
    }
    self.budget -= 1
    seen[current] = true
    chain.push(current)
    let ids = []
    if self.products.get(current) is Some(product) &&
      product.product_identification_helper is Some(helper) {
      if helper.purl is Some(purl) {
        ids.push(purl)
      }
      if helper.cpe is Some(cpe) {
        ids.push(cpe)
      }
    }
    if !ids.is_empty() {
      return Ok((chain.join(" / "), ids))
    }
    guard self.relations.get(current) is Some(rel) else {
      return Ok((chain.join(" / "), []))
    }
    chain.push(rel.category + ":" + rel.relates_to_product_reference)
    continue rel.product_reference
  }
}

///|
priv struct EvidenceText {
  reasons : Array[String]
  impacts : Array[String]
  actions : Array[String]
}

///|
fn empty_text() -> EvidenceText {
  { reasons: [], impacts: [], actions: [], }
}

///|
fn Projection::attach(
  self : Projection,
  notes : Map[String, EvidenceText],
  ids : Array[String]?,
  groups : Array[String]?,
  kind : String,
  value : String,
) -> Bool {
  let targets : Map[String, Bool] = Map([])
  for pid in ids.unwrap_or([]) {
    targets[pid] = true
  }
  for group in groups.unwrap_or([]) {
    let members = self.groups.get(group).unwrap_or([])
    if members.length() > self.budget {
      return false
    }
    self.budget -= members.length()
    for pid in members {
      targets[pid] = true
    }
  }
  for pid, _ in targets {
    let note = notes.get_or_init(pid, empty_text)
    match kind {
      "flag" => note.reasons.push(value)
      "impact" => note.impacts.push(value)
      _ => note.actions.push(value)
    }
  }
  true
}

///|
pub fn Advisory::project(
  self : Advisory,
) -> Result[Array[@base.VexStatement], @base.Diagnostic] {
  guard self.document.category == "csaf_vex" && self.product_tree is Some(tree) else {
    return Err(
      @base.diagnostic(
        "profile", "/document/category", "Only csaf_vex supplies triage evidence",
      ),
    )
  }
  let graph : Projection = {
    products: Map([]),
    groups: Map([]),
    relations: Map([]),
    budget: 200000,
  }
  graph.collect(tree.branches.unwrap_or([]))
  for product in tree.full_product_names.unwrap_or([]) {
    graph.products[product.product_id] = product
  }
  for group in tree.product_groups.unwrap_or([]) {
    graph.groups[group.group_id] = group.product_ids
  }
  for rel in tree.relationships.unwrap_or([]) {
    let key = rel.full_product_name.product_id
    graph.products[key] = rel.full_product_name
    graph.relations[key] = rel
  }
  let result : Array[@base.VexStatement] = []
  let mut remaining = 8388608
  for index, vuln in self.vulnerabilities.unwrap_or([]) {
    let path = "/vulnerabilities/\{index}"
    let limit = @base.diagnostic(
      "limit.projection", path, "Evidence expansion too large",
    )
    let key = match (vuln.cve, vuln.ids) {
      (Some(cve), _) => cve
      (_, Some([first, ..])) => first.text
      _ => return Err(@base.diagnostic("6.1.27.8", path, "Missing identifier"))
    }
    let notes : Map[String, EvidenceText] = Map([])
    for flag in vuln.flags.unwrap_or([]) {
      if !graph.attach(
          notes,
          flag.product_ids,
          flag.group_ids,
          "flag",
          flag.label,
        ) {
        return Err(limit)
      }
    }
    for threat in vuln.threats.unwrap_or([]) {
      if threat.category == "impact" &&
        !graph.attach(
          notes,
          threat.product_ids,
          threat.group_ids,
          "impact",
          threat.details,
        ) {
        return Err(limit)
      }
    }
    for item in vuln.remediations.unwrap_or([]) {
      if !graph.attach(
          notes,
          item.product_ids,
          item.group_ids,
          "action",
          item.details,
        ) {
        return Err(limit)
      }
    }
    guard vuln.product_status is Some(status) else {
      return Err(@base.diagnostic("6.1.27.7", path, "Missing product status"))
    }
    let states = [
      ("known_affected", status.known_affected, @base.Affected),
      ("known_not_affected", status.known_not_affected, @base.NotAffected),
      ("fixed", status.fixed, @base.Fixed),
      (
        "under_investigation",
        status.under_investigation,
        @base.UnderInvestigation,
      ),
    ]
    for (field, ids, state) in states {
      for pos, pid in ids.unwrap_or([]) {
        let note = notes.get(pid).unwrap_or(empty_text())
        let (product_path, subjects) = match graph.subjects(pid) {
          Ok(found) => found
          Err(issue) => return Err(issue)
        }
        for product in subjects {
          for text in [note.reasons, note.impacts, note.actions] {
            for value in text {
              remaining -= value.length() + 1
              if remaining < 0 {
                return Err(limit)
              }
            }
          }
          remaining -= product_path.length() +
            product.length() +
            key.length() +
            self.document.tracking.id.length() +
            self.document.publisher.name.length() +
            256
          if remaining < 0 {
            return Err(limit)
          }
          result.push({
            format: "csaf_vex",
            document_id: self.document.tracking.id,
            publisher: self.document.publisher.name,
            timestamp: self.document.tracking.current_release_date,
            pointer: path + "/product_status/\{field}/\{pos}",
            product,
            product_path,
            vulnerability_id: key,
            status: state,
            justification: note.reasons.join("; "),
            impact_statement: note.impacts.join("; "),
            action_statement: note.actions.join("; "),
          })
        }
      }
    }
  }
  Ok(result)
}
