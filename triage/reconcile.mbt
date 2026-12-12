///|
#derive(ToJson, Eq, Debug)
pub struct Decision {
  asset : String
  vulnerability_id : String
  status : @base.Status
  evidence : Array[@base.VexStatement]
}

///|
pub fn project(
  source : String,
  bounds~ : @base.Limits = @base.limits(),
) -> Result[Array[@base.VexStatement], @base.Diagnostic] {
  match @base.decode(source, bounds~) {
    Err(issue) => Err(issue)
    Ok(Object(obj)) if obj.contains("document") &&
      (obj.contains("statements") || obj.contains("@context")) =>
      Err(@base.diagnostic("format", "", "Ambiguous input format"))
    Ok(Object(obj)) if obj.contains("document") =>
      match @csaf.parse(source, bounds~) {
        Err(issue) => Err(issue)
        Ok(doc) => doc.project()
      }
    Ok(_) =>
      match @openvex.parse(source, bounds~) {
        Err(issue) => Err(issue)
        Ok(doc) => Ok(doc.project())
      }
  }
}

///|
priv struct Ranked {
  instant : String
  key : String
  statement : @base.VexStatement
}

///|
fn rank(left : Ranked, right : Ranked) -> Int32 {
  let by_time = right.instant.lexical_compare(left.instant)
  if by_time == 0 {
    left.key.lexical_compare(right.key)
  } else {
    by_time
  }
}

///|
pub fn reconcile(
  assets : Array[String],
  statements : Array[@base.VexStatement],
) -> Result[Array[Decision], @base.Diagnostic] {
  let limit = @base.diagnostic("limit.triage", "", "Triage budget exceeded")
  if assets.length() > 10000 || statements.length() > 50000 {
    return Err(limit)
  }
  let packages : Map[String, Array[String]] = Map([])
  let names : Map[String, @cpe23.Wfn] = Map([])
  let seen : Map[String, Bool] = Map([])
  for index, asset in assets {
    if seen.contains(asset) {
      continue
    }
    seen[asset] = true
    let invalid = @base.diagnostic(
      "asset",
      "/\{index}",
      "Expected Package URL or non-pattern CPE",
    )
    if @base.purl(asset) is Some(id) {
      packages.get_or_init(id, fn() { [] }).push(asset)
    } else {
      let name = @cpe23.parse(asset) catch { _ => return Err(invalid) }
      ignore(@cpe23.compare_wfn(name, name)) catch {
        _ => return Err(invalid)
      }
      names[asset] = name
    }
  }
  let buckets : Map[(String, String), Array[Ranked]] = Map([])
  let mut remaining = 8388608
  let mut comparisons = 250000
  for item in statements {
    guard @base.instant(item.timestamp) is Some(instant) else {
      return Err(
        @base.diagnostic(
          "timestamp",
          item.pointer,
          "Invalid evidence timestamp",
        ),
      )
    }
    let hits = []
    if @base.purl(item.product) is Some(pkg_id) {
      hits.append(packages.get(pkg_id).unwrap_or([]))
    } else {
      let pattern = @cpe23.parse(item.product) catch {
        _ =>
          return Err(
            @base.diagnostic("identifier", item.pointer, "Invalid CPE or PURL"),
          )
      }
      for asset, name in names {
        comparisons -= 1
        if comparisons < 0 {
          return Err(limit)
        }
        let relation = @cpe23.compare_wfn(pattern, name) catch { _ => continue }
        if relation == Equal || relation == Superset {
          hits.push(asset)
        }
      }
    }
    if hits.is_empty() {
      continue
    }
    let key = @json.to_json(item).stringify()
    let entry : Ranked = { instant, key, statement: item, }
    for asset in hits {
      remaining -= key.length() +
        asset.length() +
        item.vulnerability_id.length() +
        128
      if remaining < 0 {
        return Err(limit)
      }
      buckets
      .get_or_init((asset, item.vulnerability_id), fn() { [] })
      .push(entry)
    }
  }
  let result : Array[Decision] = []
  for pair, records in buckets {
    let (asset, vulnerability_id) = pair
    records.sort_by(rank)
    let newest = records[0]
    let mut status = newest.statement.status
    let evidence = []
    let mut previous = ""
    for record in records {
      if record.key == previous {
        continue
      }
      if record.instant == newest.instant && record.statement.status != status {
        status = Conflict
      }
      previous = record.key
      evidence.push(record.statement)
    }
    result.push({ asset, vulnerability_id, status, evidence, })
  }
  result.sort_by(fn(left, right) {
    let order = left.asset.lexical_compare(right.asset)
    if order != 0 {
      order
    } else {
      left.vulnerability_id.lexical_compare(right.vulnerability_id)
    }
  })
  Ok(result)
}
