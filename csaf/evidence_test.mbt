///|
fn check_digests(
  files : Array[Array[String]],
  expected : Array[(String, Int32, Int32)],
) -> Unit raise {
  let hashes : Array[Json] = []
  for index, algorithms in files {
    let entries : Array[Json] = []
    for pos, algorithm in algorithms {
      let width = match algorithm {
        "md5" => 32
        "sha1" => 40
        _ => 64
      }
      let digit = if pos == 0 { "a" } else { "b" }
      entries.push({
        "algorithm": Json::string(algorithm),
        "value": Json::string(digit.repeat(width)),
      })
    }
    hashes.push({
      "file_hashes": Json::array(entries),
      "filename": Json::string("part-\{index}.bin"),
    })
  }
  let tree : Json = {
    "full_product_names": [
      {
        "name": "Synthetic device",
        "product_id": "local-device",
        "product_identification_helper": { "hashes": Json::array(hashes) },
      },
    ],
  }
  let source = sample.replace(
    old="{\"document\"",
    new="{\"product_tree\":" + tree.stringify() + ",\"document\"",
  )
  let report = @csaf.validate(source)
  let found : Array[(String, String)] = []
  for item in report.diagnostics {
    if item.severity == "error" || item.rule == "6.2.8" || item.rule == "6.2.9" {
      found.push((item.rule, item.pointer))
    }
  }
  let prefix = "/product_tree/full_product_names/0/product_identification_helper/hashes"
  let wanted : Array[(String, String)] = []
  for item in expected {
    let (rule, file, pos) = item
    wanted.push((rule, "\{prefix}/\{file}/file_hashes/\{pos}/algorithm"))
  }
  assert_eq(found, wanted)
  assert_eq(
    report.valid(),
    !expected.iter().any(fn(item) { item.0 == "6.1.25" }),
  )
}

///|
test "one weak digest is not a duplicate" {
  check_digests([["md5"]], [("6.2.8", 0, 0)])
  check_digests([["sha1"]], [("6.2.9", 0, 0)])
}

///|
test "two values for the same algorithm are still weak-only and repeated" {
  for (weak, rule) in [("md5", "6.2.8"), ("sha1", "6.2.9")] {
    check_digests([[weak, weak]], [("6.1.25", 0, 1), (rule, 0, 1)])
  }
}

///|
test "a distinct algorithm in the same list works in either order" {
  for weak in ["md5", "sha1"] {
    check_digests([[weak, "sha256"]], [])
    check_digests([["sha256", weak]], [])
  }
}

///|
test "separate files can reuse an algorithm and get independent warnings" {
  for (weak, rule) in [("md5", "6.2.8"), ("sha1", "6.2.9")] {
    check_digests([[weak], [weak]], [(rule, 0, 0), (rule, 1, 0)])
  }
}

///|
test "a stronger companion does not mask another file's duplicate" {
  for (weak, rule) in [("md5", "6.2.8"), ("sha1", "6.2.9")] {
    check_digests([[weak, "sha256"], [weak, weak]], [
      ("6.1.25", 1, 1),
      (rule, 1, 1),
    ])
  }
}

///|
test "non-self HTTP evidence: success, failure and unobserved are offline inputs" {
  let source = sample.replace(
    old="\"category\":\"csaf_base\"",
    new="\"acknowledgments\":[{\"summary\":\"Credit\",\"urls\":[\"https://example.org/credit\"]}],\"category\":\"csaf_base\"",
  )
  let unknown = @csaf.validate(source)
  assert_true(unknown.valid())
  assert_false(
    unknown.diagnostics.iter().any(fn(item) { item.rule == "6.3.6" }),
  )
  let unrelated = @csaf.validate(source, http_status={
    "https://example.org/other": 404,
  })
  assert_eq(unrelated.diagnostics, unknown.diagnostics)
  for code in [200, 204, 299, 301, 399, 199, 400, 404, 503] {
    let report = @csaf.validate(source, http_status={
      "https://example.org/credit": code,
    })
    assert_true(report.valid())
    let findings = report.diagnostics.filter(fn(item) { item.rule == "6.3.6" })
    if code >= 200 && code < 400 {
      assert_eq(findings.length(), 0)
    } else {
      assert_eq(findings.length(), 1)
      assert_eq(findings[0].severity, "info")
      assert_eq(findings[0].pointer, "/document/acknowledgments/0/urls/0")
    }
  }
}
