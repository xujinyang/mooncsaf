///|
let sample = "{\"document\":{\"category\":\"csaf_base\",\"csaf_version\":\"2.0\",\"publisher\":{\"category\":\"vendor\",\"name\":\"Example\",\"namespace\":\"https://example.org\"},\"title\":\"Product notice\",\"tracking\":{\"current_release_date\":\"2026-03-01T10:00:00Z\",\"id\":\"notice-1\",\"initial_release_date\":\"2026-03-01T10:00:00Z\",\"revision_history\":[{\"date\":\"2026-03-01T10:00:00Z\",\"number\":\"1\",\"summary\":\"Initial release\"}],\"status\":\"final\",\"version\":\"1\"}}}"

///|
fn has(source : String, rule : String) -> Bool {
  @csaf.validate(source).diagnostics.iter().any(fn(item) { item.rule == rule })
}

///|
test "strong model, structural validity and alphabetical keys" {
  guard @csaf.parse(sample) is Ok(doc) else { fail("base document rejected") }
  assert_eq(doc.document.publisher.ns, "https://example.org")
  assert_eq(doc.document.tracking.revision_history[0].number, "1")
  assert_false(has(sample, "6.2.13"))
  assert_true(has(sample.replace(old="\"title\"", new="\"a/b~\""), "6.2.20"))
  assert_true(has(sample.replace(old="2.0\"", new="2.1\""), "structure"))
  assert_false(@csaf.validate(sample, profile="alien").valid())
  for
    (category, rule) in [
      ("csaf_security_incident_response", "6.1.27.2"),
      ("csaf_security_advisory", "6.1.27.11"),
      ("csaf_informational_advisory", "6.1.27.1"),
      ("csaf_vex", "6.1.27.4"),
      ("CSAF Security Advisory", "6.1.26"),
    ] {
    assert_true(has(sample.replace(old="csaf_base", new=category), rule))
  }
}

///|
test "prefix truncation, duplicate keys and configured limits fail closed" {
  for index in 0..<sample.length() {
    assert_false(@csaf.validate(sample[:index].to_owned()).valid())
  }
  let tree = "{\"document\":{\"category\":\"csaf_vex\",\"csaf_version\":\"2.0\",\"publisher\":{\"category\":\"vendor\",\"name\":\"Example\",\"namespace\":\"https://example.org\"},\"title\":\"Product notice\",\"tracking\":{\"current_release_date\":\"2026-03-01T10:00:00Z\",\"id\":\"notice-1\",\"initial_release_date\":\"2026-03-01T10:00:00Z\",\"revision_history\":[{\"date\":\"2026-03-01T10:00:00Z\",\"number\":\"1\",\"summary\":\"Initial release\"}],\"status\":\"final\",\"version\":\"1\"}},\"product_tree\":{\"full_product_names\":[{\"name\":\"Widget\",\"product_id\":\"app\",\"product_identification_helper\":{\"purl\":\"pkg:generic/widget@1.0\"}},{\"name\":\"Runtime\",\"product_id\":\"platform\",\"product_identification_helper\":{\"cpe\":\"cpe:/o:example:runtime:2.0\"}}],\"product_groups\":[{\"group_id\":\"bundle\",\"product_ids\":[\"combined\",\"platform\"]}],\"relationships\":[{\"category\":\"installed_on\",\"full_product_name\":{\"name\":\"Widget on Runtime\",\"product_id\":\"combined\"},\"product_reference\":\"app\",\"relates_to_product_reference\":\"platform\"}]},\"vulnerabilities\":[{\"ids\":[{\"system_name\":\"Example\",\"text\":\"DEMO-1\"}],\"notes\":[{\"category\":\"description\",\"text\":\"Example publisher status.\"}],\"product_status\":{\"known_not_affected\":[\"combined\"]},\"flags\":[{\"group_ids\":[\"bundle\"],\"label\":\"component_not_present\"}]}]}"
  for
    bounds in [
      @base.limits(products=1),
      @base.limits(vulnerabilities=0),
      @base.limits(nodes=10),
      @base.limits(bytes=12),
      @base.limits(depth=2),
    ] {
    assert_true(
      @csaf.parse(tree, bounds~) is Err(issue) &&
      issue.rule.has_prefix("limit."),
    )
  }
  let deep = sample.replace(
    old="{\"document\"",
    new="{\"product_tree\":{\"branches\":[{\"category\":\"vendor\",\"name\":\"A\",\"product\":{\"name\":\"A\",\"product_id\":\"P\"}}]},\"document\"",
  )
  assert_true(
    @csaf.parse(deep, bounds=@base.limits(branches=0)) is Err(issue) &&
    issue.rule == "limit.branches",
  )
}

///|
test "offline HTTP evidence never infers success from missing observations" {
  let url = "https://example.org"
  let report = @csaf.validate(sample, http_status={ "https://example.org": 404 })
  assert_true(
    report.diagnostics
    .iter()
    .any(fn(issue) {
      issue.rule == "6.3.6" && issue.pointer == "/document/publisher/namespace"
    }),
  )
  assert_true(has(sample.replace(old=url, new="https://host.invalid"), "6.3.6"))
}
