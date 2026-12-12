///|
let open_document = "{\"@context\":\"https://openvex.dev/ns/v0.2.0\",\"@id\":\"https://example.org/vex/2\",\"author\":\"Example\",\"timestamp\":\"2026-03-01T12:00:00+02:00\",\"version\":2,\"statements\":[{\"vulnerability\":{\"name\":\"DEMO-1\"},\"products\":[{\"@id\":\"pkg:generic/widget@1.0\"}],\"status\":\"fixed\"}]}"

///|
let csaf_document = "{\"document\":{\"category\":\"csaf_vex\",\"csaf_version\":\"2.0\",\"publisher\":{\"category\":\"vendor\",\"name\":\"Example\",\"namespace\":\"https://example.org\"},\"title\":\"Product notice\",\"tracking\":{\"current_release_date\":\"2026-03-01T10:00:00Z\",\"id\":\"notice-1\",\"initial_release_date\":\"2026-03-01T10:00:00Z\",\"revision_history\":[{\"date\":\"2026-03-01T10:00:00Z\",\"number\":\"1\",\"summary\":\"Initial release\"}],\"status\":\"final\",\"version\":\"1\"}},\"product_tree\":{\"full_product_names\":[{\"name\":\"Widget\",\"product_id\":\"app\",\"product_identification_helper\":{\"purl\":\"pkg:generic/widget@1.0\"}},{\"name\":\"Runtime\",\"product_id\":\"platform\",\"product_identification_helper\":{\"cpe\":\"cpe:/o:example:runtime:2.0\"}}],\"product_groups\":[{\"group_id\":\"bundle\",\"product_ids\":[\"combined\",\"platform\"]}],\"relationships\":[{\"category\":\"installed_on\",\"full_product_name\":{\"name\":\"Widget on Runtime\",\"product_id\":\"combined\"},\"product_reference\":\"app\",\"relates_to_product_reference\":\"platform\"}]},\"vulnerabilities\":[{\"ids\":[{\"system_name\":\"Example\",\"text\":\"DEMO-1\"}],\"notes\":[{\"category\":\"description\",\"text\":\"Example publisher status.\"}],\"product_status\":{\"known_not_affected\":[\"combined\"]},\"flags\":[{\"group_ids\":[\"bundle\"],\"label\":\"component_not_present\"}]}]}"

///|
fn evidence(source : String) -> Array[@base.VexStatement] raise {
  match @triage.project(source) {
    Ok(rows) => rows
    Err(issue) => fail(issue.rule + " " + issue.pointer)
  }
}

///|
fn decisions(
  assets : Array[String],
  rows : Array[@base.VexStatement],
) -> Array[@triage.Decision] raise {
  match @triage.reconcile(assets, rows) {
    Ok(found) => found
    Err(issue) => fail(issue.rule)
  }
}

///|
test "cross-format groups, contextual relationship, tie, replay invariance" {
  let first = evidence(csaf_document)
  let second = evidence(open_document)
  let assets = ["pkg:generic/widget@1.0", "cpe:/o:example:runtime:2.0"]
  assert_eq(first[0].justification, "component_not_present")
  assert_eq(first[0].product_path, "combined / installed_on:platform / app")
  let result = decisions(assets, first + second)
  assert_eq(result.length(), 1)
  assert_eq(result[0].status, @base.Conflict)
  assert_eq(result[0].evidence.length(), 2)
  assert_eq(result, decisions(assets.rev(), second + first + first))
  let later = evidence(
    open_document.replace(old="12:00:00+02:00", new="12:00:00.001+02:00"),
  )
  let updated = decisions(assets, first + second + later)
  assert_eq(updated[0].status, @base.Fixed)
  assert_eq(updated[0].evidence.length(), 3)
}

///|
test "every pair of publisher statuses under three time relations" {
  let template = evidence(open_document)[0]
  let states = [
    @base.Affected,
    @base.NotAffected,
    @base.Fixed,
    @base.UnderInvestigation,
  ]
  let assets = [template.product]
  for left in states {
    for right in states {
      for
        (stamp, order) in [
          ("2026-03-01T09:59:59.999Z", -1),
          ("2026-03-01T10:00:00Z", 0),
          ("2026-03-01T10:00:01Z", 1),
        ] {
        let first = { ..template, status: left, }
        let second = {
          ..template,
          document_id: "urn:test:other",
          timestamp: stamp,
          status: right,
        }
        let expected = if order < 0 {
          left
        } else if order > 0 || left == right {
          right
        } else {
          @base.Conflict
        }
        let actual = decisions(assets, [first, second])
        assert_eq(actual[0].status, expected)
        assert_eq(decisions(assets, [second, first]), actual)
      }
    }
  }
}

///|
test "CPE containment and nonassignment to an unrelated version" {
  let template = evidence(open_document)[0]
  let statement = { ..template, product: "cpe:/a:example:widget:1.%02", }
  let result = decisions(
    [
      "cpe:/a:example:widget:1.0", "cpe:/a:example:widget:2.0", "cpe:/a:example:widget",
    ],
    [statement],
  )
  assert_eq(result.length(), 1)
  assert_eq(result[0].asset, "cpe:/a:example:widget:1.0")
  for asset in ["pkg:npm/", "cpe:/a:example:widget:1.%02", "untyped"] {
    assert_true(@triage.reconcile([asset], [statement]) is Err(_))
  }
}

///|
test "forward relationships, cycle, mismatched scope, malformed document" {
  let relation = "{\"category\":\"installed_on\",\"full_product_name\":{\"name\":\"Nested\",\"product_id\":\"nested\"},\"product_reference\":\"app\",\"relates_to_product_reference\":\"platform\"}"
  let chained = csaf_document
    .replace(
      old="\"product_reference\":\"app\"",
      new="\"product_reference\":\"nested\"",
    )
    .replace(
      old="\"relationships\":[",
      new="\"relationships\":[" + relation + ",",
    )
  assert_true(evidence(chained)[0].product_path.contains("nested"))
  let cycle = chained.replace(
    old="\"product_reference\":\"app\"",
    new="\"product_reference\":\"combined\"",
  )
  assert_true(@triage.project(cycle) is Err(issue) && issue.rule == "6.1.3")
  assert_true(
    @triage.project(csaf_document.replace(old="csaf_vex", new="csaf_base"))
    is Err(_),
  )
  assert_true(@triage.project("{") is Err(_))
}
