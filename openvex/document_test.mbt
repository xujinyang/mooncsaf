///|
fn input(status : String, extra : String) -> String {
  "{\"@context\":\"https://openvex.dev/ns/v0.2.0\",\"@id\":\"https://example.org/vex/2\",\"author\":\"Example\",\"timestamp\":\"2026-03-01T12:00:00+02:00\",\"version\":2,\"statements\":[{\"vulnerability\":{\"name\":\"DEMO-1\"},\"products\":[{\"@id\":\"pkg:generic/widget@1.0\"}],\"status\":\"fixed\"}]}".replace(
    old="\"status\":\"fixed\"",
    new="\"status\":\"\{status}\"" + extra,
  )
}

///|
test "standalone status, justification, impact and action matrix" {
  for
    status in [
      "affected", "not_affected", "fixed", "under_investigation", "unknown",
    ] {
    for
      justification in [
        "", "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
        "bogus",
      ] {
      for impact in [true, false] {
        for action in [true, false] {
          let mut extra = ""
          if justification != "" {
            extra += ",\"justification\":\"\{justification}\""
          }
          if impact {
            extra += ",\"impact_statement\":\"No exposure\""
          }
          if action {
            extra += ",\"action_statement\":\"Apply update\""
          }
          let valid = match status {
            "affected" => action && justification == ""
            "not_affected" =>
              justification != "bogus" && (justification != "" || impact)
            "fixed" | "under_investigation" => justification == ""
            _ => false
          }
          assert_eq(@openvex.validate(input(status, extra)).valid(), valid)
        }
      }
    }
  }
}

///|
test "metadata, products and explicit statement timestamp" {
  let original = input("fixed", "")
  for
    (old, new) in [
      ("v0.2.0", "v0.1.0"),
      ("2026-03-01", "2026-02-29"),
      ("DEMO-1", ""),
      ("pkg:generic/widget@1.0", "pkg:generic/"),
      ("Example", " "),
      ("https://example.org/vex/2", "bad"),
      ("\"version\":2", "\"version\":0"),
    ] {
    assert_true(@openvex.parse(original.replace(old~, new~)) is Err(_))
  }
  guard @openvex.parse(
      input("fixed", ",\"timestamp\":\"2025-01-01T00:00:00Z\""),
    )
    is Ok(doc) else {
    fail("valid statement rejected")
  }
  assert_eq(doc.project()[0].timestamp, "2025-01-01T00:00:00Z")
}
