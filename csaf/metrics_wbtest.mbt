///|
test "CVSS base, temporal, modified impacts, property conflicts" {
  let value : Json = {
    "baseScore": 9.8,
    "baseSeverity": "CRITICAL",
    "environmentalScore": 0.0,
    "temporalScore": 9.0,
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/MC:N/MI:N/MA:N",
    "version": "3.1",
  }
  let out = @base.report()
  check_cvss(value, "/score", false, true, out)
  assert_eq(out.diagnostics.length(), 0)
  let bad : Json = {
    "baseScore": 9.8,
    "baseSeverity": "CRITICAL",
    "modifiedScope": "UNCHANGED",
    "temporalScore": 1.0,
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MS:C",
    "version": "3.1",
  }
  check_cvss(bad, "/score", false, true, out)
  for rule in ["6.1.9", "6.1.10", "6.2.19"] {
    assert_true(out.diagnostics.iter().any(fn(issue) { issue.rule == rule }))
  }
  for
    vector in [
      "AV:N", "AV:N/AC:L/Au:N/C:C/I:C/A:C/TD:Z", "AV:N/AC:L/Au:N/C:C/I:C/A:C/AV:L",
    ] {
    assert_true(metrics(vector, "2.0", true) is None)
  }
}

///|
test "CWE fingerprints and dated language registry" {
  assert_true(matches_cwe("CWE-20", "Improper Input Validation"))
  assert_false(matches_cwe("CWE-79", "Improper Input Validation"))
  for tag in ["de", "fr", "zh", "yue", "en", "ja"] {
    assert_true(known_language(tag))
  }
  assert_false(known_language("ez"))
}
