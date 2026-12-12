///|
test "attribute relations and target wildcard boundary" {
  let values : Array[@cpe23.Value] = [
    Any,
    Na,
    Text("Example"),
    Text("other"),
    Text("ex*"),
  ]
  let matrix : Array[Array[@cpe23.Relation]] = [
    [Equal, Superset, Superset, Superset],
    [Subset, Equal, Disjoint, Disjoint],
    [Subset, Disjoint, Equal, Disjoint],
    [Subset, Disjoint, Disjoint, Equal],
    [Subset, Disjoint, Superset, Disjoint],
  ]
  for row, source in values {
    for col, target in values {
      let actual = Some(@cpe23.compare_value(source, target)) catch {
        _ => None
      }
      if col == 4 {
        assert_true(actual is None)
      } else {
        assert_true(actual is Some(rel) && rel == matrix[row][col])
      }
    }
  }
}

///|
test "quoted punctuation and all eleven axes roundtrip" {
  for point in 33..<127 {
    guard point.to_char() is Some(ch) && ch.is_ascii_punctuation() else {
      continue
    }
    let word = if ch == '_' { "_" } else { "\\" + ch.to_string() }
    for
      key in [
        "vendor", "product", "version", "update", "edition", "sw_edition", "target_sw",
        "target_hw", "other",
      ] {
      let fields : Map[String, @cpe23.Value] = {
        "part": Text("a"),
        "language": Text("en\\-US"),
      }
      fields[key] = Text(word)
      let name = @cpe23.wfn(fields)
      assert_eq(@cpe23.parse(name.formatted()), name)
      assert_eq(@cpe23.parse(name.uri()), name)
    }
  }
}

///|
test "bindings and comparison of multidimensional names" {
  let example = @cpe23.parse(
    "cpe:/a:hp:insight_diagnostics:7.4.0.1570::~~online~win2003~x64~",
  )
  assert_eq(
    example.formatted(),
    "cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:*:*:*:online:win2003:x64:*",
  )
  let target = @cpe23.parse("cpe:/a:acme:tool:1.0")
  for
    (uri, expected) in [
      ("cpe:/", @cpe23.Superset),
      ("cpe:/a:ACME:tool:1.0", Equal),
      ("cpe:/a:acme:tool:1.%02", Superset),
      ("cpe:/a:acme:tool:%01.0", Superset),
      ("cpe:/a:acme:tool:1.0:-", Subset),
      ("cpe:/a:acme:tool:1.0%2a", Disjoint),
    ] {
    assert_eq(@cpe23.compare_wfn(@cpe23.parse(uri), target), expected)
  }
  for
    invalid in [
      "", "cpe:/b", "cpe:/a:%zz", "cpe:/a:x%02b", "cpe:/a:::::~bad", "cpe:/a:abc%00",
      "cpe:2.3:a:*:*:*:*:*:*:*:*:*", "cpe:/a:x:%", "cpe:/a:x:%02%02x",
    ] {
    assert_true((Some(@cpe23.parse(invalid)) catch { _ => None }) is None)
  }
}
