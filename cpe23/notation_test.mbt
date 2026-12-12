///|
test "WFN logical values and quoted delimiters" {
  let name = @cpe23.parse(
    "wfn:[part=\"a\", vendor=\"acme\\,inc\", product=\"key\\:box\", version=\"1\\.2*\", update=NA, edition=ANY]",
  )
  assert_eq(name.uri(), "cpe:/a:acme%2cinc:key%3abox:1.2%02:-")
  assert_eq(@cpe23.parse(name.notation()), name)
  assert_eq(@cpe23.parse(name.formatted()), name)
  assert_eq(@cpe23.parse(name.uri()), name)
  assert_eq(@cpe23.parse("wfn:[]"), @cpe23.parse("CPE:/"))
  for
    word in [
      "wfn:[part=ANY,part=NA]", "wfn:[update=a]", "wfn:[part=\"A]", "wfn:[foo=NA]",
      "wfn:[version=\"1.2\"]",
    ] {
    assert_true((Some(@cpe23.parse(word)) catch { _ => None }) is None)
  }
}

///|
test "containment and wildcard lengths, including escaped punctuation" {
  let table : Array[(String, String, @cpe23.Relation)] = [
    ("??foo", "foo", Superset),
    ("??foo", "1foo", Superset),
    ("??foo", "123foo", Disjoint),
    ("*foo?", "morefoo", Superset),
    ("*foo?", "morefoooo", Disjoint),
    ("?ab?", "abc", Superset),
    ("abc*", "ab", Disjoint),
    ("*foo*", "foobar", Superset),
    ("foo\\*", "FOO\\*", Equal),
    ("foo\\?", "fooa", Disjoint),
    ("*\\:bar", "foo\\:bar", Superset),
    ("?\\.x", "\\+\\.x", Superset),
    ("*foo", "foofoo", Superset),
  ]
  for (left, right, expected) in table {
    assert_eq(@cpe23.compare_value(Text(left), Text(right)), expected)
  }
  let left = @cpe23.parse("cpe:/a:one")
  let right = @cpe23.parse("cpe:/a::two")
  assert_true(
    (Some(@cpe23.compare_wfn(left, right)) catch { _ => None }) is None,
  )
}
