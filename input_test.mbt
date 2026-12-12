///|
test "RFC 6901, bounds and duplicates" {
  let root : Json = { "a/b": { "~": ["ok"] } }
  assert_true(@mooncsaf.pointer(root, "/a~1b/~0/0") is Ok(String("ok")))
  for
    path in [
      "x", "/~2", "/a~1b/~0/00", "/a~1b/~0/-", "/missing", "/a~1b/~0/999999999999999999",
    ] {
    assert_true(@mooncsaf.pointer(root, path) is Err(_))
  }
  for
    invalid in [
      "[", "{\"a\":1,\"a\":1}", "[[[0]]]", "{\"large\":\"文文文\"}",
    ] {
    assert_true(
      @mooncsaf.decode(invalid, bounds=@mooncsaf.limits(bytes=18, depth=2))
      is Err(_),
    )
  }
}

///|
test "calendar validation, offset and fractional equivalence" {
  assert_eq(
    @mooncsaf.instant("2024-03-01T00:00:00.500+01:00"),
    @mooncsaf.instant("2024-02-29T23:00:00.5Z"),
  )
  for
    bad in [
      "2023-02-29T00:00:00Z", "2021-01-01T24:00:00Z", "2025-03-01T01:00:00-03:60",
      "",
    ] {
    assert_true(@mooncsaf.instant(bad) is None)
  }
  assert_true(@mooncsaf.instant("2025-09-01T08:09:00Z") is Some(_))
}

///|
test "package identity keeps versions, normalizes qualifier order" {
  assert_eq(
    @mooncsaf.purl("pkg:NPM/demo@1?z=4&A=2"),
    Some("pkg:npm/demo@1?a=2&z=4"),
  )
  for
    bad in [
      "pkg:", "pkg:npm/", "pkg:npm/@1", "pkg:npm/demo?x=3&x=2", "pkg:npm/%x0", "pkg:npm/demo#..",
    ] {
    assert_true(@mooncsaf.purl(bad) is None)
  }
}
