# mooncsaf · executable examples

Start with the exact input you received. The library treats the root as the empty
JSON Pointer, checks limits before decoding, and never fetches a reference.


```mbt check
///|
test "decode with a budget and follow an escaped JSON Pointer" {
  let input = "{\"a/b\":[\"ok\"]}"
  guard @mooncsaf.decode(input, bounds=@mooncsaf.limits(bytes=128)) is Ok(root) else {
    fail("unexpected parse error")
  }
  assert_true(@mooncsaf.pointer(root, "/a~1b/0") is Ok(String("ok")))
}
```

Compare from the publisher's pattern to a concrete target. A matching
pattern is a superset, not a string equality.

```mbt check
///|
test "name bindings and containment" {
  let pattern = @cpe23.parse("cpe:/a:example:widget:1.%02")
  let target = @cpe23.parse("cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*")
  assert_eq(target.uri(), "cpe:/a:example:widget:1.0")
  assert_eq(@cpe23.compare_wfn(pattern, target), @cpe23.Superset)
}
```

A report accumulates findings. For typed access, use `@csaf.parse`;
it returns the first blocking diagnostic rather than a partial record.

```mbt check
///|
test "a missing document is a structured error" {
  let report = @csaf.validate("{}")
  assert_false(report.valid())
  assert_true(
    report.diagnostics.iter().any(fn(item) { item.pointer == "/document" }),
  )
}
```

These examples exercise the Native, Wasm-GC and JS core. The CLI is Native only.
See the English and Chinese guides for CLI and triage examples.
