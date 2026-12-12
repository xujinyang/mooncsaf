///|
test "bench CSAF synthetic 1000 products" (it : @bench.T) {
  let products = Array::makei(1000, fn(index) {
    "{\"name\":\"Widget \{index}\",\"product_id\":\"P\{index}\",\"product_identification_helper\":{\"purl\":\"pkg:generic/widget@\{index}\"}}"
  })
  let source = "{\"document\":{\"category\":\"csaf_base\",\"csaf_version\":\"2.0\",\"publisher\":{\"category\":\"vendor\",\"name\":\"Example\",\"namespace\":\"https://example.org\"},\"title\":\"Product notice\",\"tracking\":{\"current_release_date\":\"2026-03-01T10:00:00Z\",\"id\":\"notice-1\",\"initial_release_date\":\"2026-03-01T10:00:00Z\",\"revision_history\":[{\"date\":\"2026-03-01T10:00:00Z\",\"number\":\"1\",\"summary\":\"Initial release\"}],\"status\":\"final\",\"version\":\"1\"}}}".replace(
    old="{\"document\"",
    new="{\"product_tree\":{\"full_product_names\":[" +
      products.join(",") +
      "]},\"document\"",
  )
  assert_true(@csaf.validate(source).valid())
  it.bench(fn() { it.keep(@csaf.validate(source)) })
}

///|
test "bench supplied CSAF advisory" (it : @bench.T) {
  if @env.get_env_var("MOONCSAF_BENCH_JSON") is Some(source) {
    assert_true(@csaf.validate(source).valid())
    it.bench(fn() { it.keep(@csaf.validate(source)) })
  }
}

///|
test "bench CPE pre-parsed comparison" (it : @bench.T) {
  let left = @cpe23.parse("cpe:/a:example:widget:1.%02")
  let right = @cpe23.parse("cpe:2.3:a:example:widget:1.10.2:*:*:*:*:*:*:*")
  assert_eq(@cpe23.compare_wfn(left, right), @cpe23.Superset)
  it.bench(fn() {
    it.keep(@cpe23.compare_wfn(left, right) catch { _ => @cpe23.Disjoint })
  })
}
