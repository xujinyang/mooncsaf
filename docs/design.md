# Design: preserve the scope of a publisher claim

## Entry points

| Package | Contract |
|---|---|
| root | `limits`, `decode`, `pointer`, `instant`, `purl`, `Diagnostic`, `Report`, `Status` and `VexStatement`. A root JSON Pointer is the empty string. |
| `cpe23` | `parse` / `wfn` → `Wfn` → `formatted`, `uri`, `notation`. `compare_value` and `compare_wfn` raise `Invalid` for invalid inputs or an undefined relation. |
| `csaf` | `validate` collects issues. `parse` performs the checks and returns a typed advisory or a blocking issue. `Advisory::project` requires the VEX profile. |
| `openvex` | `validate` and `parse` share a standalone decoder. `Document::project` produces the same evidence view. |
| `triage` | `project` detects the format and rejects ambiguous documents. `reconcile` receives explicit asset strings and an array of existing statements, and returns decisions or a diagnostic. |
| `cmd/csaf_check` | Native shell boundary. Uses core file operations, checks regular-file size before reading, decodes UTF-8, prints JSON or Markdown. No external runtime process. |

See the generated interfaces in each directory; run `moon info` to refresh them. Library output is independent of files, wall-clock time, installed dictionaries and network availability.

The library packages run on Native, Wasm-GC and JS. The filesystem CLI and benchmarks are **Native only**. See [the evidence ledger](conformance.md#offline-http-evidence) for the distinction between an observed success and an unknown HTTP result.

## Source accounting

Count physical lines in tracked `*.mbt` files (`git ls-files -z '*.mbt' | xargs -0 wc -l`), including blank lines and block delimiters. Exclude generated `*.mbti` interfaces, Python helpers, Markdown examples and external inputs. Classify benchmark files before test suffixes.

| Category | Lines | Boundary |
|---|---:|---|
| Core algorithms and supporting implementation | 3,356 | Remaining library code, including parsing, diagnostics and the registry lookup functions; not a claim that every line is a handwritten algorithm |
| Native-only CLI | 172 | `cmd/csaf_check/main.mbt` |
| Derived records and metadata | 2,452 | `csaf/model.mbt` (297), `csaf/shapes.mbt` (1,194), first declaration through closing brace in `csaf/cwe.mbt` (959), first declaration in `csaf/languages.mbt` (2) |
| Tests | 612 | Non-benchmark `*_test.mbt` and `*_wbtest.mbt` |
| Benchmarks | 32 | `benchmarks/performance_test.mbt` |
| Total | **6,624** | 5,980 implementation lines including CLI and derived blocks, plus tests and benchmarks |

The derived count is block-based, not a byte-size estimate. In particular, the entire language bitmap occupies a single long declaration line plus its block delimiter.

## Parse and validate

1. Check size and scan strings, escapes, punctuation and nesting before allocating a JSON tree. Core JSON rejects duplicate object keys. Object property insertion order is retained for 6.2.13. Use lexical comparison explicitly: default MoonBit string ordering considers length first.
2. Check schema-derived shapes with escaped pointers. Run semantic checks against the original JSON even if a typed record could not be constructed. This keeps independent findings visible. A blocking report is never used to generate decisions.
3. Index branch products, full product names, relationship products and groups. Validate references after the index is complete, allowing forward references. An explicit DFS stack with enter/leave states detects cycles without recursive relationship descent. Flags, threats and remediations are indexed per vulnerability, not globally.
4. UTC keys use a Gregorian day count, numeric offsets and equal-width padded fractional seconds. Supported years 0001–9999, no leap seconds, at most 64 input characters. Numbers are compared component-wise, not as strings. Unknown dates are errors, never replaced with the current time.

## Reconciliation policy

- Only explicit VEX statuses are projected. No inference from free text, recommended versions, scores or an absent declaration. CSAF uses CVE, otherwise the first identifier text. OpenVEX uses `vulnerability.name`. IDs are exact and case sensitive; private ID namespaces and aliases must be harmonized upstream.
- Use a relationship's own supported identifier if available. Otherwise follow `product_reference` recursively and retain each category and `relates_to_product_reference` in `product_path`. The contextual product is not a second independent subject. This flat-inventory fallback does **not** prove that the relationship holds in an installation. Review the chain before using a decision. A helper-less leaf and a hash-only OpenVEX product yield no matchable statement.
- Groups expand statement scope for justifications, impact and actions. OpenVEX subcomponents do not inherit a parent product's status as separate assets. OpenVEX statement timestamp overrides the document timestamp; CSAF uses `current_release_date`. `last_updated`, document version and input order never break a time tie.
- Group by the exact input asset and vulnerability ID. PURLs match normalized strings. A CPE source must be equal to or contain the target. For a concrete asset, an undefined comparison is not affirmative evidence. No implicit aliasing between CPE and PURL.
- Sort evidence newest first and then by its serialized record; collapse exact replays. Different statuses at the newest instant produce `conflict`, even if a majority agrees. Older disagreements stay visible without overriding a newer consistent status. Assets without matching statements are omitted, not classified as unaffected. Returned evidence contains the format, document ID, publisher, timestamp, pointer, product path, identifier and supporting text. It is an audit aid, not a cryptographic proof.

## Budgets and cost

| Resource | Default or fixed ceiling |
|---|---:|
| Input per document / structural budget | 4 MiB / 200,000 counted delimiters plus start |
| JSON depth / tree branch depth | 96 (hard cap 128) / 32 |
| String token / public pointer | 65,536 characters / 8,192 UTF-16 units |
| Product definitions / vulnerabilities or standalone statements | 10,000 / 5,000 |
| Stored findings | 2,048 plus one blocking overflow record |
| CPE input / quoted attribute | 32,768 / 1,024 UTF-16 units |
| Projection | 64 chain entries, 200,000 expansion steps, roughly 8 Mi units of evidence text |
| CLI batch | 128 documents / 16 MiB combined advisory input |
| Reconciliation | 10,000 assets, 50,000 statements, 250,000 CPE comparisons, roughly 8 Mi units of matched evidence |

`@mooncsaf.limits(...)` controls document bytes, depth, branches, products, vulnerabilities and structural token count. Other ceilings are independent and fixed. Product limits apply to the decoded tree; the earlier byte, token and nesting guards bound the parse. These are workload guards, not process RSS guarantees. Caller-supplied strings already occupy memory. Apply process limits in multi-tenant use.

Indexing and graph traversal are linear in document size plus expanded memberships. Revision sorting costs O(r log r). PURL correlation uses an index; bounded CPE correlation can cost O(assets × statements). Evidence buckets cost O(k log k) to sort. No quadratic comparison of all pairs of histories is needed.

## Errors and trust

`error` blocks a document, `warning` and `info` do not. JSON/limit failures use stable non-numeric codes, not fabricated CSAF IDs. Paths can identify missing properties; such pointers intentionally need not resolve. An unsupported profile, unknown context, malformed identifier or bad time must not silently become a trusted claim. Callers constructing `VexStatement` themselves own the provenance of those inputs.
