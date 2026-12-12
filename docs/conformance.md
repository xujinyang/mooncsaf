# Conformance ledger

This is a local preflight tool, not a certificate. Targets: OASIS CSAF 2.0, NISTIR 7695/7696 and standalone OpenVEX 0.2.0. All numbers below refer to the committed implementation and the recorded run, not to all possible inputs.

## Oracle and scoring

- Source: [oasis-tcs/csaf](https://github.com/oasis-tcs/csaf/tree/e8fdccc765bca69456a91daa6a847288803164c1/csaf_2.0/test/validator/data), commit `e8fdccc765bca69456a91daa6a847288803164c1`. No fixture bodies or modified index in this repository.
- Index SHA-256: `920cea0e039fe9e61cace0d9500b87cf87f873ca03b3ee27c6c01efe6c3b07e0`. Section 6 has 33 mandatory, 20 optional and 11 informative families. The index replaces umbrella 6.1.27 with 11 separate IDs, hence 74 rows.
- For every entry, the Python driver launches a fresh native `harness-eval` process with only the document path. The validator sees content, never the expected result. The driver requires the named rule for `failures` and forbids that exact rule for `valid`. Unrelated diagnostics are neither required nor mistaken for that rule. A separate comparison checks the entry's `valid` boolean against the absence of blocking findings. Optional and informative failures need not invalidate a document.
- Run `bash scripts/build-cli.sh` before using the release CLI. Both tools accept `--spec-dir` pointing to the Git checkout (default `../csaf-spec`). They check HEAD, the index hash, tracked changes under the data directory, indexed paths, rule counts and group totals. Strict exit 0 means no discrepancies, 1 means discrepancies, 2 means invocation, input or evaluation failure (including malformed output, nonzero process exit or timeout).

| Group | Named rule | Validity | Both |
|---|---:|---:|---:|
| mandatory | 147/147 (100.00%) | 147/147 | 147/147 |
| optional | 51/51 (100.00%) | 49/51 | 49/51 |
| informative | 40/41 (97.56%) | 41/41 | 40/41 |
| **Σ** | **238/239 (99.58%)** | **237/239** | **236/239** |

## Discrepancies

All paths below are relative to `csaf_2.0/test/validator/data/` at the commit above. The three entries are in their named rule's `failures` group, **each with `valid: true`**. SHA-256 values refer to the unmodified files, not exported JSON.

| Relative path | SHA-256 | Named rule: expected → observed | Validity: expected → observed |
|---|---|---|---|
| `optional/oasis_csaf_tc-csaf_2_0-2021-6-2-08-02.json` | `c3f1cafe77863d9b7edb55b851a9bddc7c30d73dbc4845743bc01eaacf1d7e34` | 6.2.8: yes → yes | true → false (6.1.25) |
| `optional/oasis_csaf_tc-csaf_2_0-2021-6-2-09-02.json` | `ee68f53993052b0fc1d83a88fe094bacaf5b27a9395aa6170096af3fcdd763f3` | 6.2.9: yes → yes | true → false (6.1.25) |
| `informative/oasis_csaf_tc-csaf_2_0-2021-6-3-06-02.json` | `3d522f79d4264fe3cbbc9afa9971efab2da575d4d394fe8ad249642ef1d097ea` | 6.3.6: yes → no | true → true |

### Hash evidence

In **each** optional file, `hashes[0].filename` is `product_a.so`. The following are the actual RFC 6901 pointers in both inputs:

| JSON Pointer | 6-2-08-02 | 6-2-09-02 |
|---|---|---|
| `/product_tree/full_product_names/0/product_identification_helper/hashes/0/file_hashes/0/algorithm` | `md5` | `sha1` |
| `/product_tree/full_product_names/0/product_identification_helper/hashes/0/file_hashes/1/algorithm` | `md5` | `sha1` |

Only the index **under** `file_hashes` changes; the parent is the same `hashes/0/file_hashes` array. The second pointer receives both the mandatory 6.1.25 error (repeated algorithm) and the separate 6.2.8 or 6.2.9 warning (one distinct weak algorithm). The error alone blocks validity. See [CSAF 2.0 §§6.1.25, 6.2.8 and 6.2.9](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html). The implementation in `csaf/products.mbt` starts a new set for every file, not for each document.

Run `moon test csaf/evidence_test.mbt --target native --deny-warn`. Five synthetic controls run with **both** MD5 and SHA-1 (W); S is SHA-256. A slash separates files. The tests construct documents in memory, without fixture paths, and assert full diagnostic pointers and whole-document validity.

| Contents | Duplicate error | Weak-only warning |
|---|---|---|
| W | none | file 0 |
| W,W with different values | file 0 | file 0 |
| W,S or S,W | none | none |
| W / W | none | files 0 and 1 |
| W,S / W,W | file 1 | file 1 |

### Offline HTTP evidence

The informative input points to an ordinary HTTPS path at `/document/acknowledgments/0/urls/0`. Text describing a response is not an observation. Neither the CLI nor the harness fetches it or supplies a status. Its state is **unknown / not evaluated**, not reachable. The absence of a 6.3.6 finding alone does not distinguish success from unknown.

A sixth, separate test injects `http_status` keyed by an invented non-self URL: 200, 204, 299, 301 and 399 satisfy §6.3.6; 199, 400, 404 and 503 give one informational finding at that pointer without invalidating the document. An absent key (including an unrelated observation) gives no finding. Locally recognizable invalid hosts such as the reserved `.invalid` suffix are a separate case. No synthetic evidence is supplied to the 239 upstream cases.

### Strict run and regression policy

Run the [verification commands](../README.md#verification) from the repository root. Inspect a single case with `_build/bin/csaf-check harness-eval "$spec/csaf_2.0/test/validator/data/$relative_path"`, setting `relative_path` from the table. The strict job **stays failed** at exit 1. CI always attempts a separate report check and uploads the raw log, exit status and completed JSON (if produced). It does not mark the strict result successful.

`scripts/check_baseline.py` never runs the validator. It verifies all 239 identities, the pinned index expectations, diagnostic evidence, consistency of both flags, and **exact equality** with the three named deviations above, including the duplicate pointers. Even an improvement requires review and a smaller baseline. The additional blocking-rule digest guards against extra errors on already-invalid documents: SHA-256 of Python `json.dumps({filename: errors, ...}, sort_keys=True).encode()` for nonempty error lists (89 documents, 128 errors at `e94e9bc`). It is a local regression guard, not an OASIS oracle. Only update after reviewing individual changes. A different strict status, crash, incomplete report or changed signature fails the gate.

## What the checks cover

| IDs | Behavior and boundary |
|---|---|
| 6.1.1–5, 6.2.1 | Product/group references, duplicates, iterative cycle detection on both relationship edges, and unused IDs. Groups contain product IDs, not other groups. |
| 6.1.6–10, 6.2.2–3, 6.2.19, 6.3.1–2 | Status classes (recommended is independent), remediation/score coverage, CVSS 2.0/3.0/3.1 base vectors, metric enums, score/severity calculations including temporal and environmental values, fixed-product environmental score. No CVSS 4 or general FIRST schema engine. Floating-point/rounding and optional metric combinations have limited independent vectors. |
| 6.1.11–13 | CWE ID/title, language registry and PURL structure. See snapshot qualifications below. Invalid CPE bindings produce `structure` rather than an invented OASIS rule number. |
| 6.1.14–22, 6.1.28, 6.1.30, 6.2.4–6 | Numeric version order after UTC date sorting, equal-time number tie-break, draft/translation requirements, duplicates, major gaps, release-date checks. Build metadata ignored in version comparison. Nonnegative signed 32-bit components. Prerelease history is rejected, not SemVer-sorted. |
| 6.1.23–26, 6.2.7–9, 6.2.17, 6.3.3–5 | CVE syntax/repetition, CWE presence, involvement party/time, digest reuse, weak-only and short hashes, reserved profile names. No network lookup of CVE assignment or digest verification. |
| 6.1.27.1–11 | Base fields and all four specialized profiles. Incident response: notes and external references; informational: same, no vulnerabilities; security advisory: tree, vulnerabilities, notes and product status; VEX: tree, notes, identifiers, supported statuses, per-product impact/justification and action. Unknown non-reserved categories fall back to base. A requested specialized profile must match the declared category. |
| 6.1.29, 6.1.31–33, 6.2.16, 6.2.18, 6.3.9–11 | Scope and flag overlap after group expansion, helpers, branch order and version hints. Comparison signs and standalone English range words are detected; hyphenated product names are not split. `vers:` is structurally checked, not evaluated. |
| 6.2.10–15, 6.2.20 | TLP label, canonical HTTPS self-reference from normalized tracking ID, language/private/default tags, input key order and unrecognized properties. Structural table checks known members, presence, primitive/container types, selected minima/enums and timestamps. Not every JSON Schema pattern, uniqueness, URI or cross-field keyword is implemented. |
| 6.3.6–8 | Offline HTTP evidence and reserved invalid host checks; English heuristic for common technical words with a substitution or adjacent transposition. Unsupported language yields a finding, missing language skips spelling. This is not a general spell checker. |

## Static inputs and representation

- `scripts/model.py` emits CSAF-specific MoonBit records and field metadata from the pinned OASIS schema. The generated AST omits unmodeled extensions and only keeps selected CVSS fields. Validation uses the original JSON, not a re-encoded AST. `ToJson` on the model is not a byte-preserving round trip.
- IANA language-subtag registry file date **2026-11-30**. The bitmap encodes two/three-letter primary registration, with separate private ranges. The parser checks subtag shapes, not all region/script/variant, extension or grandfathered combinations. No guarantee of full BCP 47 validation.
- MITRE CWE view 1000: **956** ID/title fingerprints, plus the historical CWE-79 title used by CSAF. Fingerprints are base-131 modulo 2⁶³ over Unicode scalar values; this is a compact equality check, not a security primitive. Unlisted pairs are reported as unrecognized, including possible newer/renamed entries. Use `python3 scripts/registries.py LANGUAGE_FILE 1000.csv.zip` to inspect refreshed constants. No downloads in the generator.
- PURL: validates the general path, nonempty identity and version, percent triplets, qualifier keys and subpath; normalizes type/qualifier-key case and sorts qualifiers. No ecosystem-specific normalization, percent-decoding equivalence or version ordering. Scope claims are not inferred from product names.
- CPE: logical values, 11 axes, delimiter quoting, percent encoding, packed editions and source-edge wildcards. `wfn:[...]` is a convenience notation; omitted axes mean ANY. Round trips preserve semantic values, not the original spelling or percent case. An unquoted wildcard in the target or incomparable overlap is an explicit `Undefined` error, not a fifth relation or a false disjoint. Only containment/equality provides triage evidence. Tests cover a 5×5 relation matrix, all ASCII punctuation across nine axes in two bindings and directed corner cases; no claim of external NIST certification.
- OpenVEX: standalone context string, author, document IRI shape, positive integer version, timestamp inheritance, statement name, products and four statuses. Affected needs an action; not affected needs a listed justification or nonblank impact. IDs, hashes, aliases and subcomponents can be represented, but correlation uses only supported top-level product identifiers and the primary vulnerability name. No JSON-LD expansion, encapsulating-document inheritance, digest verification or signature checks.

## Per-rule run

`Fire` / `quiet` count inputs expected to trigger / not trigger the specific rule. The last two columns count agreement across their sum. Rows with zero quiet examples do not independently establish specificity.

| Rule | Fire | Quiet | Rule matches | Validity matches |
|---|---:|---:|---:|---:|
| 6.1.1 | 2 | 2 | 4 | 4 |
| 6.1.2 | 1 | 0 | 1 | 1 |
| 6.1.3 | 1 | 0 | 1 | 1 |
| 6.1.4 | 2 | 2 | 4 | 4 |
| 6.1.5 | 1 | 0 | 1 | 1 |
| 6.1.6 | 5 | 5 | 10 | 10 |
| 6.1.7 | 1 | 2 | 3 | 3 |
| 6.1.8 | 3 | 4 | 7 | 7 |
| 6.1.9 | 3 | 3 | 6 | 6 |
| 6.1.10 | 1 | 0 | 1 | 1 |
| 6.1.11 | 1 | 0 | 1 | 1 |
| 6.1.12 | 1 | 0 | 1 | 1 |
| 6.1.13 | 1 | 0 | 1 | 1 |
| 6.1.14 | 8 | 9 | 17 | 17 |
| 6.1.15 | 2 | 2 | 4 | 4 |
| 6.1.16 | 8 | 10 | 18 | 18 |
| 6.1.17 | 1 | 0 | 1 | 1 |
| 6.1.18 | 1 | 0 | 1 | 1 |
| 6.1.19 | 2 | 0 | 2 | 2 |
| 6.1.20 | 1 | 0 | 1 | 1 |
| 6.1.21 | 2 | 3 | 5 | 5 |
| 6.1.22 | 1 | 0 | 1 | 1 |
| 6.1.23 | 1 | 0 | 1 | 1 |
| 6.1.24 | 2 | 2 | 4 | 4 |
| 6.1.25 | 1 | 0 | 1 | 1 |
| 6.1.26 | 4 | 2 | 6 | 6 |
| 6.1.27.1 | 1 | 0 | 1 | 1 |
| 6.1.27.2 | 1 | 0 | 1 | 1 |
| 6.1.27.3 | 1 | 0 | 1 | 1 |
| 6.1.27.4 | 1 | 0 | 1 | 1 |
| 6.1.27.5 | 1 | 0 | 1 | 1 |
| 6.1.27.6 | 1 | 0 | 1 | 1 |
| 6.1.27.7 | 1 | 0 | 1 | 1 |
| 6.1.27.8 | 1 | 0 | 1 | 1 |
| 6.1.27.9 | 6 | 6 | 12 | 12 |
| 6.1.27.10 | 1 | 0 | 1 | 1 |
| 6.1.27.11 | 1 | 0 | 1 | 1 |
| 6.1.28 | 1 | 1 | 2 | 2 |
| 6.1.29 | 1 | 2 | 3 | 3 |
| 6.1.30 | 1 | 1 | 2 | 2 |
| 6.1.31 | 9 | 2 | 11 | 11 |
| 6.1.32 | 1 | 1 | 2 | 2 |
| 6.1.33 | 1 | 1 | 2 | 2 |
| 6.2.1 | 1 | 1 | 2 | 2 |
| 6.2.2 | 1 | 0 | 1 | 1 |
| 6.2.3 | 1 | 0 | 1 | 1 |
| 6.2.4 | 1 | 0 | 1 | 1 |
| 6.2.5 | 1 | 0 | 1 | 1 |
| 6.2.6 | 1 | 0 | 1 | 1 |
| 6.2.7 | 1 | 0 | 1 | 1 |
| 6.2.8 | 2 | 0 | 2 | 1 |
| 6.2.9 | 2 | 0 | 2 | 1 |
| 6.2.10 | 1 | 0 | 1 | 1 |
| 6.2.11 | 1 | 1 | 2 | 2 |
| 6.2.12 | 1 | 0 | 1 | 1 |
| 6.2.13 | 1 | 0 | 1 | 1 |
| 6.2.14 | 8 | 2 | 10 | 10 |
| 6.2.15 | 2 | 1 | 3 | 3 |
| 6.2.16 | 2 | 1 | 3 | 3 |
| 6.2.17 | 1 | 1 | 2 | 2 |
| 6.2.18 | 1 | 1 | 2 | 2 |
| 6.2.19 | 6 | 7 | 13 | 13 |
| 6.2.20 | 1 | 0 | 1 | 1 |
| 6.3.1 | 2 | 2 | 4 | 4 |
| 6.3.2 | 2 | 2 | 4 | 4 |
| 6.3.3 | 2 | 2 | 4 | 4 |
| 6.3.4 | 2 | 2 | 4 | 4 |
| 6.3.5 | 1 | 0 | 1 | 1 |
| 6.3.6 | 2 | 1 | 2 | 3 |
| 6.3.7 | 1 | 1 | 2 | 2 |
| 6.3.8 | 2 | 2 | 4 | 4 |
| 6.3.9 | 6 | 5 | 11 | 11 |
| 6.3.10 | 1 | 1 | 2 | 2 |
| 6.3.11 | 1 | 1 | 2 | 2 |
