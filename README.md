# mooncsaf

[简体中文](README_ZH.md) · [Executable examples](README.mbt.md) · [Conformance](docs/conformance.md) · [Measurements](docs/benchmarks.md)

**What did the publisher actually say about this product?** Give mooncsaf local CSAF 2.0 or OpenVEX 0.2.0 documents. Validate them before publication, or reconcile their existing statements against an explicit asset list. Every decision keeps its supporting and superseded evidence.

The included example yields `conflict`, not `fixed`: the two publishers describe the same package at 10:00 UTC and 12:00 UTC+02:00. Neither statement is newer.

## Core scope

- Typed CSAF records, five profiles, Section 6 diagnostics with rule IDs, severity and RFC 6901 pointers. All 64 numbered families have checks; some require external information to be exhaustive.
- CPE 2.3 WFN, formatted and URI bindings; directional comparison with four defined outcomes and explicit undefined cases.
- Standalone OpenVEX and CSAF VEX projections; exact normalized PURL identity or CPE containment. Typed MoonBit libraries on native, Wasm-GC and JS. Native command-line adapter only.
- No project-defined FFI or third-party runtime dependency. File access is explicit in the adapter via MoonBit core. No HTTP, DNS, registry downloads or clock-based decisions at runtime.

## Non-goals

No discovery of new vulnerabilities, package version-range inference, feed crawling, signature verification, generic JSON Schema evaluator or automated suppression. A statement is a claim, not proof. Confirm publisher trust, relationship context and inventory coverage before acting. A missing row is **unknown**, never evidence of safety.

```text
CSAF 2.0 ──→ csaf ─────┐
                       ├─→ VexStatement ──→ triage ←── PURL / CPE inventory
OpenVEX ───→ openvex ──┘                       │
                     cpe23 ────────────────────┘
                          ↓
              decisions + ordered evidence
```

The root package bounds JSON and supplies timestamps, pointers, reports and statement types. Defaults: **4 MiB**, depth **96**, **32** branch levels, **10,000** products, **5,000** vulnerabilities or statements, **200,000** structural tokens and **2,048** findings plus a truncation error. [Design and limits](docs/design.md).

## Run locally

Tested in Ubuntu 24.04 WSL2 with MoonBit `0.1.20261207`, GCC 13, Python 3.12 and Linux Node 22. Python is for development tools only. The Linux native binary has a Moon-generated `.exe` suffix. Start at the repository root:

```sh
export PATH="$HOME/.moon/bin:$PATH"
moon build --target native --release
install -D _build/native/release/build/cmd/csaf_check/csaf_check.exe _build/bin/csaf-check
export PATH="$PWD/_build/bin:$PATH"
csaf-check validate examples/csaf.json --profile csaf_vex --format md
csaf-check validate examples/openvex.json --format json
csaf-check cpe-match 'cpe:/a:example:widget:1.%02' 'cpe:/a:example:widget:1.0'
csaf-check triage --assets examples/assets.json --advisories examples/csaf.json examples/openvex.json
csaf-check harness-eval examples/csaf.json
```

`validate` exits 0 without blocking errors, 1 for invalid content and 2 for usage/I/O failures. `harness-eval` emits the same CSAF JSON report but exits 0 for evaluated invalid documents. `triage` accepts a JSON array of strings and up to 128 document paths; invalid inputs abort the batch. A conflict is a reported outcome, not a process failure.

## Verification

The test corpus is not vendored. Place `oasis-tcs/csaf` at `../csaf-spec`, revision `e8fdccc765bca69456a91daa6a847288803164c1`, or supply `--data PATH_TO_VALIDATOR_DATA`. Node must be on PATH for JS tests.

```sh
moon check --target all --deny-warn
for backend in native wasm-gc js; do moon test --target "$backend" --deny-warn || exit 1; done
moon fmt --check
moon build --target native
python3 scripts/smoke_cli.py
python3 scripts/run_oasis_harness.py --out _build/oasis.json
```

| OASIS group | Named rule | Overall validity | Both |
|---|---:|---:|---:|
| mandatory | 147/147 (100.00%) | 147/147 | 147/147 |
| optional | 51/51 (100.00%) | 49/51 | 49/51 |
| informative | 40/41 (97.56%) | 41/41 | 40/41 |
| **Σ** | **238/239 (99.58%)** | **237/239** | **236/239** |

**Strict harness exit: 1.** Two optional examples also violate mandatory rule 6.1.25. One informational example needs an HTTP observation that is unavailable offline. [All three differences and CI policy](docs/conformance.md#discrepancies). The index specifies one targeted rule and a validity bit, not an exhaustive diagnostic list.

Local run: **22/22 test blocks per backend**, including three executable README blocks, a 140-case OpenVEX matrix and over 500 CPE punctuation round-trip assertions. [Command output](docs/verification.log).

Native release means on an i5-12600KF: **1.22 ms** for the compact 259-product Cisco example, **2.70 ms** for 1,000 synthetic products, **594.48 ns** per pre-parsed CPE comparison (~1.68 million/s). Run `python3 scripts/bench_vendor.py` with the same sibling corpus. These are local baselines, not performance guarantees.

## Development

Use the APIs in [README.mbt.md](README.mbt.md); each package exports a generated `pkg.generated.mbti`. [Design](docs/design.md) explains scope and ordering. The module namespace `username/mooncsaf` is a local placeholder. See [Contributing](CONTRIBUTING.md) and [Changelog](CHANGELOG.md). Apache-2.0; [third-party notices](THIRD_PARTY_NOTICES.md).
