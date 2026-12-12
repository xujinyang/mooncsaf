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
export PATH="$HOME/.local/bin:$HOME/.moon/bin:$PATH"
"$HOME/.local/bin/node" --version
bash scripts/build-cli.sh
export PATH="$PWD/_build/bin:$PATH"
csaf-check validate examples/csaf.json --profile csaf_vex --format md
csaf-check validate examples/openvex.json --format json
csaf-check cpe-match 'cpe:/a:example:widget:1.%02' 'cpe:/a:example:widget:1.0'
csaf-check triage --assets examples/assets.json --advisories examples/csaf.json examples/openvex.json
csaf-check harness-eval examples/csaf.json
```

`validate` exits 0 without blocking errors, 1 for invalid content and 2 for usage/I/O failures. `harness-eval` emits the same CSAF JSON report but exits 0 for evaluated invalid documents. `triage` accepts a JSON array of strings and up to 128 document paths; invalid inputs abort the batch. A conflict is a reported outcome, not a process failure.

## Verification

Use a persistent Linux Node 22 installation (here `~/.local/bin/node`, v22.14.0), Git, MoonBit, GCC and Python 3.10+. Start from a Git checkout; no existing build tree is required. `build-cli.sh` builds native release before installing `_build/bin/csaf-check`. The smoke test and harness both use this copy.

```sh
export PATH="$HOME/.local/bin:$HOME/.moon/bin:$PATH"
test "$(node -p 'process.versions.node.split(".")[0]')" = 22 || exit 1
moon version --all
moon info && moon fmt --check || exit 1
moon check --target all --deny-warn || exit 1
for backend in native wasm-gc js; do
  moon test --target "$backend" --deny-warn || exit 1
  moon build --target "$backend" || exit 1
done
bash scripts/build-cli.sh || exit 1
python3 scripts/smoke_cli.py || exit 1
python3 scripts/check_package.py
```

The package check compares reviewed tracked files with `moon package --list` and the actual ZIP, down to member bytes. It extracts into a temporary directory, checks all targets, runs three native documentation tests and imports public APIs from a separate `moon.work` consumer. This tests a local workspace package (`xujinyang/mooncsaf`), not a registry installation.

**External corpus (not shipped).** Change `spec` to another checkout root, not its data subdirectory. Only initial acquisition needs a network. An existing checkout is left untouched.

```sh
spec=../csaf-spec
if [ ! -e "$spec" ]; then
  git init "$spec" &&
  git -C "$spec" fetch --depth 1 https://github.com/oasis-tcs/csaf.git e8fdccc765bca69456a91daa6a847288803164c1 &&
  git -C "$spec" checkout --detach FETCH_HEAD
fi
```

Run these two blocks separately in interactive Bash. The first verifies HEAD, the index SHA-256 and the fixtures, and returns the strict process status (**1** today):

```sh
(
  set +e
  python3 scripts/run_oasis_harness.py --spec-dir "$spec" --out _build/oasis.json > _build/oasis.log 2>&1
  result=$?
  echo "$result" > _build/oasis.exit
  cat _build/oasis.log
  exit "$result"
)
```

The second only reads completed results and the recorded status. The three discrepancies must match exactly, with no additions, omissions or substitutions. The strict job stays failed. This is not official certification.

```sh
python3 scripts/check_baseline.py --spec-dir "$spec" --strict-exit "$(cat _build/oasis.exit)"
```

| OASIS group | Named rule | Overall validity | Both |
|---|---:|---:|---:|
| mandatory | 147/147 (100.00%) | 147/147 | 147/147 |
| optional | 51/51 (100.00%) | 49/51 | 49/51 |
| informative | 40/41 (97.56%) | 41/41 | 40/41 |
| **Σ** | **238/239 (99.58%)** | **237/239** | **236/239** |

**Strict harness exit: 1.** Two optional examples also violate mandatory rule 6.1.25. One informational example needs an HTTP observation that is unavailable offline. [All three differences and CI policy](docs/conformance.md#discrepancies). The index specifies one targeted rule and a validity bit, not an exhaustive diagnostic list.

**28/28 test blocks per core backend**, including three executable README blocks, five digest-scope blocks and one three-state HTTP block. The 576 CPE punctuation round trips, 5×5 relation matrix, 140 OpenVEX and 48 triage combinations are within blocks. The 239 external documents and native-only CLI smoke tests are separate. [Verification log](docs/verification.log).

**6,624 tracked `*.mbt` physical lines**: 3,356 core implementation and helpers, 172 native CLI, 2,452 derived models and tables, 612 tests, 32 benchmarks. This is not a count of handwritten algorithms. [Counting method](docs/design.md#source-accounting).

[Historical native release means](docs/benchmarks.md) on an i5-12600KF: **1.22 ms** for the compact Cisco example (259 product IDs), **2.70 ms** for **1,000 synthetic products**, **594.48 ns** per pre-parsed CPE comparison. The synthetic input is not a vendor document. These are not CLI throughput guarantees.

## Development

Use the APIs in [README.mbt.md](README.mbt.md); each package exports a generated `pkg.generated.mbti`. [Design](docs/design.md) explains scope and ordering. The module namespace is `xujinyang/mooncsaf` (local source checkout; not yet published to the registry). See [Contributing](CONTRIBUTING.md) and [Changelog](CHANGELOG.md). Apache-2.0; [third-party notices](THIRD_PARTY_NOTICES.md).
