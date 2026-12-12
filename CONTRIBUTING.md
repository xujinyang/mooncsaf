# Contributing

Use a local MoonBit toolchain compatible with the version in [the verification log](docs/verification.log). The library depends only on core. Linux Node 22 runs JS tests; native builds require a C toolchain for the MoonBit backend. Python 3.10+ suffices for the external scripts.

1. Work on one rule family or package at a time. Include a small invented positive example and a negative counterexample. Keep identifiers, URLs and product names fictional. Never add branches on fixture names, paths, titles, tracking IDs or expected outputs.
2. Keep the public model stable. Run `moon info && moon fmt` and inspect interface changes. Check `moon fmt --check` and `moon check --target all --deny-warn`.
3. Run `moon test --target native`, `moon test --target wasm-gc` and `moon test --target js` with Linux Node 22 at `~/.local/bin/node` on PATH. Run `bash scripts/build-cli.sh` before `python3 scripts/smoke_cli.py`; a debug build is not sufficient.
4. With the pinned corpus run the [strict harness](docs/conformance.md). Report targeted and whole-document differences separately. An improved count is not a reason to remove a correct mandatory finding. Never edit upstream cases to pass.
5. For performance claims, include inputs, compiler version, backend, sampling details and the timed region. Do not compare a debug CLI to an in-process release benchmark.

## Updating derived tables

Run `python3 scripts/model.py ../csaf-spec/csaf_2.0 types` and the same command with `fields` to inspect regenerated records and metadata. Compare against `csaf/model.mbt` and `csaf/shapes.mbt` after formatting. Review every upstream change, including the manually represented CVSS fields. `scripts/registries.py` takes local registry downloads and prints the derived constants. Preserve the hand-written validation functions and historical compatibility entries. Record the source revision, changes and rerun the tests. Do not fetch anything during validation.

## Maintainer release checklist

- Confirm the module namespace (`xujinyang/mooncsaf`), `repository` metadata, version, license and third-party terms across `moon.mod`, all `moon.pkg` imports, README examples and `moon info` interfaces before publishing. Keep historical verification logs (such as `docs/verification.log`) identifiable as such.
- Review unsupported cases, synthetic examples, benchmark results, local author identity and the package file list. Do not include private input data, build products or the sibling fixture checkout. Run `python3 scripts/check_package.py` in a Git checkout. Review its release allowlist and synthetic example checksums whenever files change. Verify the three README tests and the local consumer before repeating the entire procedure with the final namespace.
- Test from a clean checkout before any public release. Public hosting, signing, registry publication and competition registration are separate human actions.
