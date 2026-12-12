# Native microbenchmarks

Historical reference run at `e94e9bc` (before the additional test blocks). The real Cisco example has **259 product IDs**. The **1,000-product workload is synthetic**, not a larger vendor sample.

`moon 0.1.20261207`, `moonc v1.0.0-rc2+ca74ebe6d`, GCC 13.3.0, Ubuntu 24.04.5 under WSL2. Host CPU: 12th Gen Intel Core i5-12600KF, 16 logical processors exposed. Local release run, no CPU isolation. See [the unrounded tool output as printed](verification.log).

| Workload | Mean | Std. dev. | Observed range | Sampling |
|---|---:|---:|---:|---:|
| Cisco example, 259 product IDs, 69,204 compact bytes | 1.22 ms | 14.65 µs | 1.20–1.25 ms | 10 × 84 |
| Synthetic, 1,000 products, 108,124 bytes | 2.70 ms | 59.40 µs | 2.61–2.77 ms | 10 × 38 |
| CPE, one pre-parsed pattern and target | 594.48 ns | 7.32 ns | 586.84–608.60 ns | 10 × 100,000 |

Throughput is the reciprocal of the reported mean: `1,000,000,000 / 594.48 ≈ 1,682,142` comparisons/second. This is not a CLI QPS measurement. Both CPE names are parsed before the timed closure. The target is a concrete version and the source has a trailing wildcard.

## Reproduction

```sh
export PATH="$HOME/.local/bin:$HOME/.moon/bin:$PATH"
python3 scripts/bench_vendor.py
```

The script reads `../csaf-spec/csaf_2.0/examples/csaf/cisco-sa-20180328-smi2.json` from the pinned OASIS checkout. File SHA-256: `24d0272153cb4aa7602ada3bc9e32b0cf49a8186d4292adee1fa6897dd902d73`. This is a vendor example in the standards repository, not a live feed. The driver minifies it before passing it as `MOONCSAF_BENCH_JSON` to `moon bench --target native --release`. A different small local advisory can be supplied as the sole positional argument; the OS limits environment variable length. Do not pass sensitive data through shared process environments. The default input is checked against the recorded SHA-256. For another checkout, pass `--spec-dir "$spec"` using the checkout root from the [verification guide](../README.md#verification).

Running `moon bench --target native --release` alone measures the synthetic and comparison closures; the publisher case provides no timing without its input. Python, filesystem access, source construction, preliminary validity assertions, process startup and JSON report rendering are outside the timed regions. Each validation iteration includes bounded decoding and diagnostic collection. The synthetic case has 1,000 named PURL products but no vulnerability records and generates unused-product warnings. It is not a second vendor sample. Compare runs with the same input, target and compiler; do not extrapolate linearly to a heavily connected product graph.
