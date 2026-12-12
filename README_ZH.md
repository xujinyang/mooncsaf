# mooncsaf

[English](README.md) · [可执行示例](README.mbt.md) · [规则边界](docs/conformance.md) · [基准](docs/benchmarks.md)

**厂商针对这个产品，究竟声明了什么？** 用本地 CSAF 2.0 或 OpenVEX 0.2.0 文件做发布前检查，或把已有声明与显式提供的资产清单对齐。每条裁决都保留引用路径、发布者、时间和被覆盖的证据。

仓库示例返回 `conflict` 而非 `fixed`。两份文件分别写了 10:00 UTC 和 12:00 UTC+02:00，实际是同一时刻；文件顺序不能替用户决定相信谁。

## 核心范围（Core Scope）

- CSAF 强类型模型、5 个 Profile、Section 6 的 64 个规则族，输出规则号、级别和 JSON Pointer。部分检查依赖静态快照或外部证据，不能替代认证。
- CPE 2.3 的 WFN、Formatted String、URI 绑定与四态集合比较；未定义情况显式报错。
- 将独立 OpenVEX 与 CSAF VEX 投影成统一声明；PURL 规范化后精确比较，CPE 仅接受相等或源包含目标。库支持 native、wasm-gc、js；文件 CLI 仅 native。
- 项目没有自定义 FFI 或第三方运行时依赖。只有命令行适配层显式使用 MoonBit core 读文件，运行时不访问网络，不查系统时钟。

## 不做什么（Non-Goals）

不扫描新漏洞，不推断版本范围，不爬取公告，不验签，不做通用 JSON Schema 引擎，不自动抑制任何告警。声明不等于事实；请复核发布者可信度、产品关系上下文和资产覆盖。**没有匹配行表示未知，不代表安全。**

```text
CSAF 2.0 ──→ csaf ─────┐
                       ├─→ VexStatement ──→ triage ←── PURL / CPE inventory
OpenVEX ───→ openvex ──┘                       │
                     cpe23 ────────────────────┘
                          ↓
              decisions + ordered evidence
```

根包集中处理输入边界、指针、时间和诊断。默认 4 MiB、JSON 深度 96、产品树 32 层、10,000 个产品、5,000 个漏洞或声明、200,000 个结构标记；超过 2,048 条诊断时追加阻断错误。详见[设计与边界](docs/design.md)。

## 本地运行

实测环境为 WSL2 Ubuntu 24.04、MoonBit `0.1.20261207`、GCC 13、Python 3.12、Linux Node 22。Python 仅用于开发工具。Moon 生成的 Linux 二进制也带 `.exe` 后缀。以下命令从仓库根目录执行：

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

`validate` 无阻断错误返回 0，文档无效返回 1，参数或 I/O 错误返回 2。`harness-eval` 对成功完成评估的无效 CSAF 文件也返回 0。`triage` 接收 JSON 字符串数组和至多 128 份公告，输入无效则整个批次失败；同刻冲突属于正常裁决结果。

## 复核

官方夹具不随包分发。将 `oasis-tcs/csaf` 的 `e8fdccc765bca69456a91daa6a847288803164c1` 检出到 `../csaf-spec`，或通过 `--data` 指向 validator 的 data 目录。运行 JS 测试时，PATH 中需要有 Linux Node。

```sh
moon check --target all --deny-warn
for backend in native wasm-gc js; do moon test --target "$backend" --deny-warn || exit 1; done
moon fmt --check
moon build --target native
python3 scripts/smoke_cli.py
python3 scripts/run_oasis_harness.py --out _build/oasis.json
```

| OASIS 层 | 指定规则匹配 | 整文有效性一致 | 两者均一致 |
|---|---:|---:|---:|
| mandatory | 147/147 (100.00%) | 147/147 | 147/147 |
| optional | 51/51 (100.00%) | 49/51 | 49/51 |
| informative | 40/41 (97.56%) | 41/41 | 40/41 |
| **Σ** | **238/239 (99.58%)** | **237/239** | **236/239** |

**严格 Harness 返回 1。** 两份可选样例同时违反 6.1.25，另有一份信息级样例缺少离线 HTTP 状态证据。见[三处差异与 CI 策略](docs/conformance.md#discrepancies)。索引只指定目标规则和整文有效性，不枚举全部诊断。

三端各 **22/22 测试块**，其中包含 3 项可执行文档测试、140 组 OpenVEX 矩阵、超过 500 次 CPE 标点往返断言。[实测日志](docs/verification.log)。

在 i5-12600KF 上运行 `python3 scripts/bench_vendor.py`：Cisco 示例（259 个产品，紧凑 JSON）平均 **1.22 ms**，合成 1,000 产品公告 **2.70 ms**；已解析的 CPE 每次比较 **594.48 ns**，约每秒 168 万次。结果只代表该环境。

`username/mooncsaf` 为本地占位命名空间。详见[贡献指南](CONTRIBUTING.md)、[变更记录](CHANGELOG.md)和[第三方说明](THIRD_PARTY_NOTICES.md)。项目采用 Apache-2.0。
