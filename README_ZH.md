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

`validate` 无阻断错误返回 0，文档无效返回 1，参数或 I/O 错误返回 2。`harness-eval` 对成功完成评估的无效 CSAF 文件也返回 0。`triage` 接收 JSON 字符串数组和至多 128 份公告，输入无效则整个批次失败；同刻冲突属于正常裁决结果。

## 复核

安装可长期使用的 Linux Node 22（本机为 `~/.local/bin/node`，v22.14.0），以及 Git、MoonBit、GCC 和 Python 3.10+。以下检查从 Git 检出根目录运行，不依赖历史构建目录。`build-cli.sh` 先构建 Native release，成功后才安装到 `_build/bin/csaf-check`，冒烟测试和差分都用这一份。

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

包检查比对受控文件、`moon package --list` 与实际 ZIP 的成员及字节；另在临时目录解包，执行全目标检查、3 项 Native 文档测试和独立 `moon.work` 消费者导入。只核验本地工作区包（`xujinyang/mooncsaf`），不代表已通过 registry 安装。

**外部夹具（不入包）。** 可把 `spec` 改为其他检出根目录，不能指向其 data 子目录。仅首次获取需要联网；已存在的目录不会被覆盖。

```sh
spec=../csaf-spec
if [ ! -e "$spec" ]; then
  git init "$spec" &&
  git -C "$spec" fetch --depth 1 https://github.com/oasis-tcs/csaf.git e8fdccc765bca69456a91daa6a847288803164c1 &&
  git -C "$spec" checkout --detach FETCH_HEAD
fi
```

在交互式 Bash 中分别执行以下两步。第一步校验固定 HEAD、索引 SHA-256 和夹具，保留严格退出码，当前应为 **1**：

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

第二步只读已完成的逐例报告和真实退出码；三例必须精确相等，不能少、不能多，也不能换文件。严格作业仍为失败，不是官方认证。

```sh
python3 scripts/check_baseline.py --spec-dir "$spec" --strict-exit "$(cat _build/oasis.exit)"
```

| OASIS 层 | 指定规则匹配 | 整文有效性一致 | 两者均一致 |
|---|---:|---:|---:|
| mandatory | 147/147 (100.00%) | 147/147 | 147/147 |
| optional | 51/51 (100.00%) | 49/51 | 49/51 |
| informative | 40/41 (97.56%) | 41/41 | 40/41 |
| **Σ** | **238/239 (99.58%)** | **237/239** | **236/239** |

**严格 Harness 返回 1。** 两份可选样例同时违反 6.1.25，另有一份信息级样例缺少离线 HTTP 状态证据。见[三处差异与 CI 策略](docs/conformance.md#discrepancies)。索引只指定目标规则和整文有效性，不枚举全部诊断。

三端核心各 **28/28 测试块**（含 3 个文档块、5 个摘要作用域块、1 个 HTTP 三态块）。576 次 CPE 标点往返、5×5 属性关系、140 组 OpenVEX 组合和 48 组分诊组合是块内断言，不是独立测试数。239 份外部文档与 Native-only CLI 黑盒测试另计。[验证日志](docs/verification.log)。

受控 `*.mbt` 共 **6,624 物理行**：核心实现与辅助逻辑 3,356，Native CLI 172，派生模型与表 2,452，测试 612，基准 32。不能把总数当成手写算法行数。[统计边界](docs/design.md#source-accounting)。

[历史 Native release 基准](docs/benchmarks.md)（i5-12600KF）：真实 Cisco 示例 259 个产品 ID，紧凑输入平均 **1.22 ms**；**synthetic（合成）1,000 产品**平均 **2.70 ms**，不是厂商千产品样本。预解析 CPE 比较平均 **594.48 ns**，不是 CLI 吞吐保证。

模块命名空间为 `xujinyang/mooncsaf`（本地源码仓，尚未发布到 registry）。详见[贡献指南](CONTRIBUTING.md)、[变更记录](CHANGELOG.md)和[第三方说明](THIRD_PARTY_NOTICES.md)。项目采用 Apache-2.0。
