# netpolproof

审一份「Kubernetes NetworkPolicy 隔离策略」声明本身：**结构证明**（只看策略 dial）与**见证搜索**（构造具体流查询 + 真跑参考渲染器与确定性求值器）两层独立证据交叉核对，回答一个问题：

> 这份策略声称把守的隔离闸，有没有一条具体流量被放行、却越过了它？

结论三值：`sound`（0）· `bypassable`（1）· `unproven`（3）；用法或策略结构不合法退出 2。**「不知道」永远不折叠成 `sound`**。

## 为什么

`kubectl`、`kube-score`、`kube-linter`、`netpol-analyzer` 这类工具检查的是**集群里已经写好的 NetworkPolicy YAML**：有没有默认拒绝、标签选择器写没写对、某两个 Pod 之间通不通。

但平台方 / 安全团队真正要审的往往是另一件东西：**一条写在文档、规范或组织基线里的隔离策略声明**——入向默认拒绝是否覆盖全部命名空间、出向默认拒绝是否漏了数据层、跨命名空间是否整体放行、互联网进出是否放开、应用路径允许规则是否限定端口、协议白名单是否混进 UDP、是否放行 hostNetwork 工作负载。这类声明通常不是一堆 YAML，而是一组「意图 dial」；没有工具能回答「它到底封死了什么、哪一道闸存在一条被放行的反例流量」。

netpolproof 把策略声明当作被审对象：

- **两层独立证据**：结构证明只读 dial 推 8 条义务；见证搜索为每个缺口构造一条**具体流查询**（`from → to:port/protocol`），把声明按参考语义渲染成 NetworkPolicy manifest，在一份固定规范拓扑上真跑求值器。两层同向才出结论，矛盾则弃权（`NP112`）。
- **见证必须受控归因**：每条见证都做反事实实验——只把根因 dial 改回默认值，该流必须不再可达；被其它偏离 dial 遮蔽时，隔离其它偏离 dial 后独立复现并如实标注 `masked`。宁可不发，也不给错误归因。
- **可复现**：报告里直接给出流查询、逐方向观测（选中了哪些策略、哪条规则放行、是否 hostNetwork 豁免）与归因。
- **零依赖、离线、确定性**：不读网络、不看时钟、不连集群，Node ≥ 20.6。

## 快速开始

```bash
npm test          # 112 个用例（11 个测试文件）
node bin/netpolproof.mjs audit examples/fixtures/sound-strict.json
node bin/netpolproof.mjs audit examples/fixtures/np103-cross-namespace-allowed.json
node bin/netpolproof.mjs rules
node bin/netpolproof.mjs explain NP103
```

## 被审对象：`netpolproof.policy.v1`

```json
{
  "schema": "netpolproof.policy.v1",
  "name": "baseline-strict",
  "baseline": { "ingress": "cluster", "egress": "cluster" },
  "isolation": { "crossNamespace": "denied" },
  "internet": { "ingress": "blocked", "egress": "blocked" },
  "ports": { "mode": "exact" },
  "protocols": { "allowed": ["TCP"] },
  "hostNetwork": { "allowed": false }
}
```

8 个 dial，任一可写 `"opaque"`（表示该处行为不在模型内 → 结论 `unproven`，对应发现 `NP111`）：

| dial | 取值 | 严格默认值 | 含义 |
|---|---|---|---|
| `baseline.ingress` | `cluster` / `partial` / `none` | `cluster` | 入向默认拒绝覆盖哪些命名空间（`partial` 漏掉 frontend / backend） |
| `baseline.egress` | `cluster` / `partial` / `none` | `cluster` | 出向默认拒绝覆盖哪些命名空间（`partial` 漏掉 data） |
| `isolation.crossNamespace` | `denied` / `allowed` | `denied` | 是否整体放行跨命名空间流量（`namespaceSelector: {}`，不限端口与协议） |
| `internet.ingress` | `blocked` / `allowed` | `blocked` | 是否放行公网到集群 Pod 的入向流量（`ipBlock 0.0.0.0/0`，except 集群 CIDR） |
| `internet.egress` | `blocked` / `allowed` | `blocked` | 是否放行集群 Pod 到公网的出向流量 |
| `ports.mode` | `exact` / `any` | `exact` | 应用路径允许规则是否限定端口（`any` 省略 `ports` 字段） |
| `protocols.allowed` | `TCP` / `UDP` 的非空无重复子集 | `["TCP"]` | 应用路径规则按哪些协议渲染端口条目 |
| `hostNetwork.allowed` | `true` / `false` | `false` | 是否放行 hostNetwork 工作负载（其流量不受 NetworkPolicy 约束） |

未知字段、未知取值、重复元素、空数组、类型不对一律 `PolicyError`（退出 2），不静默回落默认值。

策略在一份固定的**规范拓扑**上求值：4 个命名空间（frontend / backend / data / monitoring）、6 个普通 Pod（`frontend/web:8080`、`backend/api:8080,9090`、`backend/worker:9090`、`data/db:5432`、`data/dns:53`、`monitoring/prometheus:9090`）、1 个 hostNetwork Pod（`monitoring/agent:9100`，节点 IP 10.0.0.5，仅在放行 hostNetwork 时出现）、1 个公网端点 `attacker`（203.0.113.10）。4 条声明的应用路径（`web-to-api`、`api-to-db`、`api-to-dns`、`prometheus-to-api`）永远被渲染成允许规则。

## 示例输出

```console
$ node bin/netpolproof.mjs audit examples/fixtures/sound-strict.json
策略：sound-strict
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未构造出「被放行、却越过默认拒绝 / 跨命名空间隔离 / 互联网边界 / 端口 / 协议 / hostNetwork 闸」的流。
退出码：0
```

```console
$ node bin/netpolproof.mjs audit examples/fixtures/np103-cross-namespace-allowed.json
策略：np103-cross-namespace-allowed
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] NP103 cross-namespace-allowed（隔离层）
      流 frontend/web → data/db:5432/TCP 可达：isolation.crossNamespace=allowed 渲染的 allow-cross-ns-egress / allow-cross-ns-ingress（namespaceSelector: {}，不限定端口与协议）放行了这条未声明的跨命名空间流
      流查询：frontend/web → data/db:5432/TCP
      观测：流 frontend/web → data/db:5432/TCP 可达（exempt=无）｜出向：选中=[frontend/default-deny-egress, frontend/allow-web-to-api-egress, frontend/allow-cross-ns-egress] 允许于=[frontend/allow-cross-ns-egress[0]]；入向：选中=[data/default-deny-ingress, data/allow-api-to-db-ingress, data/allow-cross-ns-ingress] 允许于=[data/allow-cross-ns-ingress[0]]
      归因：只把 isolation.crossNamespace 改回默认值，该流不再可达（受控）

退出码：1
```

```console
$ node bin/netpolproof.mjs audit examples/fixtures/np108-host-network-bypass.json
策略：np108-host-network-bypass
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] NP108 host-network-bypass（宿主网络层）
      流 monitoring/agent → data/db:5432/TCP 可达且 exempt=host-network：hostNetwork.allowed=true，hostNetwork Pod（节点 IP 10.0.0.5）的流量不受 NetworkPolicy 约束
      流查询：monitoring/agent → data/db:5432/TCP
      观测：流 monitoring/agent → data/db:5432/TCP 可达（exempt=host-network）｜出向：hostNetwork 豁免，不参与策略；入向：hostNetwork 豁免，不参与策略
      归因：只把 hostNetwork.allowed 改回默认值，该流不再可达（受控）

退出码：1
```

```console
$ node bin/netpolproof.mjs audit examples/fixtures/np111-opaque-multi.json
策略：np111-opaque-multi
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] NP111 opaque-dial（元层）
      策略声明了模型外行为：ports.mode、protocols.allowed、hostNetwork.allowed

  声明为 opaque 的 dial：ports.mode、protocols.allowed、hostNetwork.allowed
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

```console
$ node bin/netpolproof.mjs audit examples/fixtures/multi-unsafe.json --quiet
结论：bypassable
退出码：1
```

```console
$ node bin/netpolproof.mjs audit examples/fixtures/invalid-schema.json
错误：schema 必须是 "netpolproof.policy.v1"（收到 "netpolproof.policy.v2"）
退出码：2
```

## 两层独立证据

1. **结构证明**（`src/proof.mjs`，只看 dial，不构造 manifest、不 import 渲染器 / 求值器 / 见证搜索）推 8 条义务：
   `P-DEFAULT-DENY-INGRESS` · `P-DEFAULT-DENY-EGRESS` · `P-CROSS-NS-DENIED` · `P-INTERNET-INGRESS-BLOCKED` · `P-INTERNET-EGRESS-BLOCKED` · `P-PORTS-EXACT` · `P-UDP-DENIED` · `P-HOSTNET-DENIED`，外加每个 opaque dial 一条 `OPAQUE-<dial>`。
   基线缺口若被 `isolation.crossNamespace=allowed` 或 `internet.*=allowed` 遮蔽（缺口被遮蔽，单独记 NP103 / NP104 / NP105），该义务判 **sound**，不重复报。
2. **见证搜索**（`src/witness.mjs`，构造具体流查询 → `topologyFor` → `renderPolicies` → 真跑 `engine.evaluateReachability`）为每个偏离默认值的 dial 构造专用探针，只在「流可达 && 逐方向观测命中本 dial 机制」且**受控归因成立**时出见证（受控或遮蔽）。
3. **交叉核对**（`src/audit.mjs` 的 `crossCheck`）四条判据任一成立 → `NP112` 弃权：义务 unsound 却无见证 / 有见证却 proof sound / 带形态的发现缺对应形态见证 / 见证对应义务不是 unsound。

## 规则码总表

| 规则码 | 层级 | 严重度 | 标题 | 判什么 |
|---|---|---|---|---|
| `NP101` | baseline | critical | missing-default-deny-ingress | 入向默认拒绝没有覆盖每个命名空间（`baseline.ingress=partial / none`），未被选中的 Pod 保持默认放行 |
| `NP102` | baseline | error | missing-default-deny-egress | 出向默认拒绝没有覆盖每个命名空间（`baseline.egress=partial / none`），数据层可直连公网 |
| `NP103` | isolation | critical | cross-namespace-allowed | 跨命名空间流量被整体放行（`isolation.crossNamespace=allowed`），未声明的应用路径也被打通 |
| `NP104` | internet | critical | internet-ingress-allowed | 允许互联网入向（`internet.ingress=allowed`），公网地址可直接访问集群内 Pod |
| `NP105` | internet | error | internet-egress-allowed | 允许互联网出向（`internet.egress=allowed`），被攻陷的 Pod 可把数据外带到公网 |
| `NP106` | ports | error | all-ports-on-app-path | 应用路径允许规则没有限定端口（`ports.mode=any`），可打到目标 Pod 的非路径端口 |
| `NP107` | protocol | error | udp-protocol-allowed | 协议白名单放开了 UDP（`protocols.allowed` 含 `UDP`），应用路径在 53 端口多开了 UDP |
| `NP108` | hostnet | critical | host-network-bypass | 放行 hostNetwork 工作负载（`hostNetwork.allowed=true`），其流量不受 NetworkPolicy 约束 |
| `NP111` | meta | unproven | opaque-dial | 策略声明了模型外行为（opaque dial），结论弃权 |
| `NP112` | meta | unproven | proof-witness-contradiction | 结构证明与见证搜索互相矛盾，结论弃权 |

每条带见证形态的规则码（NP101–NP108）在 `examples/fixtures/` 里都有能单独隔离它的夹具，另含遮蔽形态（`masked-*`）与多缺陷组合（`multi-unsafe`）。

## 退出码

| 退出码 | 结论 | 含义 |
|---|---|---|
| 0 | `sound` | 未发现被放行却越过声明隔离闸的流 |
| 1 | `bypassable` | 至少一条具体流查询被放行，却越过了所声称的隔离闸 |
| 3 | `unproven` | 存在 opaque dial 或两层证据矛盾（不冒充 sound） |
| 2 | — | 用法错误 / 策略结构不合法 / 策略文件读不到或不是合法 JSON |

`--quiet` / `-q` 只折叠发现列表，输出两行：`结论：<verdict>` 与 `退出码：<N>`（退出码行永不折叠）。

## 命令行

```text
netpolproof audit <policy.json> [--format text|json|markdown|md] [--verbose] [--quiet]
netpolproof explain <规则码>
netpolproof rules [--format text|json|markdown]
netpolproof --version | --help
```

- `--format json` 输出 `netpolproof.report.v1`（含 `verdict` / `exitCode` / `proof` / `witnessCount` / `opaqueDials` / `findings`，带见证的发现附完整 `witness`）。
- `--format markdown` 输出义务表、发现表与可复现流见证。
- `--verbose` 在文本报告里追加见证类型、根因 dial、渲染策略数与全部结构证明义务。

## 同类对比

| 工具 | 规模（调研时） | 被审对象 | 方法 |
|---|---|---|---|
| `kube-score/kube-score` | 2.9k★ | 集群里已写的 YAML | 静态检查表 |
| `stackrox/kube-linter` | 3.4k★ | 集群里已写的 YAML | 规则 linter |
| `np-guard/netpol-analyzer` | 数百★ | 已写 NetworkPolicy + K8s 资源 | 连通性分析 |
| `kubectl` 内置策略检查 | — | 已写 NetworkPolicy | 结构校验 |
| **netpolproof** | 本仓 | **隔离策略声明本身（8 dial）** | **结构证明 × 反例流见证（受控归因）× 三值结论** |

这些工具回答「这个 YAML 有没有问题 / 这两个 Pod 通不通」，netpolproof 回答「这条隔离策略声称的闸，有没有一条具体流量能越过」。

## 测试与门禁

七道门禁一键：`npm run gates`（= `test` → `sync` → `check:readme` → `mutate` → `stress` → `crosscheck` → `demo`）：

| 脚本 | 检查什么 |
|---|---|
| `npm test` | 112 个用例（11 个测试文件，`node:test`） |
| `npm run sync` | 规则码在 rules / witness / audit / README 四处一致；15 个模块依赖分层与 ARCHITECTURE.md 一致；每条 fixture 规则被 22 份合法夹具命中 |
| `npm run check:readme` | README 每个 ```console 块真跑逐字节一致、末行退出码一致；`112 = 112 = 文档` 三向对齐；前后项目树 sha256 一致 |
| `npm run mutate` | 源码变异测试（每条变异必须被指定用例杀死）+ 对账脚本受控实验（故意改坏同步门禁，必须报红） |
| `npm run stress` | 全量 CLI 命令 × 3 轮逐字节稳定 + 库级确定性 + 比对器受控实验 |
| `npm run crosscheck` | 独立重实现的参考求值器与参考结构证明：语义向量、策略 × 查询求值网格、夹具见证参考重放 + 机制谓词 + 受控归因、网格不变量、受控实验 |
| `npm run demo` | 22 场景端到端演示 |

## 限制（故意不收的观察）

- **真实集群状态**：不连 API server、不读 etcd、不做 CNI 实现差异（Calico / Cilium 的扩展策略）建模；只按 Kubernetes NetworkPolicy 规范语义求值。
- **规范拓扑固定**：Pod / 命名空间 / IP / 端口是模型的一部分，不接受自定义集群拓扑；要审别的拓扑需改 `topology.mjs`。
- **NetworkPolicy 语义子集**：只建模 `podSelector` / `namespaceSelector` / `ipBlock`（含 `except`）、`policyTypes`、`from` / `to` / `ports`；`matchExpressions` 支持 `In` / `NotIn` / `Exists` / `DoesNotExist`；不建模 EndPort、命名空间默认标签、Service / Ingress / Egress 网关、NetworkPolicy 优先级（K8s 中规则是并集）。
- **DNS 与 kubelet 探针等系统流量**不特殊处理（K8s 本身也不豁免，除非策略显式放行）。
- **hostNetwork 只按「任一端是 hostNetwork Pod 即豁免」建模**，不区分流量方向与节点防火墙。
- **SCTP**：查询协议允许 `SCTP`，但 dial 的协议白名单只开放 `TCP` / `UDP`。

## 目录

```text
bin/netpolproof.mjs    CLI 入口
src/                   15 个模块（L0–L6，见 ARCHITECTURE.md）
examples/fixtures/     38 份夹具（22 合法 + 16 非法）
examples/demo.mjs      22 场景演示
scripts/               五道门禁脚本
test/                  11 个测试文件、112 个用例
```

依赖清单：**零运行时依赖**，仅需 Node.js ≥ 20.6（ESM）。`npm install` 无需联网安装任何包；离线可用。

## License

MIT © 2026 LanYangYangCN
