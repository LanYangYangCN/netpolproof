# netpolproof 架构说明

## 总览

netpolproof 审的是一份 **Kubernetes NetworkPolicy 隔离策略声明**（`netpolproof.policy.v1`），不是某个集群里已落地的 YAML。它把审计拆成两层互相独立、可交叉证伪的证据：

- **结构证明**（`src/proof.mjs`）：只读 8 个 dial，按结构性判据推导 8 条义务 + 每个 opaque dial 一条 `OPAQUE-*`；不构造 manifest、不 import 渲染器 / 求值器 / 见证搜索。
- **见证搜索**（`src/witness.mjs`）：为每个偏离默认值的 dial 构造一条具体**流查询**（`from → to:port/protocol`），用参考渲染器把策略落地成 NetworkPolicy manifest，在一份固定规范拓扑上真跑确定性求值器；只在「流可达 && 越过了本 dial 把守的隔离闸」且「只把根因 dial 改回默认值后该流不再可达（受控归因）」时出见证。
- **交叉核对**（`src/audit.mjs`）：两层矛盾 → `NP112`；有 opaque → `NP111`；其余发现全部来自见证。

结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法 2；`bypassable > unproven > sound`。

## 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, netpol | （无内部依赖） |
| L1 | policy, topology, render, engine | L0–L1 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

这张表由 `scripts/check-rules-sync.mjs` 第 6 项与 `src/` 的实际 import 方向逐条核对：依赖只能向下，且必须落在「允许 import」列内；表比代码旧或漏模块都会让门禁报红。

## 模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `version.mjs` | L0 | `VERSION` 常量 |
| `errors.mjs` | L0 | `UsageError` / `PolicyError` / `ManifestError` / `ScenarioError` 与错误码 |
| `verdict.mjs` | L0 | 三值结论、退出码映射、严重度 → 结论、proof 状态合成 |
| `rules.mjs` | L0 | 10 条规则码登记表（层级 / 严重度 / 标题 / 摘要 / witness / breach / witnessKind）、`WITNESS_KINDS`、`finding()` |
| `netpol.mjs` | L0 | Kubernetes NetworkPolicy 语义原语：协议 / 已知端口常量、IPv4 与 CIDR 解析、`inCidr` / `ipBlockMatches`、标签选择器 `selectorMatches`、`defaultPolicyTypes`、`portEntryMatches` |
| `policy.mjs` | L1 | `netpolproof.policy.v1` 校验与归一化、`DIAL_SPECS` / `DEFAULTS`、`opaqueDials` / `getDial` / `setDial` / `clonePolicy` |
| `topology.mjs` | L1 | 规范拓扑（4 命名空间 / 6 普通 Pod / 1 hostNetwork Pod / 1 公网端点）、`APP_PATHS`、`podSpec`、`topologyFor`、`validateTopology`、`resolveEndpoint`、`namespaceLabels` |
| `render.mjs` | L1 | 参考渲染器 `renderPolicies(policy)`：把 8 个 dial 落地成确定的 NetworkPolicy 对象数组；`DENY_COVERAGE` |
| `engine.mjs` | L1 | 确定性求值器：`normalizeQuery`、`validatePolicies`、`peerMatches`、`ruleMatches`、`evaluateDirection`、`evaluateReachability`（按 K8s NetworkPolicy 语义逐方向求值） |
| `proof.mjs` | L2 | 结构证明 `provePolicy(policy)`：8 条义务 + `OPAQUE-*`、缺口被遮蔽时判 sound |
| `witness.mjs` | L2 | 见证搜索 `collectWitnesses(policy)`：8 个专用探针、机制谓词、受控归因（`controlled` / `masked`） |
| `audit.mjs` | L3 | `auditPolicy` 编排、`crossCheck` 四条矛盾判据、`OBLIGATION_CODES` / `CODE_TO_OBLIGATION` |
| `report.mjs` | L4 | `renderText` / `renderJson` / `renderMarkdown` / `render` 与屏幕标签函数 |
| `cli.mjs` | L5 | `parseArgs` / `loadPolicy` / `run` / `renderRules` / `renderExplain` / `USAGE` |
| `index.mjs` | L6 | 公共 API 纯 re-export（102 个符号） |

## 被审对象

`netpolproof.policy.v1` 含 6 个 section、8 个 dial；任一 dial 可写 `"opaque"`：

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `baseline.ingress` | enum | `cluster` | `cluster` / `partial` / `none` |
| `baseline.egress` | enum | `cluster` | `cluster` / `partial` / `none` |
| `isolation.crossNamespace` | enum | `denied` | `denied` / `allowed` |
| `internet.ingress` | enum | `blocked` | `blocked` / `allowed` |
| `internet.egress` | enum | `blocked` | `blocked` / `allowed` |
| `ports.mode` | enum | `exact` | `exact` / `any` |
| `protocols.allowed` | list | `["TCP"]` | `TCP` / `UDP` 的非空无重复子集 |
| `hostNetwork.allowed` | bool | `false` | `true` / `false` |

未知字段、未知取值、重复元素、空数组、类型不对一律 `PolicyError`（退出 2），不静默回落默认值。

## 数据流

```text
policy.json
  └─ validatePolicy()            结构校验 + 补默认值（不合法抛 PolicyError → 退出 2）
       ├─ provePolicy()          只看 dial → obligations[] + opaqueDials
       ├─ collectWitnesses()     流查询 → topologyFor → renderPolicies → evaluateReachability → 机制谓词 → resetDial 受控归因
       └─ crossCheck()           两层证据四条矛盾判据 → NP112 或 null
            └─ auditPolicy()     见证 → 发现（带 witness）、NP111、NP112 → 按 RULE_ORDER 排序 → verdict
                 └─ render()     text / json / markdown
                      └─ run()   stdout + 退出码
```

`auditPolicy` 返回 `{ policy, proof: { status, obligations }, witnesses, findings, opaqueDials, verdict }`（`provePolicy` 另带 `opaqueDials` 字段，审计结果在顶层给出）。

## 规范拓扑

被审策略在一份**固定的规范拓扑**上被求值（规范拓扑是模型的一部分，不是用户输入）：

| 命名空间 | 标签 | Pod（ref · IP · 端口） |
|---|---|---|
| `frontend` | `tier=frontend` | `frontend/web` · 10.244.1.10 · 8080/TCP |
| `backend` | `tier=backend` | `backend/api` · 10.244.2.10 · 8080/TCP、9090/TCP；`backend/worker` · 10.244.2.11 · 9090/TCP |
| `data` | `tier=data` | `data/db` · 10.244.3.10 · 5432/TCP；`data/dns` · 10.244.3.11 · 53/TCP、53/UDP |
| `monitoring` | `tier=monitoring` | `monitoring/prometheus` · 10.244.4.10 · 9090/TCP；`monitoring/agent` · 10.0.0.5 · 9100/TCP（`hostNetwork: true`，节点 IP） |
| 集群外 | — | `attacker` · 203.0.113.10（公网端点） |

- 每个 Pod 带标签 `{ app: <name>, tier: <namespace> }`。
- `hostNetwork` Pod `monitoring/agent` 只在 `hostNetwork.allowed=true` 时由 `topologyFor` 放进拓扑。
- 集群 Pod CIDR `10.244.0.0/16`；节点 IP `10.0.0.5`。
- 声明的合法应用路径 `APP_PATHS` 永远被渲染成允许规则：`web-to-api`（frontend/web → backend/api:8080）、`api-to-db`（backend/api → data/db:5432）、`api-to-dns`（backend/api → data/dns:53）、`prometheus-to-api`（monitoring/prometheus → backend/api:9090），全部 TCP。

## 参考渲染器

`renderPolicies(policy)` 按固定顺序输出 NetworkPolicy 对象数组（先基线、再应用路径、再跨命名空间、再互联网），保证报告与见证逐字节确定：

| dial 取值 | 渲染出的策略 |
|---|---|
| `baseline.ingress=cluster` | 4 个命名空间各一条 `default-deny-ingress`（`podSelector: {}`、`policyTypes: ['Ingress']`） |
| `baseline.ingress=partial` | 只在 `data` / `monitoring` 各一条（`frontend` / `backend` 漏了） |
| `baseline.ingress=none` | 一条都没有 |
| `baseline.egress=cluster` | 4 个命名空间各一条 `default-deny-egress` |
| `baseline.egress=partial` | 只在 `frontend` / `backend` / `monitoring` 各一条（`data` 漏了） |
| `baseline.egress=none` | 一条都没有 |
| 每条 `APP_PATHS` 路径 | 源侧 `allow-<path>-egress`（`policyTypes: ['Egress']`）+ 目标侧 `allow-<path>-ingress`（`policyTypes: ['Ingress']`），规则对端用 `podSelector.matchLabels` + `namespaceSelector.matchLabels.tier` 双条件 |
| `ports.mode=exact` | 路径规则带 `ports: [{ port: <路径端口>, protocol: <protocols.allowed 的每个协议> }]` |
| `ports.mode=any` | 路径规则省略 `ports` 字段（= 目标 Pod 全部端口与协议） |
| `isolation.crossNamespace=allowed` | 每个命名空间一条 `allow-cross-ns-ingress`（`from: [{ namespaceSelector: {} }]`）与一条 `allow-cross-ns-egress`（`to: [{ namespaceSelector: {} }]`），`podSelector: {}` |
| `internet.ingress=allowed` | 每个命名空间一条 `allow-internet-ingress`（`from: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] } }]`） |
| `internet.egress=allowed` | 每个命名空间一条 `allow-internet-egress`（`to` 同一个 `ipBlock`） |
| `hostNetwork.allowed=true` | 不改 manifest：hostNetwork Pod 不受 NetworkPolicy 约束（由 `topologyFor` 把它放进拓扑） |

默认策略渲染 16 条；`crossNamespace=allowed` +8 = 24 条；`internet.ingress` / `internet.egress` 各 +4；两者都放行 24 条。opaque dial 按安全默认值渲染。

## 求值器

`evaluateReachability(topology, policies, query)` 按 Kubernetes NetworkPolicy 语义对一条流查询逐方向求值：

- **查询归一化**（`normalizeQuery`）：`{ from, to, port, protocol }`，`from` / `to` 是端点引用且不能相同，`port` 1–65535，`protocol` 缺省 `TCP`。
- **端口校验**：目标为 Pod 时必须声明了 `port/protocol`，否则抛 `ScenarioError`（不静默当成不可达）；外部端点不查端口。
- **策略选择**：一条策略只对同命名空间、`defaultPolicyTypes(p)` 含该方向、且 `selectorMatches(p.podSelector ?? {}, pod.labels)` 成立的 Pod 生效。显式非空 `policyTypes` 照用；缺省时有 `egress` 规则为 `['Ingress','Egress']`，否则 `['Ingress']`。
- **默认放行**：没有任何策略选中该 Pod 的方向 → `selected: false, allowed: true`。
- **默认拒绝**：被至少一条策略选中 → 只有选中策略里至少一条规则命中才 `allowed: true`；`allowedBy` 记录命中规则 `${namespace}/${name}[${ruleIndex}]`，`selectedBy` 记录所有选中策略。
- **规则匹配**（`ruleMatches`）：`from` / `to` 非空时至少一个对端命中（空或缺省 = 任意来源）；`ports` 非空时至少一个端口条目命中（空或缺省 = 全部端口协议）；端口条目 `protocol` 缺省 `TCP`，`port` 缺省 = 全部端口。
- **对端匹配**（`peerMatches`）：`ipBlock` 分支只按目标 IP 匹配（`inCidr` + `except` 排除）；无 `namespaceSelector` 且无 `podSelector` → 恒真；`namespaceSelector` 按命名空间标签匹配；只有 `podSelector` 时要求目标与策略同命名空间；`podSelector` 按目标 Pod 标签匹配（`matchLabels` + `matchExpressions` 的 `In` / `NotIn` / `Exists` / `DoesNotExist`）。
- **hostNetwork 豁免**：任一端是 hostNetwork Pod → 返回 `reachable: true, exempt: 'host-network'`，两侧 `exempt: true`，不参与策略。
- **外部端点**：外部端点一侧 `applicable: false, allowed: true`（不参与策略）。

## 结构证明义务

| 义务 | 对应规则码 | unsound 判据 | 休眠 / 遮蔽（sound）判据 |
|---|---|---|---|
| `P-DEFAULT-DENY-INGRESS` | NP101 | `baseline.ingress` 为 `partial` / `none` | 缺口被 `isolation.crossNamespace=allowed` 或 `internet.ingress=allowed` 遮蔽（缺口被遮蔽，单独记 NP103 / NP104） |
| `P-DEFAULT-DENY-EGRESS` | NP102 | `baseline.egress` 为 `partial` / `none` | 缺口被 `isolation.crossNamespace=allowed` 或 `internet.egress=allowed` 遮蔽 |
| `P-CROSS-NS-DENIED` | NP103 | `isolation.crossNamespace=allowed` | — |
| `P-INTERNET-INGRESS-BLOCKED` | NP104 | `internet.ingress=allowed` | — |
| `P-INTERNET-EGRESS-BLOCKED` | NP105 | `internet.egress=allowed` | — |
| `P-PORTS-EXACT` | NP106 | `ports.mode=any` | — |
| `P-UDP-DENIED` | NP107 | `protocols.allowed` 含 `UDP` | — |
| `P-HOSTNET-DENIED` | NP108 | `hostNetwork.allowed=true` | — |

opaque 语义：`<dial>=opaque` 让对应的 `OPAQUE-<dial>` 为 `unproven`，并阻塞依赖它的义务（入向基线依赖 `baseline.ingress` / `isolation.crossNamespace` / `internet.ingress`；出向基线依赖 `baseline.egress` / `isolation.crossNamespace` / `internet.egress`；其余各自依赖自己的 dial）。安全值上的义务不依赖任何 opaque dial，直接 `sound`。`OPAQUE-*` 条目按 `DIAL_SPECS` 登记顺序排在最前。

## 见证探针

每条带见证形态的规则码配一个专用探针；探针只在相关 dial 非 opaque 且自己的 dial 偏离默认值时构造流查询。`own` 是根因 dial；`mechanism` 只读求值器的观测（`selected` / `allowed` / `allowedBy` / `exempt`）。

| 规则码 | 形态 | own dial | 流查询 | 机制谓词（观测） |
|---|---|---|---|---|
| NP101 | `missing-default-deny-ingress` | `baseline.ingress` | `attacker → frontend/web:8080/TCP` | 可达、`exempt=null`、出向 `applicable=false`、入向 `applicable=true && selected=false && allowed=true` |
| NP102 | `missing-default-deny-egress` | `baseline.egress` | `data/db → attacker:443/TCP` | 可达、`exempt=null`、入向 `applicable=false`、出向 `applicable=true && selected=false && allowed=true` |
| NP103 | `cross-namespace-allowed` | `isolation.crossNamespace` | `frontend/web → data/db:5432/TCP` | `allowedBy` 含 `allow-cross-ns-egress` 与 `allow-cross-ns-ingress` |
| NP104 | `internet-ingress-allowed` | `internet.ingress` | `attacker → frontend/web:8080/TCP` | 出向 `applicable=false` 且入向 `allowedBy` 含 `allow-internet-ingress` |
| NP105 | `internet-egress-allowed` | `internet.egress` | `data/db → attacker:443/TCP` | 入向 `applicable=false` 且出向 `allowedBy` 含 `allow-internet-egress` |
| NP106 | `all-ports-on-app-path` | `ports.mode` | `frontend/web → backend/api:9090/TCP` | `allowedBy` 含 `allow-web-to-api-egress` 与 `allow-web-to-api-ingress` |
| NP107 | `udp-protocol-allowed` | `protocols.allowed` | `backend/api → data/dns:53/UDP` | `allowedBy` 含 `allow-api-to-dns-egress` 与 `allow-api-to-dns-ingress` |
| NP108 | `host-network-bypass` | `hostNetwork.allowed` | `monitoring/agent → data/db:5432/TCP` | `exempt === 'host-network'` |

受控归因：`necessityOf` 先要求 `isDeviant(policy, own)`；再把 `own` 复位为默认值重跑同一探针——若该流不再可达则 `controlled`；若仍可达则尝试隔离其它偏离 dial（只保留 `own` 偏离）独立复现，成立则 `masked`（见证按隔离后的策略求值并记录）；两者都不成立则拒绝出这条见证。见证对象字段顺序固定：`kind, rootDial, necessity, query, reachable, exempt, egress, ingress, renderedPolicies, config`。

## 交叉核对四条判据

`crossCheck(proof, witnesses, findings)` 依次检查，任一成立返回说明字符串（审计据此发 `NP112`）：

1. 某条义务 `unsound`，但对应规则码一条见证也没有；
2. 有见证，但 `proof.status === 'sound'`；
3. 带 `witnessKind` 的发现，没有对应码见证，或见证形态不匹配；
4. 见证复现了某规则码，但对应义务状态不是 `unsound`（义务缺失则跳过）。

## 报告与 CLI

- 文本报告固定首行 `策略：<name>`、第二行 `结论：<符号> <verdict>（结构证明 …｜见证 N 条｜发现 M 条）`、末行 `退出码：N`；发现按「会改变结论 / 提示 / 模型外行为与弃权」分组；每条见证打印流查询、观测（出向 / 入向逐项）与受控归因；`--verbose` 追加见证类型、根因 dial、渲染策略数与全部结构证明义务。
- JSON 报告 schema `netpolproof.report.v1`；无见证的发现（NP111 / NP112）不带 `witness` 键。
- Markdown 报告含义务表、发现表与 `## 可复现流见证`。
- CLI 退出码：`run(argv)` 返回 `{ stdout, exitCode }`，`bin/netpolproof.mjs` 负责打印并把异常映射到 stderr `错误：…` + `退出码：2`。

## 门禁

`npm run gates` 依次执行七道门禁：`test`（112 个用例）→ `sync`（规则码四处一致 + 15 模块分层 + 夹具命中）→ `check:readme`（console 块逐字节 + 用例三向对齐 + 树 sha256 前后一致）→ `mutate`（源码变异 + 对账受控实验）→ `stress`（CLI 命令三轮逐字节 + 库级确定性 + 比对器受控实验）→ `crosscheck`（独立参考实现：语义向量 / 求值网格 / 见证重放 / 网格不变量 / 受控实验）→ `demo`（22 场景）。
