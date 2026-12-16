#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 见证形态 /
// README / 分层表 / 夹具命中改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。
//
// 用法：
//   node scripts/mutate.mjs            # 全部变异 + 全部对账实验
//   node scripts/mutate.mjs P,Q        # 只跑 id 以 P 或 Q 开头的
//   node scripts/mutate.mjs --lint     # 只核对每条 find 是否恰好出现 1 次、每个 expect 是否是用例名

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const ARG = process.argv[2] ?? null;
const ONLY = ARG && ARG !== '--lint' ? ARG.split(',') : null;
const picked = (id) => !ONLY || ONLY.some((p) => id.startsWith(p));

const T = {
  // ── verdict.test.mjs ─────────────────────────────────────────
  RULES_BASIC: '规则表：10 条规则码按 NP101..NP112 登记，层级与严重度合法',
  RULES_LAYERS: '规则表：层级分布（baseline/isolation/internet/ports/protocol/hostnet/meta）与 meta 只放弃权',
  RULES_BREACH: '规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码',
  RULES_KINDS: '规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复',
  RULES_LABELS: '规则表：LAYER_LABELS 覆盖每个层级且含中文说明',
  FINDING_UNKNOWN: 'finding：未登记的规则码抛错',
  FINDING_WITNESS: 'finding：带 witness 才出现 witness 键，字段与规则表一致',
  VERDICT_EFFECT: 'verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）',
  VERDICT_PRIORITY: 'verdict：verdictFromFindings 优先级 bypassable > unproven > sound',
  VERDICT_EXIT: 'verdict：exitCodeForVerdict 与未知结论回落 2',
  VERDICT_COMBINE: 'verdict：combineProofStatuses 合成顺序 unsound > unproven > sound',
  ERRORS: 'errors：四类错误的 name 与 code',
  VERSION_TEST: 'version：VERSION 与 package.json 一致',

  // ── netpol.test.mjs ──────────────────────────────────────────
  NETPOL_CONST: 'netpol：常量 PROTOCOLS / DIAL_PROTOCOLS / KNOWN_PORTS / POLICY_TYPES 固定',
  NETPOL_IPV4: 'netpol：parseIPv4 拒绝非法格式与越界，接受 0 与 255',
  NETPOL_CIDR: 'netpol：parseCidr 解析 base/mask，拒绝越界前缀与坏格式',
  NETPOL_INCIDR: 'netpol：inCidr 命中与边界（/0 匹配全部、/32 只匹配单地址）',
  NETPOL_IPBLOCK: 'netpol：ipBlockMatches 的 cidr 命中与 except 排除',
  NETPOL_SELECTOR: 'netpol：selectorMatches 的 matchLabels / matchExpressions 四种算子与空选择器',
  NETPOL_SELECTOR_BAD: 'netpol：selectorMatches 拒绝非法选择器形状',
  NETPOL_DEFAULTTYPES: 'netpol：defaultPolicyTypes 的 K8s 默认化（显式声明照用、含 egress 规则加 Egress）',
  NETPOL_PORTENTRY: 'netpol：portEntryMatches 的 protocol 缺省 TCP 与 port 缺省全端口',

  // ── policy.test.mjs ──────────────────────────────────────────
  POLICY_CONST: 'policy：常量 SCHEMA / SECTIONS / OPAQUE 固定',
  POLICY_DEFAULTS: 'policy：默认值是一份严格策略（DIAL_SPECS 8 项，默认与 DEFAULTS 一致）',
  POLICY_NAMES: 'policy：DIAL_NAMES 顺序固定，LIST / ENUM / BOOL 划分正确',
  POLICY_MINIMAL: 'policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入',
  POLICY_ENUM: 'policy：enum dial 非法取值 / 非字符串抛 PolicyError',
  POLICY_BOOL: 'policy：bool dial 非布尔抛 PolicyError',
  POLICY_LIST: 'policy：list dial 类型错 / 未知取值 / 重复元素 / 非字符串元素 / 空数组抛 PolicyError',
  POLICY_OPAQUE: 'policy：opaque 对四类 dial 都合法，opaqueDials 按登记顺序',
  POLICY_SHAPE: 'policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError',
  POLICY_SCHEMA_NAME: 'policy：schema 不符 / name 非空字符串校验',
  POLICY_GETSET: 'policy：getDial / setDial / clonePolicy 语义',
  POLICY_INVALID_FIX: 'policy：全部非法夹具在结构校验层抛 PolicyError',

  // ── topology.test.mjs ────────────────────────────────────────
  TOPO_CONST: 'topology：常量（CIDR / IP / 命名空间 / Pod / 外部端点）固定',
  TOPO_BASEPODS: 'topology：BASE_PODS 的端点、端口与 IP 唯一',
  TOPO_PODSPEC: 'topology：podSpec 按引用取规格，未知引用返回 null',
  TOPO_TOPOLOGYFOR: 'topology：topologyFor 随 hostNetwork.allowed 增减 hostNetwork Pod（opaque 按默认）',
  TOPO_DEEPCOPY: 'topology：topologyFor 返回深拷贝（改结果不影响常量）',
  TOPO_VALIDATE: 'topology：validateTopology 拒绝缺字段 / 重复端点 / 非对象',
  TOPO_RESOLVE: 'topology：resolveEndpoint 解析 Pod 与外部端点，未知引用抛 ScenarioError',
  TOPO_NSLABELS: 'topology：namespaceLabels 取命名空间标签，未知命名空间为空对象',
  RENDER_COVERAGE: 'render：DENY_COVERAGE 覆盖表（cluster 全 4、partial 漏 frontend/backend 与 data、none 空）',
  RENDER_DEFAULT: 'render：默认严格策略渲染 —— 8 条 default-deny + 8 条路径规则（4 路径 × 进出）',
  RENDER_PORTS: 'render：ports.mode=exact 的端口条目按 protocols.allowed 展开；any 省略 ports',
  RENDER_CROSSNS: 'render：crossNamespace=allowed 渲染 allow-cross-ns-ingress/egress（namespaceSelector: {}）',
  RENDER_INTERNET: 'render：internet.ingress/egress=allowed 渲染 ipBlock 0.0.0.0/0 except 10.244.0.0/16',
  RENDER_ORDER: 'render：输出顺序固定（基线 → 路径 → 跨命名空间 → 互联网），且不修改策略',

  // ── engine.test.mjs ──────────────────────────────────────────
  ENGINE_QUERY: 'engine：normalizeQuery 校验并缺省 protocol=TCP',
  ENGINE_VALIDATE: 'engine：validatePolicies 拒绝非法策略形状（ManifestError）',
  ENGINE_VALIDATE_OK: 'engine：validatePolicies 接受空清单与合法清单，返回原数组',
  ENGINE_PEER: 'engine：peerMatches 四种形态（空 peer / podSelector / namespaceSelector / ipBlock）',
  ENGINE_DIRECTION: 'engine：evaluateDirection 外部端点不参与策略、无策略选中默认放行、选中后默认拒绝',
  ENGINE_STRICT: 'engine：evaluateReachability 默认严格策略 —— 应用路径可达、未声明路径不可达',
  ENGINE_BASELINE: 'engine：baseline 缺口 —— 未被任何策略选中的 Pod 保持默认放行',
  ENGINE_HOSTNET: 'engine：hostNetwork Pod 任一端 → 双向豁免 exempt=host-network',
  ENGINE_SCENARIO: 'engine：evaluateReachability 对未暴露端口 / 未知端点 / 非法查询抛 ScenarioError',
  ENGINE_IMMUTABLE: 'engine：evaluateReachability 不修改拓扑与策略输入，且确定性',

  // ── proof.test.mjs ───────────────────────────────────────────
  PROOF_DEFAULT: 'proof：默认严格策略 8 条义务全 sound，status sound，opaqueDials 空',
  PROOF_DEVIATE: 'proof：各 dial 偏离 → 对应义务 unsound 且其余义务 sound',
  PROOF_MASKED: 'proof：baseline 缺口被跨命名空间 / 互联网放行遮蔽时判 sound 并在 detail 标注',
  PROOF_OPAQUE_SINGLE: 'proof：单个 opaque dial 产生 OPAQUE-* 义务在最前并阻塞相关义务',
  PROOF_OPAQUE_MULTI: 'proof：多 opaque 的顺序与阻塞范围（opaque 义务按 dial 登记顺序排在最前）',
  PROOF_IMMUTABLE: 'proof：provePolicy 不改输入、可重入、返回结构键序固定',

  // ── witness.test.mjs ─────────────────────────────────────────
  WITNESS_KIND: 'witness：KIND_OF_CODE 与规则表 witnessKind 一一对应，ALL_DIALS 等于 DIAL_NAMES',
  WITNESS_PROBES: 'witness：PROBE_QUERIES 每条规则码的流查询固定',
  WITNESS_ISDEVIANT: 'witness：isDeviant 对默认 / opaque / 缺失返回 false，对偏离返回 true，数组顺序敏感',
  WITNESS_RESET: 'witness：resetDial / isolateDial / effectiveConfig 语义与不改输入',
  WITNESS_OPAQUE_SKIP: 'witness：默认严格策略与 opaque 策略无见证；相关 dial 为 opaque 时跳过探针',
  WITNESS_PROBE8: 'witness：8 个单缺陷探针的见证内容（根因 dial、受控归因、观测字段、message）',
  WITNESS_MASKED: 'witness：masked 归因 —— 被其它偏离 dial 遮蔽时隔离后独立复现',
  WITNESS_KEYS: 'witness：见证键序固定，且见证观测可用同一策略重跑求值器复现',
  WITNESS_UNKNOWN: 'witness：未知 dial 名 resetDial / isolateDial 抛错',

  // ── audit.test.mjs ───────────────────────────────────────────
  AUDIT_OBL: 'audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 覆盖 8 条义务与 8 条规则码',
  AUDIT_DEFAULT: 'audit：默认严格策略 —— sound，键序固定，0 见证 0 发现',
  AUDIT_SINGLE: 'audit：单缺陷策略 —— bypassable，发现与见证一一对应，subject 等于根因 dial',
  AUDIT_MULTI: 'audit：multi-unsafe —— 6 条发现按规则表顺序排列，necessity 分布正确',
  AUDIT_OPAQUE: 'audit：opaque 策略 —— 仅 NP111，无见证，message 列出全部 opaque dial，结论 unproven',
  AUDIT_OPAQUE_PLUS: 'audit：opaque 与真实缺陷并存 —— bypassable（unsound 优先），发现排序 NP105/NP108/NP111',
  AUDIT_CONSISTENT: 'audit：两层证据一致性 —— 所有合法夹具 crossCheck 为 null，无 NP112，发现与见证不矛盾',
  AUDIT_CROSSCHECK: 'audit：crossCheck 四类矛盾各自返回带规则码的说明',
  AUDIT_IMMUTABLE: 'audit：auditPolicy 不改输入、可重入，findings 每项来自 finding()',

  // ── fixtures.test.mjs ────────────────────────────────────────
  FIX_MATRIX: '夹具矩阵：共 38 份（22 合法 + 16 非法），文件名与策略 name 一致，无制表符且以换行结尾',
  FIX_INVALID: '夹具矩阵：非法夹具 15 份在结构校验层抛 PolicyError，invalid-json 在 JSON.parse 层失败',
  FIX_IDEMPOTENT: '夹具矩阵：validatePolicy 幂等，归一化结果与源文件一致',
  FIX_HIT: '夹具矩阵：每条带 witnessKind 的规则码都有夹具命中，NP112 不出现',
  FIX_SINGLE: '夹具矩阵：单缺陷夹具矩阵（每个规则码 1–2 份，只命中对应规则码，其余义务 sound）',
  FIX_SOUND: '夹具矩阵：sound 夹具 minimal / sound-strict 全绿',
  FIX_OPAQUE: '夹具矩阵：opaque 夹具只出 NP111，opaqueDials 与证明义务对应',
  FIX_MASKED: '夹具矩阵：masked 夹具的归因与见证矩阵',
  FIX_UNSAFE_OPAQUE: '夹具矩阵：unsafe-plus-opaque 同时有真实缺陷与弃权',
  FIX_ATTRIBUTION: '夹具矩阵：受控 / 遮蔽归因可复现（resetDial / isolateDial 实测）',

  // ── report.test.mjs ──────────────────────────────────────────
  REPORT_BASIC: 'report：VERDICT_MARK / severityTag / layerShort / 再导出常量',
  REPORT_LABELS: 'report：queryLabel / sideLabel / observationLabel / necessityLabel',
  REPORT_TEXT_SOUND: 'report：renderText sound —— 结论行、无发现文案、退出码末行',
  REPORT_TEXT_BYPASS: 'report：renderText bypassable —— 分组、见证三行、退出码末行',
  REPORT_TEXT_UNPROVEN: 'report：renderText unproven —— 模型外行为与弃权分组 + opaque 说明',
  REPORT_TEXT_GROUPS: 'report：renderText 分组优先级（deciding / hints / unproven）与 verbose 义务清单',
  REPORT_JSON: 'report：renderJson schema / 键序 / 无 witness 不带 witness 键',
  REPORT_MD: 'report：renderMarkdown —— 标题、三节、表格、可复现流见证',
  REPORT_DISPATCH: 'report：render 分发（json / markdown / md / text 与默认）',
  REPORT_SCREEN: 'report：屏幕渲染契约 —— 标签不重复拼接单位、退出码行唯一在最后一行',

  // ── cli.test.mjs ─────────────────────────────────────────────
  CLI_PARSE: 'cli：parseArgs 默认值与所有选项形式',
  CLI_PARSE_BAD: 'cli：parseArgs 非法参数一律 UsageError',
  CLI_LOAD: 'cli：loadPolicy 区分读不到文件 / 坏 JSON / 结构不合法，并返回归一化策略',
  CLI_RUN_BASIC: 'cli：run --version / --help / 无命令 / 未知子命令',
  CLI_AUDIT: 'cli：run audit 三态退出码与末行、--quiet 两行、--format json/markdown/md、--verbose',
  CLI_RULES: 'cli：run rules 三格式与 renderRules 文本布局',
  CLI_EXPLAIN: 'cli：run explain 大小写归一 / 未知码 / 缺码，renderExplain 两分支',
  CLI_USAGE: 'cli：USAGE 含用法 / 退出码 / schema',
  CLI_BIN: 'cli：bin 入口 spawn —— stdout/stderr 与退出码',
  CLI_API: 'cli：api 汇总导出齐全（index.mjs）',
};

const MUTATIONS = [
  // ════════════════════ src/policy.mjs ════════════════════
  { id: 'P01', why: '策略 schema 版本号写错（v1 → v0）', file: 'src/policy.mjs',
    find: "export const SCHEMA = 'netpolproof.policy.v1';", replace: "export const SCHEMA = 'netpolproof.policy.v0';", expect: T.POLICY_CONST },
  { id: 'P02', why: 'opaque 标记字面量写错（opaque → unknown）', file: 'src/policy.mjs',
    find: "export const OPAQUE = 'opaque';", replace: "export const OPAQUE = 'unknown';", expect: T.POLICY_OPAQUE },
  { id: 'P03', why: 'baseline.ingress 的默认值从 cluster 改成 partial（默认策略不再严格）', file: 'src/policy.mjs',
    find: "{ name: 'baseline.ingress', section: 'baseline', key: 'ingress', type: 'enum', values: ['cluster', 'partial', 'none'], default: 'cluster' },",
    replace: "{ name: 'baseline.ingress', section: 'baseline', key: 'ingress', type: 'enum', values: ['cluster', 'partial', 'none'], default: 'partial' },", expect: T.POLICY_DEFAULTS },
  { id: 'P04', why: 'list dial 缺省时返回空数组而不是默认值', file: 'src/policy.mjs',
    find: 'if (value === undefined) return [...spec.default];', replace: 'if (value === undefined) return [];', expect: T.POLICY_MINIMAL },
  { id: 'P05', why: 'list dial 类型错误的提示文案漏掉 opaque 选项', file: 'src/policy.mjs',
    find: '必须是取值数组或 "opaque"（收到 ', replace: '必须是取值数组或 "unknown"（收到 ', expect: T.POLICY_LIST },
  { id: 'P06', why: 'list dial 允许空数组（不再拒绝空协议白名单）', file: 'src/policy.mjs',
    find: 'if (value.length === 0) {', replace: 'if (value.length < 0) {', expect: T.POLICY_LIST },
  { id: 'P07', why: 'list dial 不再拒绝重复元素', file: 'src/policy.mjs',
    find: 'if (seen.has(v)) throw new PolicyError(', replace: 'if (false) throw new PolicyError(', expect: T.POLICY_LIST },
  { id: 'P08', why: 'bool dial 接受字符串 "yes"（把 "yes" 当成布尔）', file: 'src/policy.mjs',
    find: "if (typeof value !== 'boolean') {", replace: "if (typeof value !== 'boolean' && value !== 'yes') {", expect: T.FIX_INVALID },
  { id: 'P09', why: '不再拒绝未知顶层字段', file: 'src/policy.mjs',
    find: 'if (!TOP_KEYS.includes(k)) throw new PolicyError(', replace: 'if (false) throw new PolicyError(', expect: T.POLICY_SHAPE },
  { id: 'P10', why: '不再拒绝节内未知字段', file: 'src/policy.mjs',
    find: 'if (!allowed.includes(k)) throw new PolicyError(', replace: 'if (false) throw new PolicyError(', expect: T.POLICY_SHAPE },
  { id: 'P11', why: '不再校验 schema 版本', file: 'src/policy.mjs',
    find: 'if (raw.schema !== SCHEMA) {', replace: 'if (false) {', expect: T.POLICY_SCHEMA_NAME },
  { id: 'P12', why: '缺 name 时的默认名改成 anon', file: 'src/policy.mjs',
    find: "const name = raw.name === undefined ? 'unnamed' : raw.name;", replace: "const name = raw.name === undefined ? 'anon' : raw.name;", expect: T.POLICY_MINIMAL },
  { id: 'P13', why: 'name 允许空字符串', file: 'src/policy.mjs',
    find: "if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');",
    replace: "if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');", expect: T.POLICY_SCHEMA_NAME },
  { id: 'P14', why: 'opaqueDials 返回的是 key 而不是完整 dial 名', file: 'src/policy.mjs',
    find: 'if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);',
    replace: 'if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.key);', expect: T.POLICY_OPAQUE },
  { id: 'P15', why: 'setDial 不再校验 dial 名是否登记', file: 'src/policy.mjs',
    find: 'if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(',
    replace: 'if (!SECTIONS.includes(section)) throw new Error(', expect: T.POLICY_GETSET },
  { id: 'P16', why: 'clonePolicy 浅拷贝 protocols.allowed 数组', file: 'src/policy.mjs',
    find: 'allowed: Array.isArray(policy.protocols.allowed) ? [...policy.protocols.allowed] : policy.protocols.allowed },',
    replace: 'allowed: policy.protocols.allowed },', expect: T.POLICY_GETSET },
  { id: 'P17', why: 'SECTIONS 顺序写错（hostNetwork 与 protocols 对调）', file: 'src/policy.mjs',
    find: "export const SECTIONS = ['baseline', 'isolation', 'internet', 'ports', 'protocols', 'hostNetwork'];",
    replace: "export const SECTIONS = ['baseline', 'isolation', 'internet', 'ports', 'hostNetwork', 'protocols'];", expect: T.POLICY_CONST },
  { id: 'P18', why: 'DIAL_NAMES 顺序被反转', file: 'src/policy.mjs',
    find: 'export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name);',
    replace: 'export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name).slice().reverse();', expect: T.POLICY_NAMES },
  { id: 'P19', why: 'isPlainObject 把数组也当成普通对象', file: 'src/policy.mjs',
    find: 'return v !== null && typeof v === \'object\' && !Array.isArray(v);',
    replace: 'return v !== null && typeof v === \'object\';', expect: T.POLICY_SHAPE },

  // ════════════════════ src/netpol.mjs ════════════════════
  { id: 'N01', why: 'PROTOCOLS 漏掉 SCTP', file: 'src/netpol.mjs',
    find: "export const PROTOCOLS = ['TCP', 'UDP', 'SCTP'];", replace: "export const PROTOCOLS = ['TCP', 'UDP'];", expect: T.NETPOL_CONST },
  { id: 'N02', why: '策略协议白名单多出 SCTP', file: 'src/netpol.mjs',
    find: "export const DIAL_PROTOCOLS = ['TCP', 'UDP'];", replace: "export const DIAL_PROTOCOLS = ['TCP', 'UDP', 'SCTP'];", expect: T.NETPOL_CONST },
  { id: 'N03', why: 'KNOWN_PORTS 端口号写错（9100 → 9101）', file: 'src/netpol.mjs',
    find: 'export const KNOWN_PORTS = [53, 443, 5432, 6379, 8080, 9090, 9100];',
    replace: 'export const KNOWN_PORTS = [53, 443, 5432, 6379, 8080, 9090, 9101];', expect: T.NETPOL_CONST },
  { id: 'N04', why: 'parseIPv4 接受前导零（01.2.3.4 不再被拒）', file: 'src/netpol.mjs',
    find: 'if (!/^(0|[1-9]\\d{0,2})$/.test(p)) return null;', replace: 'if (!/^\\d{1,3}$/.test(p)) return null;', expect: T.NETPOL_IPV4 },
  { id: 'N05', why: 'parseIPv4 允许 256 越界值', file: 'src/netpol.mjs',
    find: 'if (v > 255) return null;', replace: 'if (v > 256) return null;', expect: T.NETPOL_IPV4 },
  { id: 'N06', why: 'parseCidr 允许 /33 前缀', file: 'src/netpol.mjs',
    find: 'if (prefix > 32) return null;', replace: 'if (prefix > 33) return null;', expect: T.NETPOL_CIDR },
  { id: 'N07', why: 'parseCidr 掩码位宽算错（32 - prefix → 31 - prefix）', file: 'src/netpol.mjs',
    find: 'const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;',
    replace: 'const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (31 - prefix)) >>> 0;', expect: T.NETPOL_CIDR },
  { id: 'N08', why: 'inCidr 比较方向取反', file: 'src/netpol.mjs',
    find: 'return ((addr & block.mask) >>> 0) === block.base;', replace: 'return ((addr & block.mask) >>> 0) !== block.base;', expect: T.NETPOL_INCIDR },
  { id: 'N09', why: 'ipBlockMatches 的 except 反向（命中 except 反而返回 true）', file: 'src/netpol.mjs',
    find: 'if (inCidr(ip, ex)) return false;', replace: 'if (inCidr(ip, ex)) return true;', expect: T.NETPOL_IPBLOCK },
  { id: 'N10', why: 'selectorMatches 的 matchLabels 比较方向取反', file: 'src/netpol.mjs',
    find: 'if (have[k] !== v) return false;', replace: 'if (have[k] === v) return false;', expect: T.NETPOL_SELECTOR },
  { id: 'N11', why: 'selectorMatches 的 NotIn 语义写错（缺键也判不命中）', file: 'src/netpol.mjs',
    find: 'if (has && values.includes(have[e.key])) return false;', replace: 'if (!has || values.includes(have[e.key])) return false;', expect: T.NETPOL_SELECTOR },
  { id: 'N12', why: 'selectorMatches 的 Exists 判断取反', file: 'src/netpol.mjs',
    find: "} else if (e.operator === 'Exists') {\n        if (!has) return false;", replace: "} else if (e.operator === 'Exists') {\n        if (has) return false;", expect: T.NETPOL_SELECTOR },
  { id: 'N13', why: 'selectorMatches 的 DoesNotExist 判断取反', file: 'src/netpol.mjs',
    find: "} else if (e.operator === 'DoesNotExist') {\n        if (has) return false;", replace: "} else if (e.operator === 'DoesNotExist') {\n        if (!has) return false;", expect: T.NETPOL_SELECTOR },
  { id: 'N14', why: 'selectorMatches 对未知 operator 放行（返回 true）', file: 'src/netpol.mjs',
    find: '      } else {\n        return false;\n      }', replace: '      } else {\n        return true;\n      }', expect: T.NETPOL_SELECTOR_BAD },
  { id: 'N15', why: 'selectorMatches 对 null 选择器判不匹配', file: 'src/netpol.mjs',
    find: 'if (selector === undefined || selector === null) return true;', replace: 'if (selector === undefined || selector === null) return false;', expect: T.NETPOL_SELECTOR },
  { id: 'N16', why: 'defaultPolicyTypes 含 egress 规则时漏掉 Ingress', file: 'src/netpol.mjs',
    find: "return hasEgress ? ['Ingress', 'Egress'] : ['Ingress'];", replace: "return hasEgress ? ['Egress'] : ['Ingress'];", expect: T.NETPOL_DEFAULTTYPES },
  { id: 'N17', why: '端口条目的缺省协议写成 UDP', file: 'src/netpol.mjs',
    find: "const proto = entry.protocol === undefined ? 'TCP' : entry.protocol;", replace: "const proto = entry.protocol === undefined ? 'UDP' : entry.protocol;", expect: T.NETPOL_PORTENTRY },
  { id: 'N18', why: '端口条目缺省 port 时不再匹配全部端口', file: 'src/netpol.mjs',
    find: 'if (entry.port === undefined || entry.port === null) return true;', replace: 'if (entry.port === undefined || entry.port === null) return false;', expect: T.NETPOL_PORTENTRY },

  // ════════════════════ src/verdict.mjs ════════════════════
  { id: 'V01', why: 'effectOfSeverity 漏掉 error 档', file: 'src/verdict.mjs',
    find: "if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;",
    replace: "if (severity === 'critical') return VERDICTS.BYPASSABLE;", expect: T.VERDICT_EFFECT },
  { id: 'V02', why: 'verdictFromFindings 不再短路 bypassable（后出现的 unproven 会覆盖）', file: 'src/verdict.mjs',
    find: 'if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;',
    replace: 'if (effect === VERDICTS.BYPASSABLE) verdict = VERDICTS.BYPASSABLE;', expect: T.VERDICT_PRIORITY },
  { id: 'V03', why: 'exitCodeForVerdict 对 unproven 返回用法错误码 2', file: 'src/verdict.mjs',
    find: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;',
    replace: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;', expect: T.VERDICT_EXIT },
  { id: 'V04', why: 'combineProofStatuses 让 unsound 输给 unproven', file: 'src/verdict.mjs',
    find: "if (statuses.includes('unsound')) return 'unsound';", replace: "if (statuses.includes('unsound')) return 'unproven';", expect: T.VERDICT_COMBINE },

  // ════════════════════ src/rules.mjs ════════════════════
  { id: 'R01', why: 'LAYER_LABELS 缺少 meta 层级标签', file: 'src/rules.mjs',
    find: "  meta: '元层 —— 模型外行为或两层证据矛盾时弃权',", replace: "  metaX: '元层 —— 模型外行为或两层证据矛盾时弃权',", expect: T.RULES_LABELS },
  { id: 'R02', why: '规则表把 NP101 改名成 NP100', file: 'src/rules.mjs',
    find: "{ code: 'NP101', layer: 'baseline', severity: 'critical',", replace: "{ code: 'NP100', layer: 'baseline', severity: 'critical',", expect: T.RULES_BASIC },
  { id: 'R03', why: 'BREACH_CODES 收成了 !breach 的规则码', file: 'src/rules.mjs',
    find: "RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),",
    replace: "RULES.filter((r) => !r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),", expect: T.RULES_BREACH },
  { id: 'R04', why: 'WITNESS_KINDS 里出现重复形态（少一种）', file: 'src/rules.mjs',
    find: "'missing-default-deny-ingress', 'missing-default-deny-egress', 'cross-namespace-allowed', 'internet-ingress-allowed',",
    replace: "'missing-default-deny-ingress', 'missing-default-deny-ingress', 'cross-namespace-allowed', 'internet-ingress-allowed',", expect: T.RULES_KINDS },
  { id: 'R05', why: 'finding 对未登记的规则码返回 null 而不是抛错', file: 'src/rules.mjs',
    find: 'if (!rule) throw new Error(`未登记的规则码：${code}`);', replace: 'if (!rule) return null;', expect: T.FINDING_UNKNOWN },
  { id: 'R06', why: 'finding 在没有 witness 时也带上 witness 键', file: 'src/rules.mjs',
    find: '...(witness ? { witness } : {}),', replace: 'witness,', expect: T.FINDING_WITNESS },
  { id: 'R07', why: '元层 NP111 的严重度写成 critical（元层只放弃权）', file: 'src/rules.mjs',
    find: "{ code: 'NP111', layer: 'meta', severity: 'unproven',", replace: "{ code: 'NP111', layer: 'meta', severity: 'critical',", expect: T.RULES_LAYERS },

  // ════════════════════ src/topology.mjs ════════════════════
  { id: 'T01', why: 'NAMESPACE_NAMES 漏掉 monitoring', file: 'src/topology.mjs',
    find: "export const NAMESPACE_NAMES = ['frontend', 'backend', 'data', 'monitoring'];",
    replace: "export const NAMESPACE_NAMES = ['frontend', 'backend', 'data'];", expect: T.TOPO_CONST },
  { id: 'T02', why: 'frontend/web 的 IP 与 backend/api 重复', file: 'src/topology.mjs',
    find: "ip: '10.244.1.10'", replace: "ip: '10.244.2.10'", expect: T.TOPO_BASEPODS },
  { id: 'T03', why: 'podSpec 对 hostNetwork Pod 返回 null', file: 'src/topology.mjs',
    find: 'if (ref === HOST_NETWORK_POD.ref) return HOST_NETWORK_POD;', replace: 'if (ref === HOST_NETWORK_POD.ref) return null;', expect: T.TOPO_PODSPEC },
  { id: 'T04', why: 'topologyFor 的 hostNetwork 判定取反', file: 'src/topology.mjs',
    find: "const hostNetworkAllowed = (v === undefined || v === 'opaque' ? DEFAULTS['hostNetwork.allowed'] : v) === true;",
    replace: "const hostNetworkAllowed = (v === undefined || v === 'opaque' ? DEFAULTS['hostNetwork.allowed'] : v) === false;", expect: T.TOPO_TOPOLOGYFOR },
  { id: 'T05', why: 'topologyFor 直接返回 BASE_PODS 引用（浅拷贝）', file: 'src/topology.mjs',
    find: 'pods: pods.map(clonePod),', replace: 'pods,', expect: T.TOPO_DEEPCOPY },
  { id: 'T06', why: 'validateTopology 不再拒绝重复 Pod 端点', file: 'src/topology.mjs',
    find: 'if (seen.has(pod.ref)) throw new ManifestError(', replace: 'if (false) throw new ManifestError(', expect: T.TOPO_VALIDATE },
  { id: 'T07', why: 'validateTopology 对非对象输入直接访问属性（抛 TypeError 而不是 ManifestError）', file: 'src/topology.mjs',
    find: "if (topology === null || typeof topology !== 'object' || Array.isArray(topology)) {", replace: 'if (false) {', expect: T.TOPO_VALIDATE },
  { id: 'T08', why: 'resolveEndpoint 的未知端点报错不再列出可用端点', file: 'src/topology.mjs',
    find: 'const known = [...topology.pods.map((p) => p.ref), ...topology.externals.map((e) => e.ref)];',
    replace: 'const known = [];', expect: T.TOPO_RESOLVE },
  { id: 'T09', why: 'namespaceLabels 永远返回空对象', file: 'src/topology.mjs',
    find: 'return ns ? (ns.labels ?? {}) : {};', replace: 'return ns ? {} : {};', expect: T.TOPO_NSLABELS },

  // ════════════════════ src/render.mjs ════════════════════
  { id: 'RD01', why: 'ingress partial 覆盖表写成全 4 个命名空间（不再漏 frontend/backend）', file: 'src/render.mjs',
    find: "    partial: ['data', 'monitoring'],", replace: "    partial: ['frontend', 'backend', 'data', 'monitoring'],", expect: T.RENDER_COVERAGE },
  { id: 'RD02', why: 'egress partial 覆盖表把 data 也算进去', file: 'src/render.mjs',
    find: "    partial: ['frontend', 'backend', 'monitoring'],", replace: "    partial: ['frontend', 'backend', 'data', 'monitoring'],", expect: T.RENDER_COVERAGE },
  { id: 'RD03', why: 'default-deny-ingress 的 policyTypes 写成 Egress', file: 'src/render.mjs',
    find: "out.push({ name: 'default-deny-ingress', namespace: ns, podSelector: {}, policyTypes: ['Ingress'] });",
    replace: "out.push({ name: 'default-deny-ingress', namespace: ns, podSelector: {}, policyTypes: ['Egress'] });", expect: T.RENDER_DEFAULT },
  { id: 'RD04', why: 'ports.mode 的 exact / any 分支写反', file: 'src/render.mjs',
    find: "const ports = portsMode === 'any' ? null : protocols.map((p) => ({ port: path.port, protocol: p }));",
    replace: "const ports = portsMode === 'exact' ? null : protocols.map((p) => ({ port: path.port, protocol: p }));", expect: T.RENDER_PORTS },
  { id: 'RD05', why: 'crossNamespace 允许条件写成 denied', file: 'src/render.mjs',
    find: "if (eff(policy, 'isolation.crossNamespace') === 'allowed') {", replace: "if (eff(policy, 'isolation.crossNamespace') === 'denied') {", expect: T.RENDER_CROSSNS },
  { id: 'RD06', why: 'allow-cross-ns-ingress 的 from 写成 podSelector 而不是 namespaceSelector', file: 'src/render.mjs',
    find: 'ingress: [{ from: [{ namespaceSelector: {} }] }],', replace: 'ingress: [{ from: [{ podSelector: {} }] }],', expect: T.RENDER_CROSSNS },
  { id: 'RD07', why: '互联网 ipBlock 的 except 丢掉了集群 Pod CIDR', file: 'src/render.mjs',
    find: 'const internetBlock = { cidr: INTERNET_CIDR, except: [CLUSTER_CIDR] };',
    replace: 'const internetBlock = { cidr: INTERNET_CIDR, except: [] };', expect: T.RENDER_INTERNET },
  { id: 'RD08', why: 'internet.ingress 允许条件写成 blocked', file: 'src/render.mjs',
    find: "if (eff(policy, 'internet.ingress') === 'allowed') {", replace: "if (eff(policy, 'internet.ingress') === 'blocked') {", expect: T.RENDER_INTERNET },
  { id: 'RD09', why: '应用路径 Egress 规则的对端写成源 Pod（应为目标 Pod）', file: 'src/render.mjs',
    find: 'to: [{ podSelector: { matchLabels: { ...dst.labels } }, namespaceSelector: { matchLabels: { tier: dst.namespace } } }],',
    replace: 'to: [{ podSelector: { matchLabels: { ...src.labels } }, namespaceSelector: { matchLabels: { tier: src.namespace } } }],', expect: T.RENDER_DEFAULT },
  { id: 'RD10', why: 'allow-<path>-egress 落在目标命名空间而不是源命名空间', file: 'src/render.mjs',
    find: 'name: `allow-${path.name}-egress`, namespace: src.namespace,', replace: 'name: `allow-${path.name}-egress`, namespace: dst.namespace,', expect: T.RENDER_DEFAULT },
  { id: 'RD11', why: '互联网入向规则共享同一个 ipBlock 对象（改一条影响全部）', file: 'src/render.mjs',
    find: 'ingress: [{ from: [{ ipBlock: { ...internetBlock, except: [...internetBlock.except] } }] }],',
    replace: 'ingress: [{ from: [{ ipBlock: internetBlock }] }],', expect: T.RENDER_INTERNET },

  // ════════════════════ src/engine.mjs ════════════════════
  { id: 'E01', why: 'normalizeQuery 允许 from === to', file: 'src/engine.mjs',
    find: "if (from === to) throw new ScenarioError('query.from 与 query.to 不能是同一个端点');",
    replace: "if (false) throw new ScenarioError('query.from 与 query.to 不能是同一个端点');", expect: T.ENGINE_QUERY },
  { id: 'E02', why: '端口下界放宽到 0（端口 0 不再被拒）', file: 'src/engine.mjs',
    find: 'if (!Number.isInteger(port) || port < 1 || port > 65535) {', replace: 'if (!Number.isInteger(port) || port < 0 || port > 65535) {', expect: T.ENGINE_QUERY },
  { id: 'E03', why: '查询缺省协议写成 UDP', file: 'src/engine.mjs',
    find: "const proto = protocol === undefined ? 'TCP' : protocol;", replace: "const proto = protocol === undefined ? 'UDP' : protocol;", expect: T.ENGINE_QUERY },
  { id: 'E04', why: 'validatePolicies 对非数组输入直接原样返回', file: 'src/engine.mjs',
    find: "if (!Array.isArray(policies)) throw new ManifestError('policies 必须是 NetworkPolicy 数组');",
    replace: "if (!Array.isArray(policies)) return policies;", expect: T.ENGINE_VALIDATE },
  { id: 'E05', why: 'validatePolicies 返回副本而不是原数组', file: 'src/engine.mjs',
    find: '  return policies;\n}', replace: '  return [...policies];\n}', expect: T.ENGINE_VALIDATE_OK },
  { id: 'E06', why: 'validatePeer 允许 ipBlock 与选择器同时出现', file: 'src/engine.mjs',
    find: 'if (keys.length > 1) throw new ManifestError(', replace: 'if (false) throw new ManifestError(', expect: T.ENGINE_VALIDATE },
  { id: 'E07', why: 'validateRule 不再拒绝未知字段', file: 'src/engine.mjs',
    find: "if (!['from', 'to', 'ports'].includes(k)) throw new ManifestError(", replace: 'if (false) throw new ManifestError(', expect: T.ENGINE_VALIDATE },
  { id: 'E08', why: '空 peer {} 不再匹配一切', file: 'src/engine.mjs',
    find: 'if (!hasNs && !hasPod) return true; // {} 空 peer 匹配一切', replace: 'if (!hasNs && !hasPod) return false; // {} 空 peer 匹配一切', expect: T.ENGINE_PEER },
  { id: 'E09', why: '只有 podSelector 的 peer 不再限定在策略所在命名空间', file: 'src/engine.mjs',
    find: '} else if (target.namespace !== policyNamespace) {', replace: '} else if (false) {', expect: T.ENGINE_PEER },
  { id: 'E10', why: '外部端点作为一侧时被当成拒绝（不参与策略应默认放行）', file: 'src/engine.mjs',
    find: '  if (pod === null) {\n    return { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] };\n  }',
    replace: '  if (pod === null) {\n    return { applicable: false, selected: false, allowed: false, selectedBy: [], allowedBy: [] };\n  }', expect: T.ENGINE_DIRECTION },
  { id: 'E11', why: 'evaluateDirection 选中策略的命名空间条件取反', file: 'src/engine.mjs',
    find: 'const selecting = policies.filter((p) => p.namespace === pod.namespace',
    replace: 'const selecting = policies.filter((p) => p.namespace !== pod.namespace', expect: T.ENGINE_DIRECTION },
  { id: 'E12', why: '没有策略选中 Pod 时不再默认放行', file: 'src/engine.mjs',
    find: '  if (selecting.length === 0) {\n    return { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] };\n  }',
    replace: '  if (selecting.length === 0) {\n    return { applicable: true, selected: false, allowed: false, selectedBy: [], allowedBy: [] };\n  }', expect: T.ENGINE_DIRECTION },
  { id: 'E13', why: '被选中后无论有没有规则命中都放行', file: 'src/engine.mjs',
    find: 'return { applicable: true, selected: true, allowed: allowedBy.length > 0, selectedBy, allowedBy };',
    replace: 'return { applicable: true, selected: true, allowed: true, selectedBy, allowedBy };', expect: T.ENGINE_DIRECTION },
  { id: 'E14', why: 'hostNetwork 豁免分支失效', file: 'src/engine.mjs',
    find: "if ((src.kind === 'pod' && src.hostNetwork === true) || (dst.kind === 'pod' && dst.hostNetwork === true)) {",
    replace: 'if (false) {', expect: T.ENGINE_HOSTNET },
  { id: 'E15', why: '目标 Pod 未暴露的端口不再抛 ScenarioError', file: 'src/engine.mjs',
    find: 'if (!exposed) {', replace: 'if (false) {', expect: T.ENGINE_SCENARIO },
  { id: 'E16', why: '可达性用 || 而不是 出向 ∧ 入向', file: 'src/engine.mjs',
    find: 'reachable: egress.allowed && ingress.allowed,', replace: 'reachable: egress.allowed || ingress.allowed,', expect: T.ENGINE_STRICT },
  { id: 'E18', why: 'normalizeQuery 不再校验协议白名单', file: 'src/engine.mjs',
    find: 'if (!PROTOCOLS.includes(proto)) {', replace: 'if (false) {', expect: T.ENGINE_QUERY },
  { id: 'E19', why: 'validateRule 的端口下界放宽到 0', file: 'src/engine.mjs',
    find: 'if (entry.port !== undefined && (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535)) {',
    replace: 'if (entry.port !== undefined && (!Number.isInteger(entry.port) || entry.port < 0 || entry.port > 65535)) {', expect: T.ENGINE_VALIDATE },
  { id: 'E20', why: 'validatePolicies 的 policyTypes 校验条件取反', file: 'src/engine.mjs',
    find: 'if (!Array.isArray(p.policyTypes) || p.policyTypes.some((t) => !POLICY_TYPES.includes(t))) {',
    replace: 'if (!Array.isArray(p.policyTypes) || p.policyTypes.some((t) => POLICY_TYPES.includes(t))) {', expect: T.ENGINE_VALIDATE },

  // ════════════════════ src/proof.mjs ════════════════════
  { id: 'PF01', why: 'OPAQUE-* 义务的状态写成 sound', file: 'src/proof.mjs',
    find: "'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);",
    replace: "'sound', `${name} 标为 opaque：该处行为未声明，无法证明`);", expect: T.PROOF_OPAQUE_SINGLE },
  { id: 'PF02', why: 'blocked 永远不阻塞（opaque 义务仍生成但其它义务不标 unproven）', file: 'src/proof.mjs',
    find: "const list = names.filter((n) => getDial(policy, n) === 'opaque');", replace: 'const list = [];', expect: T.PROOF_OPAQUE_SINGLE },
  { id: 'PF03', why: 'P-DEFAULT-DENY-INGRESS 的 cluster 分支条件写错（cluster 判成 unsound）', file: 'src/proof.mjs',
    find: "      const v = eff(policy, 'baseline.ingress');\n      if (v === 'cluster') {",
    replace: "      const v = eff(policy, 'baseline.ingress');\n      if (v === 'none') {", expect: T.PROOF_DEFAULT },
  { id: 'PF04', why: '入向基线被跨命名空间放行遮蔽时的 detail 不再说明「缺口被遮蔽」', file: 'src/proof.mjs',
    find: '所有 Pod 仍被 Ingress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；跨命名空间放行本身见 NP103）',
    replace: '所有 Pod 仍被 Ingress 策略选中，不存在「未选中而默认放行」的 Pod（见 NP103）', expect: T.PROOF_MASKED },
  { id: 'PF05', why: 'P-CROSS-NS-DENIED 在 denied 时判 unsound', file: 'src/proof.mjs',
    find: "add(id, claim, 'sound', 'isolation.crossNamespace=denied：没有 allow-cross-ns-egress / allow-cross-ns-ingress 规则，未声明的跨命名空间流没有放行依据');",
    replace: "add(id, claim, 'unsound', 'isolation.crossNamespace=denied：没有 allow-cross-ns-egress / allow-cross-ns-ingress 规则，未声明的跨命名空间流没有放行依据');", expect: T.PROOF_DEFAULT },
  { id: 'PF06', why: 'P-PORTS-EXACT 的 exact 分支条件写反', file: 'src/proof.mjs',
    find: "if (eff(policy, 'ports.mode') === 'exact') {", replace: "if (eff(policy, 'ports.mode') === 'any') {", expect: T.PROOF_DEVIATE },
  { id: 'PF07', why: 'P-UDP-DENIED 的 UDP 判定取反', file: 'src/proof.mjs',
    find: "if (!allow.includes('UDP')) {", replace: "if (allow.includes('UDP')) {", expect: T.PROOF_DEVIATE },
  { id: 'PF08', why: 'P-HOSTNET-DENIED 的布尔判定取反', file: 'src/proof.mjs',
    find: "if (eff(policy, 'hostNetwork.allowed') !== true) {", replace: "if (eff(policy, 'hostNetwork.allowed') === true) {", expect: T.PROOF_DEVIATE },
  { id: 'PF09', why: 'provePolicy 的 status 永远返回 sound', file: 'src/proof.mjs',
    find: 'status: combineProofStatuses(obligations.map((o) => o.status)),', replace: "status: 'sound',", expect: T.PROOF_OPAQUE_SINGLE },
  { id: 'PF10', why: 'provePolicy 的 opaqueDials 永远返回空数组', file: 'src/proof.mjs',
    find: 'opaqueDials: opaque,', replace: 'opaqueDials: [],', expect: T.PROOF_OPAQUE_SINGLE },
  { id: 'PF11', why: 'P-INTERNET-EGRESS-BLOCKED 在 allowed 时判 sound', file: 'src/proof.mjs',
    find: "'unsound', 'internet.egress=allowed：", replace: "'sound', 'internet.egress=allowed：", expect: T.PROOF_DEVIATE },
  { id: 'PF12', why: 'P-INTERNET-INGRESS-BLOCKED 在 blocked 时判 unsound', file: 'src/proof.mjs',
    find: "'sound', 'internet.ingress=blocked：没有 allow-internet-ingress 规则", replace: "'unsound', 'internet.ingress=blocked：没有 allow-internet-ingress 规则", expect: T.PROOF_DEFAULT },
  { id: 'PF13', why: '出向基线被互联网出向放行遮蔽时的 detail 不再说明「缺口被遮蔽」', file: 'src/proof.mjs',
    find: '所有 Pod 仍被 Egress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；互联网出向放行本身见 NP105）',
    replace: '所有 Pod 仍被 Egress 策略选中，不存在「未选中而默认放行」的 Pod（见 NP105）', expect: T.PROOF_MASKED },

  // ════════════════════ src/witness.mjs ════════════════════
  { id: 'W01', why: 'KIND_OF_CODE 的 NP103 形态名与规则表不一致', file: 'src/witness.mjs',
    find: "  NP103: 'cross-namespace-allowed',", replace: "  NP103: 'cross-ns-allowed',", expect: T.WITNESS_KIND },
  { id: 'W02', why: 'NP106 探针查询的端口写成路径端口 8080（应为 metrics 9090）', file: 'src/witness.mjs',
    find: "  NP106: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },",
    replace: "  NP106: { from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' },", expect: T.WITNESS_PROBES },
  { id: 'W03', why: 'isDeviant 把 opaque / 缺失当成偏离', file: 'src/witness.mjs',
    find: "  if (v === undefined || v === 'opaque') return false;", replace: "  if (v === undefined || v === 'opaque') return true;", expect: T.WITNESS_ISDEVIANT },
  { id: 'W04', why: 'sameValue 对数组永远返回相等（数组 dial 偏离被忽略）', file: 'src/witness.mjs',
    find: 'if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);',
    replace: 'if (Array.isArray(a) && Array.isArray(b)) return true;', expect: T.WITNESS_ISDEVIANT },
  { id: 'W05', why: 'resetDial 把 dial 改成 opaque 而不是默认值', file: 'src/witness.mjs',
    find: '  c[section][key] = defaultCopy(name);', replace: "  c[section][key] = 'opaque';", expect: T.WITNESS_RESET },
  { id: 'W06', why: 'isolateDial 遇到 own 就 break（后面的 dial 不再复位）', file: 'src/witness.mjs',
    find: 'if (d === name) continue;', replace: 'if (d === name) break;', expect: T.WITNESS_RESET },
  { id: 'W07', why: 'effectiveConfig 不把 opaque 按默认值解释', file: 'src/witness.mjs',
    find: 'const v = eff(policy, name);\n    out[name]', replace: 'const v = getDial(policy, name);\n    out[name]', expect: T.WITNESS_RESET },
  { id: 'W08', why: 'collectWitnesses 不再跳过相关 dial 为 opaque 的探针', file: 'src/witness.mjs',
    find: "if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;", replace: 'if (false) continue;', expect: T.WITNESS_OPAQUE_SKIP },
  { id: 'W09', why: 'necessityOf 不再判 controlled（单缺陷全部退化成 masked）', file: 'src/witness.mjs',
    find: "if (!reachableFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };",
    replace: "if (false) return { root: probe.own, necessity: 'controlled' };", expect: T.WITNESS_PROBE8 },
  { id: 'W10', why: 'necessityOf 不再判 masked（被遮蔽的见证丢失）', file: 'src/witness.mjs',
    find: 'if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !reachableFor(probe, resetDial(iso, probe.own))) {',
    replace: 'if (false) {', expect: T.WITNESS_MASKED },
  { id: 'W11', why: 'NP101 探针的机制要求写成 selected === true', file: 'src/witness.mjs',
    find: '&& res.ingress.selected === false && res.ingress.allowed === true,',
    replace: '&& res.ingress.selected === true && res.ingress.allowed === true,', expect: T.WITNESS_PROBE8 },
  { id: 'W12', why: 'NP104 探针的机制检查看错放行规则名（allow-internet-egress）', file: 'src/witness.mjs',
    find: "&& res.egress.applicable === false && allowedByHas(res.ingress, 'allow-internet-ingress'),",
    replace: "&& res.egress.applicable === false && allowedByHas(res.ingress, 'allow-internet-egress'),", expect: T.WITNESS_PROBE8 },
  { id: 'W13', why: 'NP107 见证 message 的文案少了「同时」', file: 'src/witness.mjs',
    find: '在 53 端口同时渲染了 UDP 条目', replace: '在 53 端口渲染了 UDP 条目', expect: T.WITNESS_PROBE8 },
  { id: 'W14', why: 'NP108 见证 message 的节点 IP 写错', file: 'src/witness.mjs',
    find: '（节点 IP ${NODE_IP}）', replace: '（节点 IP 10.0.0.6）', expect: T.WITNESS_PROBE8 },
  { id: 'W15', why: '见证记录的渲染策略数多 1', file: 'src/witness.mjs',
    find: 'renderedPolicies: fin.manifest.length,', replace: 'renderedPolicies: fin.manifest.length + 1,', expect: T.WITNESS_PROBE8 },
  { id: 'W16', why: 'masked 见证仍用原策略（不隔离其它偏离 dial）', file: 'src/witness.mjs',
    find: "const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;",
    replace: 'const evalPolicy = policy;', expect: T.WITNESS_MASKED },
  { id: 'W17', why: 'resetDial 对未知 dial 名静默返回原策略', file: 'src/witness.mjs',
    find: 'export function resetDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);',
    replace: 'export function resetDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) return policy;', expect: T.WITNESS_UNKNOWN },
  { id: 'W18', why: 'isolateDial 对未知 dial 名静默返回原策略', file: 'src/witness.mjs',
    find: 'export function isolateDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);',
    replace: 'export function isolateDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) return policy;', expect: T.WITNESS_UNKNOWN },

  // ════════════════════ src/audit.mjs ════════════════════
  { id: 'A01', why: 'OBLIGATION_CODES 把 P-PORTS-EXACT 映射到 NP107', file: 'src/audit.mjs',
    find: "'P-PORTS-EXACT': ['NP106'],", replace: "'P-PORTS-EXACT': ['NP107'],", expect: T.AUDIT_OBL },
  { id: 'A02', why: 'OBLIGATION_CODES 漏掉 P-HOSTNET-DENIED 这条义务', file: 'src/audit.mjs',
    find: "'P-HOSTNET-DENIED': ['NP108'],", replace: "'P-HOSTNET-DENIED-X': ['NP108'],", expect: T.AUDIT_OBL },
  { id: 'A03', why: 'NP111 的 message 用逗号而不是顿号连接 opaque dial', file: 'src/audit.mjs',
    find: "opaque.join('、')", replace: "opaque.join(', ')", expect: T.AUDIT_OPAQUE },
  { id: 'A04', why: 'NP111 的 subject 写成 opaque 而不是 policy', file: 'src/audit.mjs',
    find: "finding('NP111', 'policy',", replace: "finding('NP111', 'opaque',", expect: T.AUDIT_OPAQUE },
  { id: 'A05', why: 'crossCheck ① 失效（证明判 unsound 但零见证不再报矛盾）', file: 'src/audit.mjs',
    find: "if (o.status === 'unsound' && !allowed.some((c) => witnessCodes.has(c))) {", replace: 'if (false) {', expect: T.AUDIT_CROSSCHECK },
  { id: 'A06', why: 'crossCheck ② 失效（有见证但证明判 sound 不再报矛盾）', file: 'src/audit.mjs',
    find: "if (witnesses.length > 0 && proof.status === 'sound') {", replace: 'if (false) {', expect: T.AUDIT_CROSSCHECK },
  { id: 'A07', why: 'crossCheck ③ 失效（带形态的发现没有见证时不再报矛盾）', file: 'src/audit.mjs',
    find: '    if (ws.length === 0) {\n      return `${code} 被判为缺陷（${rule.title}），但见证搜索未构造出任何复现`;\n    }',
    replace: '    if (ws.length === 0) {\n      continue;\n    }', expect: T.AUDIT_CROSSCHECK },
  { id: 'A08', why: 'crossCheck ③ 失效（见证形态不一致不再报矛盾）', file: 'src/audit.mjs',
    find: 'if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {', replace: 'if (false) {', expect: T.AUDIT_CROSSCHECK },
  { id: 'A09', why: 'crossCheck ④ 失效（见证复现但对应义务不是 unsound 不再报矛盾）', file: 'src/audit.mjs',
    find: "if (o.status !== 'unsound') {", replace: 'if (false) {', expect: T.AUDIT_CROSSCHECK },
  { id: 'A10', why: '发现排序方向取反（按规则表倒序）', file: 'src/audit.mjs',
    find: 'findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));',
    replace: 'findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));', expect: T.AUDIT_MULTI },
  { id: 'A11', why: '发现的 subject 写成见证形态而不是根因 dial', file: 'src/audit.mjs',
    find: 'finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness)',
    replace: 'finding(w.code, w.witness.kind, w.message, w.witness)', expect: T.AUDIT_SINGLE },
  { id: 'A12', why: '结论判定让 unproven 压过 bypassable（unsound 不再优先）', file: 'src/audit.mjs',
    find: 'verdict: verdictFromFindings(findings),',
    replace: "verdict: findings.some((f) => f.severity === 'unproven') ? VERDICTS.UNPROVEN : verdictFromFindings(findings),", expect: T.AUDIT_OPAQUE_PLUS },
  { id: 'A13', why: 'auditPolicy 的 proof 直接透传 provePolicy 结果（多出 opaqueDials 键）', file: 'src/audit.mjs',
    find: 'proof: { status: proof.status, obligations: proof.obligations },', replace: 'proof,', expect: T.AUDIT_DEFAULT },
  { id: 'A14', why: '只有 2 个以上 opaque dial 时才发 NP111', file: 'src/audit.mjs',
    find: 'if (opaque.length > 0) {', replace: 'if (opaque.length > 1) {', expect: T.AUDIT_OPAQUE },

  // ════════════════════ src/report.mjs ════════════════════
  { id: 'RP01', why: 'VERDICT_MARK 的 bypassable 符号写错', file: 'src/report.mjs',
    find: "const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };",
    replace: "const VERDICT_MARK = { sound: '✔', bypassable: 'x', unproven: '？' };", expect: T.REPORT_BASIC },
  { id: 'RP02', why: 'severityTag 的 error 标签写错', file: 'src/report.mjs',
    find: "return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;",
    replace: "return { critical: '严重', error: '错', warning: '提示', unproven: '未决' }[sev] ?? sev;", expect: T.REPORT_BASIC },
  { id: 'RP03', why: 'layerShort 取了说明段而不是层短名', file: 'src/report.mjs',
    find: "return label ? label.split(' —— ')[0] : `${layer}`;", replace: "return label ? label.split(' —— ')[1] : `${layer}`;", expect: T.REPORT_BASIC },
  { id: 'RP04', why: 'queryLabel 的箭头符号写错', file: 'src/report.mjs',
    find: 'return `${q.from} → ${q.to}:${q.port}/${q.protocol}`;', replace: 'return `${q.from} -> ${q.to}:${q.port}/${q.protocol}`;', expect: T.REPORT_LABELS },
  { id: 'RP05', why: 'sideLabel 漏掉 hostNetwork 豁免分支（退化成「外部端点」）', file: 'src/report.mjs',
    find: 'if (side.exempt === true) return `${label}：hostNetwork 豁免，不参与策略`;',
    replace: 'if (false) return `${label}：hostNetwork 豁免，不参与策略`;', expect: T.REPORT_LABELS },
  { id: 'RP06', why: 'sideLabel 漏掉未选中默认放行分支', file: 'src/report.mjs',
    find: 'if (!side.selected) return `${label}：未被任何策略选中 → 默认放行`;',
    replace: 'if (false) return `${label}：未被任何策略选中 → 默认放行`;', expect: T.REPORT_LABELS },
  { id: 'RP07', why: 'sideLabel 的拒绝后缀写错', file: 'src/report.mjs',
    find: '（无规则命中 → 拒绝）', replace: '（拒绝）', expect: T.REPORT_LABELS },
  { id: 'RP08', why: 'observationLabel 把可达 / 不可达写反', file: 'src/report.mjs',
    find: "const reach = w.reachable ? '可达' : '不可达';", replace: "const reach = w.reachable ? '不可达' : '可达';", expect: T.REPORT_LABELS },
  { id: 'RP09', why: 'necessityLabel 漏掉 masked 分支', file: 'src/report.mjs',
    find: "if (w.necessity === 'masked') {", replace: 'if (false) {', expect: T.REPORT_LABELS },
  { id: 'RP10', why: '结论行的分隔符写错', file: 'src/report.mjs',
    find: '｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条',
    replace: '| 见证 ${result.witnesses.length} 条| 发现 ${result.findings.length} 条', expect: T.REPORT_TEXT_SOUND },
  { id: 'RP11', why: '无发现时的文案写错', file: 'src/report.mjs',
    find: "L.push('未发现任何会改变结论的发现。');", replace: "L.push('未发现发现。');", expect: T.REPORT_TEXT_SOUND },
  { id: 'RP12', why: '「会改变结论的发现」分组标题少一根分隔线', file: 'src/report.mjs',
    find: "'─'.repeat(30)", replace: "'─'.repeat(29)", expect: T.REPORT_TEXT_BYPASS },
  { id: 'RP13', why: 'opaque 说明漏掉「不把不知道当成没问题」', file: 'src/report.mjs',
    find: "L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');",
    replace: "L.push('  这些地方的行为无法从策略文本判读。');", expect: T.REPORT_TEXT_UNPROVEN },
  { id: 'RP14', why: 'verbose 义务清单标题少一根分隔线', file: 'src/report.mjs',
    find: "'─'.repeat(24)", replace: "'─'.repeat(23)", expect: T.REPORT_TEXT_GROUPS },
  { id: 'RP15', why: 'JSON 报告 schema 版本号写错', file: 'src/report.mjs',
    find: "schema: 'netpolproof.report.v1',", replace: "schema: 'netpolproof.report.v2',", expect: T.REPORT_JSON },
  { id: 'RP16', why: 'JSON 报告对无 witness 的发现也输出 witness: null 键（JSON.stringify 会保留 null）', file: 'src/report.mjs',
    find: '...(f.witness ? { witness: f.witness } : {}),', replace: '...(f.witness ? { witness: f.witness } : { witness: null }),', expect: T.REPORT_JSON },
  { id: 'RP17', why: 'Markdown 标题文案写错', file: 'src/report.mjs',
    find: '# Kubernetes NetworkPolicy 隔离策略审计 — ${result.policy}', replace: '# 审计 — ${result.policy}', expect: T.REPORT_MD },
  { id: 'RP18', why: 'Markdown 见证行的可达 / 不可达写反', file: 'src/report.mjs',
    find: "${w.witness.reachable ? '可达' : '不可达'}", replace: "${w.witness.reachable ? '不可达' : '可达'}", expect: T.REPORT_MD },
  { id: 'RP19', why: 'render 分发漏掉 md 别名', file: 'src/report.mjs',
    find: "if (format === 'markdown' || format === 'md') return renderMarkdown(result);",
    replace: "if (format === 'markdown') return renderMarkdown(result);", expect: T.REPORT_DISPATCH },
  { id: 'RP20', why: '屏幕文本的退出码行被打印两次', file: 'src/report.mjs',
    find: '  L.push(`退出码：${exit}`);', replace: '  L.push(`退出码：${exit}`);\n  L.push(`退出码：${exit}`);', expect: T.REPORT_SCREEN },
  { id: 'RP21', why: 'observationLabel 对 exempt=undefined 输出 undefined', file: 'src/report.mjs',
    find: "const exempt = w.exempt === null || w.exempt === undefined ? '无' : w.exempt;",
    replace: "const exempt = w.exempt === null ? '无' : w.exempt;", expect: T.REPORT_SCREEN },
  { id: 'RP22', why: 'verbose 的渲染策略数少 1', file: 'src/report.mjs',
    find: 'out.push(`      渲染策略数：${w.renderedPolicies}`);', replace: 'out.push(`      渲染策略数：${w.renderedPolicies - 1}`);', expect: T.REPORT_TEXT_GROUPS },

  // ════════════════════ src/cli.mjs ════════════════════
  { id: 'C01', why: 'parseArgs 不认 -q 简写', file: 'src/cli.mjs',
    find: "else if (a === '--quiet' || a === '-q') out.quiet = true;", replace: "else if (a === '--quiet') out.quiet = true;", expect: T.CLI_PARSE },
  { id: 'C02', why: 'parseArgs 的 --format= 内联取值截错位置', file: 'src/cli.mjs',
    find: "const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);",
    replace: "const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length + 1);", expect: T.CLI_PARSE },
  { id: 'C03', why: 'parseArgs 不再接受 --format=md 别名', file: 'src/cli.mjs',
    find: "if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(", replace: "if (!['text', 'json', 'markdown'].includes(v)) throw new UsageError(", expect: T.CLI_PARSE },
  { id: 'C04', why: 'parseArgs 对未知选项静默当位置参数', file: 'src/cli.mjs',
    find: "    } else if (a.startsWith('-')) {\n      throw new UsageError(`不认识的选项：${a}`);",
    replace: "    } else if (a.startsWith('-')) {\n      rest.push(a);", expect: T.CLI_PARSE_BAD },
  { id: 'C05', why: 'parseArgs 的 --format 缺值判断写错', file: 'src/cli.mjs',
    find: "if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');",
    replace: "if (v === null) throw new UsageError('--format 需要一个值（text / json / markdown）');", expect: T.CLI_PARSE_BAD },
  { id: 'C06', why: 'loadPolicy 缺路径时静默返回默认策略', file: 'src/cli.mjs',
    find: "if (!path) throw new UsageError('缺少策略文件路径：netpolproof audit <policy.json>');",
    replace: 'if (!path) return validatePolicy({});', expect: T.CLI_LOAD },
  { id: 'C07', why: 'loadPolicy 把坏 JSON 抛成 UsageError 而不是 PolicyError', file: 'src/cli.mjs',
    find: 'throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);', replace: 'throw new UsageError(`策略文件不是合法 JSON：${e.message}`);', expect: T.CLI_LOAD },
  { id: 'C08', why: '--version 输出多一个 v', file: 'src/cli.mjs',
    find: 'if (args.version) return { stdout: `netpolproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };',
    replace: 'if (args.version) return { stdout: `netpolproof v${VERSION}`, exitCode: EXIT_CODES.SOUND };', expect: T.CLI_RUN_BASIC },
  { id: 'C09', why: '无子命令时退出码写成 0 而不是 2', file: 'src/cli.mjs',
    find: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    replace: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', expect: T.CLI_RUN_BASIC },
  { id: 'C10', why: '--quiet 把退出码行也折叠掉', file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: 'return { stdout: `结论：${result.verdict}`, exitCode: code };', expect: T.CLI_AUDIT },
  { id: 'C11', why: 'explain 规则码不再归一大小写', file: 'src/cli.mjs',
    find: 'const rule = RULES_BY_CODE.get(args.code.toUpperCase());', replace: 'const rule = RULES_BY_CODE.get(args.code);', expect: T.CLI_EXPLAIN },
  { id: 'C12', why: 'explain 缺规则码时静默成功', file: 'src/cli.mjs',
    find: "if (!args.code) throw new UsageError('缺少规则码：netpolproof explain NP103');",
    replace: "if (!args.code) return { stdout: '', exitCode: 0 };", expect: T.CLI_EXPLAIN },
  { id: 'C13', why: '未知子命令抛普通 Error 而不是 UsageError', file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的子命令：${args.command}`);', replace: 'throw new Error(`不认识的子命令：${args.command}`);', expect: T.CLI_RUN_BASIC },
  { id: 'C14', why: 'rules --format json 的输出漏掉 witnessKind 字段', file: 'src/cli.mjs',
    find: 'breach: r.breach, witnessKind: r.witnessKind,', replace: 'breach: r.breach,', expect: T.CLI_RULES },
  { id: 'C15', why: '规则码总表的计数少 1', file: 'src/cli.mjs',
    find: 'L.push(`共 ${rules.length} 条规则码。`);', replace: 'L.push(`共 ${rules.length - 1} 条规则码。`);', expect: T.CLI_RULES },
  { id: 'C16', why: '规则码总表的层级标题格式写错', file: 'src/cli.mjs',
    find: 'L.push(`── ${layer} ──`);', replace: 'L.push(`[${layer}]`);', expect: T.CLI_RULES },
  { id: 'C17', why: 'renderExplain 的判据分支写成规则码而不是 witnessKind', file: 'src/cli.mjs',
    find: '? `  必须构造出 ${rule.witnessKind} 形态的见证', replace: '? `  必须构造出 ${rule.code} 形态的见证', expect: T.CLI_EXPLAIN },
  { id: 'C18', why: 'USAGE 的「用法：」标题写错', file: 'src/cli.mjs',
    find: '用法：\n  netpolproof audit', replace: '使用：\n  netpolproof audit', expect: T.CLI_USAGE },
  { id: 'C19', why: 'USAGE 的「退出码：」用了半角冒号', file: 'src/cli.mjs',
    find: '退出码：\n  0  健全（sound）', replace: '退出码:\n  0  健全（sound）', expect: T.CLI_USAGE },
  { id: 'C20', why: 'USAGE 的策略 schema 标题漏掉版本号', file: 'src/cli.mjs',
    find: '策略 schema（${SCHEMA}）：', replace: '策略 schema：', expect: T.CLI_USAGE },

  // ════════════════════ src/errors.mjs / version.mjs / index.mjs ════════════════════
  { id: 'ER01', why: 'PolicyError 的错误码写成 ERR_USAGE', file: 'src/errors.mjs',
    find: 'this.code = ERR_POLICY;', replace: 'this.code = ERR_USAGE;', expect: T.ERRORS },
  { id: 'ER02', why: 'ScenarioError 的 name 写错', file: 'src/errors.mjs',
    find: "this.name = 'ScenarioError';", replace: "this.name = 'Scenario';", expect: T.ERRORS },
  { id: 'VE01', why: 'VERSION 与 package.json 不一致', file: 'src/version.mjs',
    find: "export const VERSION = '0.1.0';", replace: "export const VERSION = '0.1.1';", expect: T.VERSION_TEST },
  { id: 'IX01', why: 'index.mjs 不再导出 provePolicy 这个名字', file: 'src/index.mjs',
    find: "export { provePolicy } from './proof.mjs';", replace: "export { provePolicy as provePolicyX } from './proof.mjs';", expect: T.CLI_API },

  // ════════════════════ bin/netpolproof.mjs ════════════════════
  { id: 'BN01', why: 'bin 的错误输出漏掉「退出码：2」行', file: 'bin/netpolproof.mjs',
    find: 'process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);', replace: 'process.stderr.write(`错误：${e.message}\\n`);', expect: T.CLI_BIN },
  { id: 'BN02', why: 'bin 把进程退出码永远设成 0', file: 'bin/netpolproof.mjs',
    find: 'process.exitCode = exitCode;', replace: 'process.exitCode = 0;', expect: T.CLI_BIN },
  { id: 'BN03', why: 'bin 不再把 PolicyError 映射到退出码 2（改走 rethrow）', file: 'bin/netpolproof.mjs',
    find: 'e instanceof UsageError || e instanceof PolicyError || e instanceof ManifestError',
    replace: 'e instanceof UsageError || e instanceof ManifestError', expect: T.CLI_BIN },

  // ════════════════════ examples/fixtures ════════════════════
  { id: 'F01', why: 'NP103 夹具的 crossNamespace 改回 denied（不再是单缺陷）', file: 'examples/fixtures/np103-cross-namespace-allowed.json',
    find: '"crossNamespace": "allowed"', replace: '"crossNamespace": "denied"', expect: T.FIX_SINGLE },
  { id: 'F02', why: 'invalid-schema 夹具改成合法 schema（不再非法）', file: 'examples/fixtures/invalid-schema.json',
    find: '"schema": "netpolproof.policy.v2"', replace: '"schema": "netpolproof.policy.v1"', expect: T.FIX_INVALID },
  { id: 'F03', why: 'invalid-json 夹具补上右括号变成合法 JSON', file: 'examples/fixtures/invalid-json.json',
    find: '"name": "broken"', replace: '"name": "broken" }', expect: T.FIX_INVALID },
  { id: 'F04', why: 'sound-strict 夹具的 name 与文件名不一致', file: 'examples/fixtures/sound-strict.json',
    find: '"name": "sound-strict"', replace: '"name": "sound-strict-2"', expect: T.FIX_MATRIX },
];

const SYNC_EXPERIMENTS = [
  { id: 'S01', why: 'KIND_OF_CODE 的 NP103 形态名与规则表不一致', file: 'src/witness.mjs',
    find: "  NP103: 'cross-namespace-allowed',", replace: "  NP103: 'cross-ns-allowed'," },
  { id: 'S02', why: 'src/audit.mjs 里出现未登记的规则码 NP999', file: 'src/audit.mjs',
    find: '// 见证规则码 → 结构证明里对应的义务（交叉核对④用）。', replace: '// 见证规则码 → 结构证明里对应的义务（交叉核对④用）。NP999' },
  { id: 'S03', why: '规则表把 NP112 改名成 NP199（README 仍写 NP112）', file: 'src/rules.mjs',
    find: "{ code: 'NP112', layer: 'meta',", replace: "{ code: 'NP199', layer: 'meta'," },
  { id: 'S04', why: 'README 里出现未登记的规则码 NP999', file: 'README.md',
    find: '## License', replace: '## License\n\nNP999' },
  { id: 'S05', why: 'LAYER_LABELS 缺少 meta 层级标签', file: 'src/rules.mjs',
    find: "  meta: '元层 —— 模型外行为或两层证据矛盾时弃权',", replace: "  metaX: '元层 —— 模型外行为或两层证据矛盾时弃权'," },
  { id: 'S06', why: 'NP104 声明 witnessKind 但 witness 改成 mutation（夹具覆盖不到）', file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'internet-ingress-allowed' },",
    replace: "witness: 'mutation', breach: true, witnessKind: 'internet-ingress-allowed' }," },
  { id: 'S07', why: 'README 规则总表把 NP106 的严重度写成 critical', file: 'README.md',
    find: '| `NP106` | ports | error |', replace: '| `NP106` | ports | critical |' },
  { id: 'S08', why: 'ARCHITECTURE 分层表把 audit 的允许 import 收紧到 L0（audit 实际 import proof）', file: 'ARCHITECTURE.md',
    find: '| L3 | audit | L0–L2 |', replace: '| L3 | audit | L0 |' },
  { id: 'S09', why: 'ARCHITECTURE 分层表把 report 模块名写错（漏模块 + 列不存在模块）', file: 'ARCHITECTURE.md',
    find: '| L4 | report | L0 |', replace: '| L4 | reportX | L0 |' },
  { id: 'S10', why: 'proof.mjs（L2）import 同层 witness.mjs', file: 'src/proof.mjs',
    find: "import { opaqueDials, getDial, DEFAULTS } from './policy.mjs';",
    replace: "import { opaqueDials, getDial, DEFAULTS } from './policy.mjs';\nimport { collectWitnesses } from './witness.mjs';" },
  { id: 'S11', why: 'engine.mjs（L1）import proof.mjs（L2）', file: 'src/engine.mjs',
    find: "import { namespaceLabels, resolveEndpoint, validateTopology } from './topology.mjs';",
    replace: "import { namespaceLabels, resolveEndpoint, validateTopology } from './topology.mjs';\nimport { provePolicy } from './proof.mjs';" },
  { id: 'S12', why: 'witness.mjs（L2）import audit.mjs（L3）', file: 'src/witness.mjs',
    find: "import { evaluateReachability } from './engine.mjs';",
    replace: "import { evaluateReachability } from './engine.mjs';\nimport { auditPolicy } from './audit.mjs';" },
  { id: 'S13', why: 'NP112 的 witness 从 mutation 改成 fixture（没有任何合法夹具命中 NP112）', file: 'src/rules.mjs',
    find: "witness: 'mutation', breach: false, witnessKind: null },", replace: "witness: 'fixture', breach: false, witnessKind: null }," },
  { id: 'S14', why: 'README 规则总表把 NP101 的层级写成 isolation', file: 'README.md',
    find: '| `NP101` | baseline | critical |', replace: '| `NP101` | isolation | critical |' },
  { id: 'S15', why: 'KIND_OF_CODE 多出未登记的 NP999', file: 'src/witness.mjs',
    find: 'export const KIND_OF_CODE = {', replace: "export const KIND_OF_CODE = {\n  NP999: 'ghost'," },
  { id: 'S16', why: 'README 规则总表漏掉 NP108 这一行（表格行被改坏）', file: 'README.md',
    find: '| `NP108` | hostnet | critical |', replace: '| hostnet-row | hostnet | critical |' },
  { id: 'S17', why: 'WITNESS_KINDS 漏掉 host-network-bypass（规则表声明了它）', file: 'src/rules.mjs',
    find: "'internet-egress-allowed', 'all-ports-on-app-path', 'udp-protocol-allowed', 'host-network-bypass',",
    replace: "'internet-egress-allowed', 'all-ports-on-app-path', 'udp-protocol-allowed'," },
  { id: 'S18', why: 'README 规则总表里 NP101 出现两次', file: 'README.md',
    find: '## License', replace: '| `NP101` | baseline | critical | 重复行 |\n\n## License' },
  { id: 'S19', why: 'ARCHITECTURE 分层表漏掉 netpol 模块', file: 'ARCHITECTURE.md',
    find: '| L0 | version, errors, verdict, rules, netpol | （无内部依赖） |', replace: '| L0 | version, errors, verdict, rules | （无内部依赖） |' },
  { id: 'S20', why: 'README 缺少 NP111 规则码（规则表里有）', file: 'README.md',
    find: '| `NP111` | meta | unproven |', replace: '| `NP111X` | meta | unproven |' },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test')).filter((n) => n.endsWith('.test.mjs')).sort().map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // TAP 输出把反斜杠转义成 \\、# 转义成 \#；还原后再与 test/ 里的用例名逐字比对（铁律 167）
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim().replace(/\\(.)/g, '$1'));
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

function testNames() {
  const names = new Set();
  for (const f of readdirSync(join(ROOT, 'test')).filter((n) => n.endsWith('.test.mjs'))) {
    const src = readFileSync(join(ROOT, 'test', f), 'utf8');
    for (const m of src.matchAll(/^test\('([^']+)'/gm)) names.add(m[1]);
  }
  return names;
}

// ── --lint：只核对 find 唯一性与 expect 用例名（铁律 159）─────
if (ARG === '--lint') {
  let bad = 0;
  const names = testNames();
  for (const m of MUTATIONS) {
    if (!existsSync(join(ROOT, m.file))) {
      process.stdout.write(`无效 ${m.id} ${m.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, m.file), 'utf8'), m.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${m.id} ${m.file} 出现 ${n} 次：${m.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
    if (!names.has(m.expect)) {
      process.stdout.write(`指错 ${m.id} expect 不是任何用例名：${m.expect}\n`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    if (!existsSync(join(ROOT, e.file))) {
      process.stdout.write(`无效 ${e.id} ${e.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, e.file), 'utf8'), e.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${e.id} ${e.file} 出现 ${n} 次：${e.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
  }
  process.stdout.write(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 / expect 不合法 ${bad} 条\n`);
  process.exitCode = bad === 0 ? 0 : 1;
} else {
  // ── 基线 ──────────────────────────────────────────────────────
  const base = runTests(ROOT);
  if (base.status !== 0 || base.failed.length > 0) {
    process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
    process.exit(2);
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const work = mkdtempSync(join(tmpdir(), 'netpolproof-mutate-'));
  const rows = [];
  let survived = 0;
  let misdirected = 0;

  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

      const target = join(dir, m.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);

      if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
        continue;
      }
      const hit = r.failed.some((name) => name === m.expect);
      if (!hit) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
        continue;
      }
      rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // ── 对账脚本受控实验 ────────────────────────────────────────────
  function runSync(dir) {
    const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
      cwd: dir,
      encoding: 'utf8',
      env: cleanEnv(),
      maxBuffer: 32 * 1024 * 1024,
    });
    return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
  }

  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));
  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'netpolproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
        if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
      }
      const target = join(dir, e.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const out = [];
  out.push('netpolproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
    + ` / 对账漏检 ${syncMissed}`);
  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  process.stdout.write(`${out.join('\n')}\n`);
  process.exitCode = ok ? 0 : 1;
}
