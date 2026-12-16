// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条带见证形态的规则码都配一条能把它单独隔离出来的夹具（examples/fixtures 里各有一条）；
//   ② 严重度两档会改变结论：`error` / `critical`；`warning` 是提示（当前未使用，保留档位）；
//   ③ 故意**不收**的观察（模型边界）：
//      · CNI 实现差异（Calico / Cilium / Antrea 对 hostNetwork、ipBlock except、named port 的处理各不相同）——
//        求值器只按「Kubernetes NetworkPolicy API 规范 + hostNetwork 双向豁免」建模；
//      · named port（端口条目写字符串端口名）不在模型内，端口只认整数；
//      · EndpointSlice / Service / Ingress / Gateway API / CiliumNetworkPolicy / AdminNetworkPolicy —— 只审 networking.k8s.io/v1 NetworkPolicy；
//      · 策略渲染器只把声明落地成参考 manifest，不读取用户集群里的真实对象，也不连集群；
//      · 「声明把合法应用流也挡了」（过度阻断 / 可用性）不在本工具结论里 —— 本工具只回答「声称隔离的流是否真的被隔离」。

export const LAYERS = ['baseline', 'isolation', 'internet', 'ports', 'protocol', 'hostnet', 'meta'];

export const LAYER_LABELS = {
  baseline: '基线层 —— 每个命名空间是否真的有默认拒绝（default-deny）',
  isolation: '隔离层 —— 跨命名空间流量是否被拒绝',
  internet: '边界层 —— 互联网进出流量是否被阻断',
  ports: '端口层 —— 允许规则是否限定到具体端口',
  protocol: '协议层 —— 允许规则是否限定到具体协议',
  hostnet: '宿主网络层 —— hostNetwork 工作负载是否被放行',
  meta: '元层 —— 模型外行为或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「存在被放行、却越过所声称隔离闸的流」（结论 bypassable）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 基线层 ───────────────────────────────────────────────────
  { code: 'NP101', layer: 'baseline', severity: 'critical', title: 'missing-default-deny-ingress', summary: '基线拒绝没有覆盖每个命名空间（baseline.ingress=partial / none）：未被任何 Ingress 策略选中的 Pod 保持默认放行，来自任意来源的流量都能进（例如公网直接打到 frontend/web:8080）', witness: 'fixture', breach: true, witnessKind: 'missing-default-deny-ingress' },

  // ── 基线层 ───────────────────────────────────────────────────
  { code: 'NP102', layer: 'baseline', severity: 'error', title: 'missing-default-deny-egress', summary: '出向基线拒绝没有覆盖每个命名空间（baseline.egress=partial / none）：未被任何 Egress 策略选中的 Pod 保持默认放行出向，数据层可以直连公网（data/db → 203.0.113.10:443）', witness: 'fixture', breach: true, witnessKind: 'missing-default-deny-egress' },

  // ── 隔离层 ───────────────────────────────────────────────────
  { code: 'NP103', layer: 'isolation', severity: 'critical', title: 'cross-namespace-allowed', summary: '跨命名空间流量被整体放行（isolation.crossNamespace=allowed）：每个命名空间渲染出「来自/去往任意命名空间任意 Pod、任意端口」的允许规则，未声明的应用路径（frontend/web → data/db:5432）也被打通', witness: 'fixture', breach: true, witnessKind: 'cross-namespace-allowed' },

  // ── 边界层 ───────────────────────────────────────────────────
  { code: 'NP104', layer: 'internet', severity: 'critical', title: 'internet-ingress-allowed', summary: '允许互联网入向（internet.ingress=allowed）：每个命名空间渲染出 ipBlock 0.0.0.0/0（except 集群 Pod CIDR）的入向规则，公网地址可直接访问集群内任意 Pod 的任意端口（attacker → frontend/web:8080）', witness: 'fixture', breach: true, witnessKind: 'internet-ingress-allowed' },

  // ── 边界层 ───────────────────────────────────────────────────
  { code: 'NP105', layer: 'internet', severity: 'error', title: 'internet-egress-allowed', summary: '允许互联网出向（internet.egress=allowed）：每个命名空间渲染出 ipBlock 0.0.0.0/0（except 集群 Pod CIDR）的出向规则，被攻陷的 Pod 可把数据外带到公网（data/db → 203.0.113.10:443）', witness: 'fixture', breach: true, witnessKind: 'internet-egress-allowed' },

  // ── 端口层 ───────────────────────────────────────────────────
  { code: 'NP106', layer: 'ports', severity: 'error', title: 'all-ports-on-app-path', summary: '应用路径的允许规则没有限定端口（ports.mode=any）：规则省略 ports 字段等于放行目标 Pod 的全部端口与协议，前端因此能打到 backend/api 的 metrics 端口 9090（frontend/web → backend/api:9090）', witness: 'fixture', breach: true, witnessKind: 'all-ports-on-app-path' },

  // ── 协议层 ───────────────────────────────────────────────────
  { code: 'NP107', layer: 'protocol', severity: 'error', title: 'udp-protocol-allowed', summary: '协议白名单放开了 UDP（protocols.allowed 含 UDP）：应用路径规则按同一端口号同时渲染 TCP 与 UDP 条目，api → data/dns 的 53 端口因此多开了 UDP（backend/api → data/dns:53/UDP）', witness: 'fixture', breach: true, witnessKind: 'udp-protocol-allowed' },

  // ── 宿主网络层 ───────────────────────────────────────────────
  { code: 'NP108', layer: 'hostnet', severity: 'critical', title: 'host-network-bypass', summary: '放行 hostNetwork 工作负载（hostNetwork.allowed=true）：hostNetwork Pod 的流量不受 NetworkPolicy 约束，monitoring/agent（节点 IP 10.0.0.5）可直达数据层（monitoring/agent → data/db:5432）', witness: 'fixture', breach: true, witnessKind: 'host-network-bypass' },

  // ── 元层 ─────────────────────────────────────────────────────
  { code: 'NP111', layer: 'meta', severity: 'unproven', title: 'opaque-dial', summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'NP112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与见证搜索互相矛盾（证明判定 unsound 但造不出见证 / 见证复现了可达但证明判定 sound / 见证缺少对应形态 / 见证对应义务不是 unsound）', witness: 'mutation', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「存在被放行、却越过所声称隔离闸的流」的规则码：出现时必须伴随一条已复现的见证，否则两层证据矛盾（NP112）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 KIND_OF_CODE 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = [
  'missing-default-deny-ingress', 'missing-default-deny-egress', 'cross-namespace-allowed', 'internet-ingress-allowed',
  'internet-egress-allowed', 'all-ports-on-app-path', 'udp-protocol-allowed', 'host-network-bypass',
];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
