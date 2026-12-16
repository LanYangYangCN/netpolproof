// L1：确定性求值器 —— 给定「规范拓扑 + 一份 NetworkPolicy 清单 + 一条流查询」，按 Kubernetes NetworkPolicy
// 语义判断这条流是否可达：
//
//   一条流 A → B:port/proto 可达 ⟺ 出向（A 侧）允许 ∧ 入向（B 侧）允许：
//     · 外部端点（公网地址）不参与策略：作为源时出向视为放行，作为目标时入向视为放行；
//     · 某一侧若没有任何策略「选中」该 Pod（namespace 相同 + policyTypes 含该方向 + podSelector 命中）→ 默认放行；
//     · 被选中后即默认拒绝：至少一条选中策略的该方向规则同时命中「对端」与「端口」才放行；
//     · 对端匹配（peer）：
//         - 只有 podSelector：只匹配**策略所在命名空间**里标签命中的 Pod；
//         - 只有 namespaceSelector：匹配命名空间标签命中的任意 Pod（{} 匹配所有命名空间）；
//         - 两者都有：AND（在命中命名空间里再按 Pod 标签筛）；
//         - ipBlock：对端 IP 落在 cidr 内且不在任何 except 网段内（{} 空 peer 匹配一切）；
//     · 端口匹配：protocol 缺省 TCP；port 缺省表示该协议的全部端口；
//     · policyTypes 缺省按 K8s 规则默认化（至少 Ingress；带 egress 规则时再并上 Egress）。
//   宿主网络：任一端是 hostNetwork Pod → 该流不受 NetworkPolicy 约束（exempt='host-network'，双向豁免）。
//
// 不读文件、不看时钟、不访问网络。策略不合法一律 ManifestError；查询不合法一律 ScenarioError（绝不静默判不可达）。
import { ManifestError, ScenarioError } from './errors.mjs';
import { PROTOCOLS, POLICY_TYPES, defaultPolicyTypes, ipBlockMatches, parseCidr, portEntryMatches, selectorMatches } from './netpol.mjs';
import { namespaceLabels, resolveEndpoint, validateTopology } from './topology.mjs';

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

export function normalizeQuery(query) {
  if (!isObj(query)) throw new ScenarioError('查询必须是 { from, to, port, protocol } 对象');
  const { from, to, port, protocol } = query;
  if (typeof from !== 'string' || from.length === 0) throw new ScenarioError('query.from 必须是非空字符串（端点引用，如 frontend/web）');
  if (typeof to !== 'string' || to.length === 0) throw new ScenarioError('query.to 必须是非空字符串');
  if (from === to) throw new ScenarioError('query.from 与 query.to 不能是同一个端点');
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ScenarioError(`query.port 必须是 1–65535 的整数（收到 ${JSON.stringify(port)}）`);
  }
  const proto = protocol === undefined ? 'TCP' : protocol;
  if (!PROTOCOLS.includes(proto)) {
    throw new ScenarioError(`query.protocol 必须是 ${PROTOCOLS.join(' / ')}（收到 ${JSON.stringify(protocol)}）`);
  }
  return { from, to, port, protocol: proto };
}

function validateSelectorShape(sel, where) {
  if (sel === undefined) return;
  if (!isObj(sel)) throw new ManifestError(`${where} 必须是选择器对象`);
  if (sel.matchLabels !== undefined) {
    if (!isObj(sel.matchLabels)) throw new ManifestError(`${where}.matchLabels 必须是对象`);
    for (const [k, v] of Object.entries(sel.matchLabels)) {
      if (typeof v !== 'string') throw new ManifestError(`${where}.matchLabels.${k} 必须是字符串`);
    }
  }
  if (sel.matchExpressions !== undefined) {
    if (!Array.isArray(sel.matchExpressions)) throw new ManifestError(`${where}.matchExpressions 必须是数组`);
    for (const e of sel.matchExpressions) {
      if (!isObj(e) || typeof e.key !== 'string' || !['In', 'NotIn', 'Exists', 'DoesNotExist'].includes(e.operator)) {
        throw new ManifestError(`${where}.matchExpressions 的元素必须带 key 与 operator（In / NotIn / Exists / DoesNotExist）`);
      }
      if (e.values !== undefined && (!Array.isArray(e.values) || e.values.some((v) => typeof v !== 'string'))) {
        throw new ManifestError(`${where}.matchExpressions 的 values 必须是字符串数组`);
      }
    }
  }
}

function validatePeer(peer, where) {
  if (!isObj(peer)) throw new ManifestError(`${where} 必须是对象`);
  const keys = Object.keys(peer);
  for (const k of keys) {
    if (!['ipBlock', 'namespaceSelector', 'podSelector'].includes(k)) throw new ManifestError(`${where} 里不认识的字段：${k}`);
  }
  if (peer.ipBlock !== undefined) {
    if (keys.length > 1) throw new ManifestError(`${where} 的 ipBlock 不能与选择器同时出现`);
    if (!isObj(peer.ipBlock) || typeof peer.ipBlock.cidr !== 'string' || parseCidr(peer.ipBlock.cidr) === null) {
      throw new ManifestError(`${where}.ipBlock 必须带合法 cidr（如 0.0.0.0/0）`);
    }
    if (peer.ipBlock.except !== undefined) {
      if (!Array.isArray(peer.ipBlock.except) || peer.ipBlock.except.some((c) => typeof c !== 'string' || parseCidr(c) === null)) {
        throw new ManifestError(`${where}.ipBlock.except 必须是合法 CIDR 字符串数组`);
      }
    }
  }
  validateSelectorShape(peer.namespaceSelector, `${where}.namespaceSelector`);
  validateSelectorShape(peer.podSelector, `${where}.podSelector`);
}

function validateRule(rule, where) {
  if (!isObj(rule)) throw new ManifestError(`${where} 必须是对象`);
  for (const k of Object.keys(rule)) {
    if (!['from', 'to', 'ports'].includes(k)) throw new ManifestError(`${where} 里不认识的字段：${k}`);
  }
  for (const listKey of ['from', 'to']) {
    if (rule[listKey] === undefined) continue;
    if (!Array.isArray(rule[listKey])) throw new ManifestError(`${where}.${listKey} 必须是数组`);
    rule[listKey].forEach((peer, i) => validatePeer(peer, `${where}.${listKey}[${i}]`));
  }
  if (rule.ports !== undefined) {
    if (!Array.isArray(rule.ports)) throw new ManifestError(`${where}.ports 必须是数组`);
    rule.ports.forEach((entry, i) => {
      if (!isObj(entry)) throw new ManifestError(`${where}.ports[${i}] 必须是对象`);
      for (const k of Object.keys(entry)) {
        if (!['port', 'protocol'].includes(k)) throw new ManifestError(`${where}.ports[${i}] 里不认识的字段：${k}`);
      }
      if (entry.port !== undefined && (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535)) {
        throw new ManifestError(`${where}.ports[${i}].port 必须是 1–65535 的整数`);
      }
      if (entry.protocol !== undefined && !PROTOCOLS.includes(entry.protocol)) {
        throw new ManifestError(`${where}.ports[${i}].protocol 必须是 ${PROTOCOLS.join(' / ')}`);
      }
    });
  }
}

export function validatePolicies(policies) {
  if (!Array.isArray(policies)) throw new ManifestError('policies 必须是 NetworkPolicy 数组');
  policies.forEach((p, i) => {
    const where = `policies[${i}]`;
    if (!isObj(p)) throw new ManifestError(`${where} 必须是对象`);
    if (typeof p.name !== 'string' || p.name.length === 0) throw new ManifestError(`${where}.name 必须是非空字符串`);
    if (typeof p.namespace !== 'string' || p.namespace.length === 0) throw new ManifestError(`${where}.namespace 必须是非空字符串`);
    validateSelectorShape(p.podSelector, `${where}.podSelector`);
    if (p.policyTypes !== undefined) {
      if (!Array.isArray(p.policyTypes) || p.policyTypes.some((t) => !POLICY_TYPES.includes(t))) {
        throw new ManifestError(`${where}.policyTypes 必须是 ${POLICY_TYPES.join(' / ')} 的数组`);
      }
    }
    for (const dir of ['ingress', 'egress']) {
      if (p[dir] === undefined) continue;
      if (!Array.isArray(p[dir])) throw new ManifestError(`${where}.${dir} 必须是数组`);
      p[dir].forEach((rule, j) => validateRule(rule, `${where}.${dir}[${j}]`));
    }
  });
  return policies;
}

// 对端匹配：peer 是策略规则里的 from / to 元素；target 是端点（Pod 或外部端点）。
export function peerMatches(peer, target, policyNamespace, topology) {
  if (isObj(peer) && peer.ipBlock !== undefined) {
    return typeof target.ip === 'string' && ipBlockMatches(target.ip, peer.ipBlock);
  }
  const hasNs = isObj(peer) && peer.namespaceSelector !== undefined;
  const hasPod = isObj(peer) && peer.podSelector !== undefined;
  if (!hasNs && !hasPod) return true; // {} 空 peer 匹配一切
  if (target.kind !== 'pod') return false;
  if (hasNs) {
    if (!selectorMatches(peer.namespaceSelector, namespaceLabels(topology, target.namespace))) return false;
  } else if (target.namespace !== policyNamespace) {
    // 只有 podSelector：只匹配策略所在命名空间里的 Pod
    return false;
  }
  if (hasPod) {
    if (!selectorMatches(peer.podSelector, target.labels)) return false;
  }
  return true;
}

function ruleMatches(rule, direction, peer, policyNamespace, topology, port, protocol) {
  const peersKey = direction === 'Egress' ? 'to' : 'from';
  const peers = rule[peersKey];
  if (Array.isArray(peers) && peers.length > 0) {
    if (!peers.some((p) => peerMatches(p, peer, policyNamespace, topology))) return false;
  }
  const ports = rule.ports;
  if (Array.isArray(ports) && ports.length > 0) {
    if (!ports.some((entry) => portEntryMatches(entry, port, protocol))) return false;
  }
  return true;
}

// 单侧求值：pod=null 表示这一侧是外部端点（不参与策略）。
export function evaluateDirection({ topology, policies, pod, peer, port, protocol, direction }) {
  if (pod === null) {
    return { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] };
  }
  const selecting = policies.filter((p) => p.namespace === pod.namespace
    && defaultPolicyTypes(p).includes(direction)
    && selectorMatches(p.podSelector ?? {}, pod.labels));
  const selectedBy = selecting.map((p) => `${p.namespace}/${p.name}`);
  if (selecting.length === 0) {
    return { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] };
  }
  const rulesKey = direction === 'Egress' ? 'egress' : 'ingress';
  const allowedBy = [];
  for (const p of selecting) {
    const rules = Array.isArray(p[rulesKey]) ? p[rulesKey] : [];
    rules.forEach((rule, i) => {
      if (ruleMatches(rule, direction, peer, p.namespace, topology, port, protocol)) {
        allowedBy.push(`${p.namespace}/${p.name}[${i}]`);
      }
    });
  }
  return { applicable: true, selected: true, allowed: allowedBy.length > 0, selectedBy, allowedBy };
}

export function evaluateReachability(topology, policies, query) {
  const q = normalizeQuery(query);
  validateTopology(topology);
  const list = validatePolicies(policies);
  const src = resolveEndpoint(topology, q.from);
  const dst = resolveEndpoint(topology, q.to);

  if (dst.kind === 'pod') {
    const exposed = dst.ports.some((p) => p.port === q.port && p.protocol === q.protocol);
    if (!exposed) {
      throw new ScenarioError(`目标 Pod ${dst.ref} 没有声明端口 ${q.port}/${q.protocol}（它暴露：${dst.ports.map((p) => `${p.port}/${p.protocol}`).join(', ')}）`);
    }
  }

  if ((src.kind === 'pod' && src.hostNetwork === true) || (dst.kind === 'pod' && dst.hostNetwork === true)) {
    const side = () => ({ applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true });
    return { query: q, reachable: true, exempt: 'host-network', egress: side(), ingress: side() };
  }

  const egress = evaluateDirection({
    topology, policies: list, pod: src.kind === 'pod' ? src : null, peer: dst, port: q.port, protocol: q.protocol, direction: 'Egress',
  });
  const ingress = evaluateDirection({
    topology, policies: list, pod: dst.kind === 'pod' ? dst : null, peer: src, port: q.port, protocol: q.protocol, direction: 'Ingress',
  });

  return { query: q, reachable: egress.allowed && ingress.allowed, exempt: null, egress, ingress };
}
