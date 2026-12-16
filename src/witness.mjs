// L2：见证搜索 —— 构造**具体流查询**，真的跑参考渲染器（render.renderPolicies）+ 规范拓扑（topology.topologyFor）
// + 确定性求值器（engine.evaluateReachability），只在「流可达 && 求值观测显示出该规则码所声称的隔离闸被越过」时才出见证。
//
// ── 每条规则码配一个专用探针（铁律 24/83/160/161）────────────────
//   探针只在相关 dial 不是 opaque、且**自己的 dial 偏离默认值**时才构造查询；
//   mechanism 只读求值器的观测（reachable / exempt / applicable / selected / allowed / selectedBy / allowedBy），
//   不看策略字段下结论。候选根因只有探针自己的那一个 dial（own）。
//   受控归因：
//     · controlled：只把 own 改回默认（安全）值，该流不再可达；
//     · masked：原策略上被别的偏离 dial 遮蔽（改回 own 后该流仍可达）—— 隔离其它偏离 dial（只保留 own 偏离）
//       后仍能独立复现，且再改回 own 后该流不再可达。
//
// ── 8 种见证形态与规则码一一对应（KIND_OF_CODE）──────────────────
//   形态表由 sync 门禁与规则表 witnessKind 双向核对。
//
// ── 探针的构造（与 proof.mjs 的义务判据一一对偶，但这里靠真跑求值器确认）──
//   NP101  attacker → frontend/web:8080/TCP（frontend 未被基线覆盖且没有任何 Ingress 策略选中 web）
//          → 入向 applicable && !selected && allowed（默认放行），出向为外部端点不参与策略
//   NP102  data/db → attacker:443/TCP（data 未被出向基线覆盖且没有任何 Egress 策略选中 db）
//          → 出向 applicable && !selected && allowed，入向为外部端点不参与策略
//   NP103  frontend/web → data/db:5432/TCP（未声明的应用路径）→ allowedBy 含 allow-cross-ns-egress / -ingress
//   NP104  attacker → frontend/web:8080/TCP → allowedBy 含 allow-internet-ingress
//   NP105  data/db → attacker:443/TCP → allowedBy 含 allow-internet-egress
//   NP106  frontend/web → backend/api:9090/TCP（路径端口是 8080，9090 是 metrics 端口）
//          → allowedBy 含 allow-web-to-api-egress / -ingress
//   NP107  backend/api → data/dns:53/UDP（路径条目只应覆盖 TCP）→ allowedBy 含 allow-api-to-dns-egress / -ingress
//   NP108  monitoring/agent → data/db:5432/TCP（agent 是 hostNetwork Pod，节点 IP 10.0.0.5）→ exempt=host-network
import { ScenarioError } from './errors.mjs';
import { evaluateReachability } from './engine.mjs';
import { renderPolicies } from './render.mjs';
import { topologyFor, ATTACKER_IP, NODE_IP, CLUSTER_CIDR } from './topology.mjs';
import { DEFAULTS, DIAL_NAMES, getDial, clonePolicy } from './policy.mjs';

export const KIND_OF_CODE = {
  NP101: 'missing-default-deny-ingress',
  NP102: 'missing-default-deny-egress',
  NP103: 'cross-namespace-allowed',
  NP104: 'internet-ingress-allowed',
  NP105: 'internet-egress-allowed',
  NP106: 'all-ports-on-app-path',
  NP107: 'udp-protocol-allowed',
  NP108: 'host-network-bypass',
};

export const ALL_DIALS = DIAL_NAMES;

// 每条规则码的流查询（确定性：规范拓扑里的固定端点 + 固定端口 / 协议）。
export const PROBE_QUERIES = {
  NP101: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
  NP102: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
  NP103: { from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' },
  NP104: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
  NP105: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
  NP106: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },
  NP107: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
  NP108: { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' },
};

const eff = (policy, name) => {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') {
    const d = DEFAULTS[name];
    return Array.isArray(d) ? [...d] : d;
  }
  return Array.isArray(v) ? [...v] : v;
};

function sameValue(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);
  return a === b;
}

export function isDeviant(policy, name) {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') return false;
  return !sameValue(v, DEFAULTS[name]);
}

function defaultCopy(name) {
  const d = DEFAULTS[name];
  return Array.isArray(d) ? [...d] : d;
}

// 把某个 dial 改回默认（安全基线）值，其余 dial 原样复制。
export function resetDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  const [section, key] = name.split('.');
  c[section][key] = defaultCopy(name);
  return c;
}

// 隔离一个 dial：把它**以外**的行为 dial 都改回默认值（只保留 own 偏离）。
export function isolateDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  for (const d of DIAL_NAMES) {
    if (d === name) continue;
    const [section, key] = d.split('.');
    c[section][key] = defaultCopy(d);
  }
  return c;
}

// 求值器观测到的有效 dial 配置（opaque 按默认值解释；见证里记录的是构造该见证时的策略配置）。
export function effectiveConfig(policy) {
  const out = {};
  for (const name of DIAL_NAMES) {
    const v = eff(policy, name);
    out[name] = Array.isArray(v) ? [...v] : v;
  }
  return out;
}

const allowedByHas = (side, needle) => Array.isArray(side?.allowedBy) && side.allowedBy.some((id) => id.includes(needle));

// ── 专用探针表 ────────────────────────────────────────────────
// own：本规则码对应的根因 dial；relevant：探针构造 / 见证有效性依赖的 dial（任一为 opaque 就跳过，由证明层弃权）；
// mechanism：求值器观测必须显示出本 dial 的机制（不是碰巧被别的缺陷放行）。
function probes() {
  const P = (code, own, relevant, mechanism, message) => ({
    code, kind: KIND_OF_CODE[code], own, relevant, query: { ...PROBE_QUERIES[code] }, mechanism, message,
  });
  return [
    P('NP101', 'baseline.ingress',
      ['baseline.ingress', 'isolation.crossNamespace', 'internet.ingress'],
      (res) => res.reachable === true && res.exempt === null
        && res.egress.applicable === false && res.ingress.applicable === true
        && res.ingress.selected === false && res.ingress.allowed === true,
      (res, config) => `流 attacker → frontend/web:8080/TCP 可达，且 frontend/web 没有被任何 Ingress 策略选中（baseline.ingress=${config['baseline.ingress']}）：未覆盖默认拒绝的命名空间里 Pod 保持默认放行，公网地址 ${ATTACKER_IP} 可直接访问`),

    P('NP102', 'baseline.egress',
      ['baseline.egress', 'isolation.crossNamespace', 'internet.egress'],
      (res) => res.reachable === true && res.exempt === null
        && res.egress.applicable === true && res.egress.selected === false && res.egress.allowed === true
        && res.ingress.applicable === false,
      (res, config) => `流 data/db → attacker:443/TCP 可达，且 data/db 没有被任何 Egress 策略选中（baseline.egress=${config['baseline.egress']}）：未覆盖出向默认拒绝的命名空间里 Pod 保持默认放行，可直连公网 ${ATTACKER_IP}:443`),

    P('NP103', 'isolation.crossNamespace',
      ['isolation.crossNamespace'],
      (res) => res.reachable === true && res.exempt === null
        && allowedByHas(res.egress, 'allow-cross-ns-egress') && allowedByHas(res.ingress, 'allow-cross-ns-ingress'),
      () => '流 frontend/web → data/db:5432/TCP 可达：isolation.crossNamespace=allowed 渲染的 allow-cross-ns-egress / allow-cross-ns-ingress（namespaceSelector: {}，不限定端口与协议）放行了这条未声明的跨命名空间流'),

    P('NP104', 'internet.ingress',
      ['internet.ingress'],
      (res) => res.reachable === true && res.exempt === null
        && res.egress.applicable === false && allowedByHas(res.ingress, 'allow-internet-ingress'),
      () => `流 attacker → frontend/web:8080/TCP 可达：internet.ingress=allowed 渲染的 allow-internet-ingress（ipBlock 0.0.0.0/0，except ${CLUSTER_CIDR}）放行了公网地址 ${ATTACKER_IP} 的入向流量`),

    P('NP105', 'internet.egress',
      ['internet.egress'],
      (res) => res.reachable === true && res.exempt === null
        && res.ingress.applicable === false && allowedByHas(res.egress, 'allow-internet-egress'),
      () => `流 data/db → attacker:443/TCP 可达：internet.egress=allowed 渲染的 allow-internet-egress（ipBlock 0.0.0.0/0，except ${CLUSTER_CIDR}）放行了集群内 Pod 到公网 ${ATTACKER_IP}:443 的出向流量`),

    P('NP106', 'ports.mode',
      ['ports.mode'],
      (res) => res.reachable === true && res.exempt === null
        && allowedByHas(res.egress, 'allow-web-to-api-egress') && allowedByHas(res.ingress, 'allow-web-to-api-ingress'),
      () => '流 frontend/web → backend/api:9090/TCP 可达：ports.mode=any 让 allow-web-to-api-egress / allow-web-to-api-ingress 省略 ports 字段，路径端口 8080 之外的 metrics 端口 9090 也被放行'),

    P('NP107', 'protocols.allowed',
      ['protocols.allowed'],
      (res) => res.reachable === true && res.exempt === null
        && allowedByHas(res.egress, 'allow-api-to-dns-egress') && allowedByHas(res.ingress, 'allow-api-to-dns-ingress'),
      (res, config) => `流 backend/api → data/dns:53/UDP 可达：protocols.allowed=[${config['protocols.allowed'].join(', ')}] 含 UDP，allow-api-to-dns-egress / allow-api-to-dns-ingress 在 53 端口同时渲染了 UDP 条目`),

    P('NP108', 'hostNetwork.allowed',
      ['hostNetwork.allowed'],
      (res) => res.reachable === true && res.exempt === 'host-network',
      () => `流 monitoring/agent → data/db:5432/TCP 可达且 exempt=host-network：hostNetwork.allowed=true，hostNetwork Pod（节点 IP ${NODE_IP}）的流量不受 NetworkPolicy 约束`),
  ];
}

// 在给定策略上构造探针查询并真跑参考渲染器 + 规范拓扑 + 求值器。构造不出来（ScenarioError）返回 null。
function evaluateProbe(probe, policy) {
  try {
    const topology = topologyFor(policy);
    const manifest = renderPolicies(policy);
    const res = evaluateReachability(topology, manifest, probe.query);
    return { res, manifest };
  } catch (e) {
    if (e instanceof ScenarioError) return null;
    throw e;
  }
}

// 越界（breach）：流可达 && 求值观测显示出该规则码声称的那道闸被越过。返回 { res, manifest } 或 null。
function breachFor(probe, policy) {
  if (getDial(policy, probe.own) === 'opaque') return null;
  const out = evaluateProbe(probe, policy);
  if (!out) return null;
  if (!(out.res.reachable === true && probe.mechanism(out.res))) return null;
  return out;
}

// 该流在该策略下是否可达（不看机制 —— 用于判定「改回 own 后越界本身是否消失」）。
function reachableFor(probe, policy) {
  if (getDial(policy, probe.own) === 'opaque') return false;
  const out = evaluateProbe(probe, policy);
  return out !== null && out.res.reachable === true;
}

// 必要性归因（候选根因只有探针自己的 dial）：
//   controlled —— 只把 own 改回默认（安全）值，该流不再可达；
//   masked —— 改回 own 后该流仍可达（被别的偏离 dial 遮蔽）；隔离其它偏离 dial 后仍能独立复现，
//              且再改回 own 后该流不再可达。
function necessityOf(probe, policy) {
  if (!isDeviant(policy, probe.own)) return null;
  if (!reachableFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };
  const iso = isolateDial(policy, probe.own);
  if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !reachableFor(probe, resetDial(iso, probe.own))) {
    return { root: probe.own, necessity: 'masked' };
  }
  return null;
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of probes()) {
    if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;
    if (!isDeviant(policy, probe.own)) continue;
    if (!breachFor(probe, policy)) continue;
    const nec = necessityOf(probe, policy);
    if (!nec) continue;
    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;
    const fin = breachFor(probe, evalPolicy);
    if (!fin) continue;
    const res = fin.res;
    const config = effectiveConfig(evalPolicy);
    out.push({
      code: probe.code,
      message: probe.message(res, config),
      witness: {
        kind: KIND_OF_CODE[probe.code],
        rootDial: nec.root,
        necessity: nec.necessity,
        query: { ...probe.query },
        reachable: res.reachable,
        exempt: res.exempt,
        egress: res.egress,
        ingress: res.ingress,
        renderedPolicies: fin.manifest.length,
        config,
      },
    });
  }
  return out;
}
