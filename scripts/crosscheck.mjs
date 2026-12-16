#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按 Kubernetes NetworkPolicy 语义对策略 dial 渲染出的 manifest 求值、
// 每条见证都真的复现了它声称的越界、结论由发现独立决定」。这些主张不能由实现自己证明，
// 所以这里用 **不经过 render.mjs / engine.mjs / witness.mjs / proof.mjs 的编码**独立路径逐点对账：
//
//   A. 语义向量表：手写期望（可达性 / 逐侧 applicable·selected·allowed·allowedBy）↔ 独立参考求值器 ↔ engine.evaluateReachability；
//   B. engine 求值器 vs 独立重写的参考求值器（直接从 dial 语义算，不渲染 manifest）：
//      864 份策略网格 × 全部端点对 × 端口协议 逐字段比对；
//   C. 见证复核：22 份合法夹具上，结构证明义务 / 发现集合与顺序 / 结论 / 退出码由策略独立重算并与 auditPolicy 逐项比对；
//      每条见证用参考求值器重放 + 独立机制谓词 + 参考受控归因（controlled / masked），并核对 renderedPolicies 与 config；
//   D. 策略网格不变量：全部网格策略不抛错、不出现两层矛盾 NP112、发现码集合与参考重算一致；
//   E. 受控实验：把被对账的对象改坏（参考求值器、复位函数、机制谓词、审计结果），对账器必须报红。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validatePolicy, auditPolicy, provePolicy, collectWitnesses, exitCodeForVerdict,
  evaluateReachability, topologyFor, renderPolicies,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');

// ════════════════════════════════════════════════════════════════════
// 独立参照实现
// ════════════════════════════════════════════════════════════════════
const REF_DIALS = [
  'baseline.ingress', 'baseline.egress', 'isolation.crossNamespace', 'internet.ingress',
  'internet.egress', 'ports.mode', 'protocols.allowed', 'hostNetwork.allowed',
];
const REF_DEFAULTS = {
  'baseline.ingress': 'cluster',
  'baseline.egress': 'cluster',
  'isolation.crossNamespace': 'denied',
  'internet.ingress': 'blocked',
  'internet.egress': 'blocked',
  'ports.mode': 'exact',
  'protocols.allowed': ['TCP'],
  'hostNetwork.allowed': false,
};
const REF_SECTIONS = ['baseline', 'isolation', 'internet', 'ports', 'protocols', 'hostNetwork'];
const REF_NS = ['frontend', 'backend', 'data', 'monitoring'];
const REF_PODS = [
  { ref: 'frontend/web', ns: 'frontend', labels: { app: 'web', tier: 'frontend' }, ip: '10.244.1.10', hostNetwork: false, ports: [[8080, 'TCP']] },
  { ref: 'backend/api', ns: 'backend', labels: { app: 'api', tier: 'backend' }, ip: '10.244.2.10', hostNetwork: false, ports: [[8080, 'TCP'], [9090, 'TCP']] },
  { ref: 'backend/worker', ns: 'backend', labels: { app: 'worker', tier: 'backend' }, ip: '10.244.2.11', hostNetwork: false, ports: [[9090, 'TCP']] },
  { ref: 'data/db', ns: 'data', labels: { app: 'db', tier: 'data' }, ip: '10.244.3.10', hostNetwork: false, ports: [[5432, 'TCP']] },
  { ref: 'data/dns', ns: 'data', labels: { app: 'dns', tier: 'data' }, ip: '10.244.3.11', hostNetwork: false, ports: [[53, 'TCP'], [53, 'UDP']] },
  { ref: 'monitoring/prometheus', ns: 'monitoring', labels: { app: 'prometheus', tier: 'monitoring' }, ip: '10.244.4.10', hostNetwork: false, ports: [[9090, 'TCP']] },
];
const REF_AGENT = { ref: 'monitoring/agent', ns: 'monitoring', labels: { app: 'agent', tier: 'monitoring' }, ip: '10.0.0.5', hostNetwork: true, ports: [[9100, 'TCP']] };
const REF_EXTERNAL = { ref: 'attacker', ip: '203.0.113.10' };
const REF_CLUSTER_CIDR = '10.244.0.0/16';
// 声明的应用路径：from/to 拆成端点引用 + 标签 + 端口，参考实现只用这些字段。
const REF_PATHS = [
  { name: 'web-to-api', from: 'frontend/web', fromNs: 'frontend', fromApp: 'web', fromTier: 'frontend', to: 'backend/api', toNs: 'backend', toApp: 'api', toTier: 'backend', port: 8080 },
  { name: 'api-to-db', from: 'backend/api', fromNs: 'backend', fromApp: 'api', fromTier: 'backend', to: 'data/db', toNs: 'data', toApp: 'db', toTier: 'data', port: 5432 },
  { name: 'api-to-dns', from: 'backend/api', fromNs: 'backend', fromApp: 'api', fromTier: 'backend', to: 'data/dns', toNs: 'data', toApp: 'dns', toTier: 'data', port: 53 },
  { name: 'prometheus-to-api', from: 'monitoring/prometheus', fromNs: 'monitoring', fromApp: 'prometheus', fromTier: 'monitoring', to: 'backend/api', toNs: 'backend', toApp: 'api', toTier: 'backend', port: 9090 },
];
const REF_ING_COVER = { cluster: ['frontend', 'backend', 'data', 'monitoring'], partial: ['data', 'monitoring'], none: [] };
const REF_EGR_COVER = { cluster: ['frontend', 'backend', 'data', 'monitoring'], partial: ['frontend', 'backend', 'monitoring'], none: [] };
const REF_RULES = {
  NP101: { layer: 'baseline', severity: 'critical', kind: 'missing-default-deny-ingress', own: 'baseline.ingress' },
  NP102: { layer: 'baseline', severity: 'error', kind: 'missing-default-deny-egress', own: 'baseline.egress' },
  NP103: { layer: 'isolation', severity: 'critical', kind: 'cross-namespace-allowed', own: 'isolation.crossNamespace' },
  NP104: { layer: 'internet', severity: 'critical', kind: 'internet-ingress-allowed', own: 'internet.ingress' },
  NP105: { layer: 'internet', severity: 'error', kind: 'internet-egress-allowed', own: 'internet.egress' },
  NP106: { layer: 'ports', severity: 'error', kind: 'all-ports-on-app-path', own: 'ports.mode' },
  NP107: { layer: 'protocol', severity: 'error', kind: 'udp-protocol-allowed', own: 'protocols.allowed' },
  NP108: { layer: 'hostnet', severity: 'critical', kind: 'host-network-bypass', own: 'hostNetwork.allowed' },
  NP111: { layer: 'meta', severity: 'unproven', kind: null, own: null },
  NP112: { layer: 'meta', severity: 'unproven', kind: null, own: null },
};
const REF_ORDER = Object.keys(REF_RULES);
const REF_WITNESS_CODES = ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108'];
const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };
const REF_PROBES = {
  NP101: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
  NP102: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
  NP103: { from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' },
  NP104: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
  NP105: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
  NP106: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },
  NP107: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
  NP108: { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' },
};
const REF_RELEVANT = {
  NP101: ['baseline.ingress', 'isolation.crossNamespace', 'internet.ingress'],
  NP102: ['baseline.egress', 'isolation.crossNamespace', 'internet.egress'],
  NP103: ['isolation.crossNamespace'],
  NP104: ['internet.ingress'],
  NP105: ['internet.egress'],
  NP106: ['ports.mode'],
  NP107: ['protocols.allowed'],
  NP108: ['hostNetwork.allowed'],
};

const refGet = (policy, name) => {
  const [s, k] = name.split('.');
  return policy?.[s]?.[k];
};
const refCopy = (v) => (Array.isArray(v) ? [...v] : v);
const refEff = (policy, name) => {
  const v = refGet(policy, name);
  return v === undefined || v === 'opaque' ? refCopy(REF_DEFAULTS[name]) : refCopy(v);
};
const refSame = (a, b) => (Array.isArray(a) && Array.isArray(b) ? a.length === b.length && a.every((x, i) => x === b[i]) : a === b);
const refDeviant = (policy, name) => {
  const v = refGet(policy, name);
  if (v === undefined || v === 'opaque') return false;
  return !refSame(v, REF_DEFAULTS[name]);
};
const refOpaque = (policy) => REF_DIALS.filter((n) => refGet(policy, n) === 'opaque');
const refClone = (policy) => {
  const out = {};
  for (const sec of REF_SECTIONS) {
    out[sec] = { ...policy[sec] };
    for (const k of Object.keys(out[sec])) if (Array.isArray(out[sec][k])) out[sec][k] = [...out[sec][k]];
  }
  return { ...policy, ...out };
};
const refSet = (policy, name, value) => {
  const [s, k] = name.split('.');
  const c = refClone(policy);
  c[s][k] = refCopy(value);
  return c;
};
const refReset = (policy, name) => refSet(policy, name, REF_DEFAULTS[name]);
const refIsolate = (policy, name) => {
  let c = refClone(policy);
  for (const d of REF_DIALS) if (d !== name) c = refSet(c, d, REF_DEFAULTS[d]);
  return c;
};
const refConfig = (policy) => {
  const out = {};
  for (const n of REF_DIALS) out[n] = refEff(policy, n);
  return out;
};

// 独立 IP / CIDR 判定（不 import netpol.mjs）
function refIpInt(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}
function refInCidr(ip, cidr) {
  const [base, prefixStr] = String(cidr).split('/');
  const prefix = Number(prefixStr);
  const a = refIpInt(ip);
  const b = refIpInt(base);
  if (a === null || b === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

// ── 参考求值器：直接从 dial 语义算，不渲染 manifest、不调用 engine ──────────
function refEndpoints(policy) {
  const list = REF_PODS.map((p) => ({ ...p }));
  if (refEff(policy, 'hostNetwork.allowed') === true) list.push({ ...REF_AGENT });
  return list;
}
function refEval(policy, query) {
  const q = { from: query.from, to: query.to, port: query.port, protocol: query.protocol === undefined ? 'TCP' : query.protocol };
  const pods = refEndpoints(policy);
  const srcPod = pods.find((p) => p.ref === q.from) ?? null;
  const dstPod = pods.find((p) => p.ref === q.to) ?? null;
  const srcExt = q.from === REF_EXTERNAL.ref ? REF_EXTERNAL : null;
  const dstExt = q.to === REF_EXTERNAL.ref ? REF_EXTERNAL : null;
  if (!srcPod && !srcExt) throw new Error(`ref: 未知端点 ${q.from}`);
  if (!dstPod && !dstExt) throw new Error(`ref: 未知端点 ${q.to}`);
  if (q.from === q.to) throw new Error('ref: from 与 to 相同');
  const src = srcPod ? { kind: 'pod', ...srcPod } : { kind: 'external', ...srcExt };
  const dst = dstPod ? { kind: 'pod', ...dstPod } : { kind: 'external', ...dstExt };
  if (dst.kind === 'pod' && !dst.ports.some(([port, proto]) => port === q.port && proto === q.protocol)) {
    throw new Error('ref: 目标 Pod 未暴露该端口/协议');
  }
  if ((src.kind === 'pod' && src.hostNetwork === true) || (dst.kind === 'pod' && dst.hostNetwork === true)) {
    const side = () => ({ applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true });
    return { query: q, reachable: true, exempt: 'host-network', egress: side(), ingress: side() };
  }
  const cross = refEff(policy, 'isolation.crossNamespace') === 'allowed';
  const inetIn = refEff(policy, 'internet.ingress') === 'allowed';
  const inetOut = refEff(policy, 'internet.egress') === 'allowed';
  const portsMode = refEff(policy, 'ports.mode');
  const protos = refEff(policy, 'protocols.allowed');
  const ingCover = REF_ING_COVER[refEff(policy, 'baseline.ingress')];
  const egrCover = REF_EGR_COVER[refEff(policy, 'baseline.egress')];

  const sideEval = (dir, pod, peer) => {
    if (pod === null) return { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] };
    const selectedBy = [];
    const allowedBy = [];
    if (dir === 'Egress') {
      if (egrCover.includes(pod.ns)) selectedBy.push(`${pod.ns}/default-deny-egress`);
      for (const path of REF_PATHS) if (path.from === pod.ref) selectedBy.push(`${pod.ns}/allow-${path.name}-egress`);
      if (cross) selectedBy.push(`${pod.ns}/allow-cross-ns-egress`);
      if (inetOut) selectedBy.push(`${pod.ns}/allow-internet-egress`);
      for (const path of REF_PATHS) {
        if (path.from !== pod.ref) continue;
        if (peer.kind !== 'pod') continue;
        if (peer.ns !== path.toNs || peer.labels.app !== path.toApp || peer.labels.tier !== path.toTier) continue;
        if (portsMode === 'any' || (q.port === path.port && protos.includes(q.protocol))) allowedBy.push(`${pod.ns}/allow-${path.name}-egress[0]`);
      }
      if (cross && peer.kind === 'pod') allowedBy.push(`${pod.ns}/allow-cross-ns-egress[0]`);
      if (inetOut && typeof peer.ip === 'string' && !refInCidr(peer.ip, REF_CLUSTER_CIDR)) allowedBy.push(`${pod.ns}/allow-internet-egress[0]`);
    } else {
      if (ingCover.includes(pod.ns)) selectedBy.push(`${pod.ns}/default-deny-ingress`);
      for (const path of REF_PATHS) if (path.to === pod.ref) selectedBy.push(`${pod.ns}/allow-${path.name}-ingress`);
      if (cross) selectedBy.push(`${pod.ns}/allow-cross-ns-ingress`);
      if (inetIn) selectedBy.push(`${pod.ns}/allow-internet-ingress`);
      for (const path of REF_PATHS) {
        if (path.to !== pod.ref) continue;
        if (peer.kind !== 'pod') continue;
        if (peer.ns !== path.fromNs || peer.labels.app !== path.fromApp || peer.labels.tier !== path.fromTier) continue;
        if (portsMode === 'any' || (q.port === path.port && protos.includes(q.protocol))) allowedBy.push(`${pod.ns}/allow-${path.name}-ingress[0]`);
      }
      if (cross && peer.kind === 'pod') allowedBy.push(`${pod.ns}/allow-cross-ns-ingress[0]`);
      if (inetIn && typeof peer.ip === 'string' && !refInCidr(peer.ip, REF_CLUSTER_CIDR)) allowedBy.push(`${pod.ns}/allow-internet-ingress[0]`);
    }
    const selected = selectedBy.length > 0;
    return { applicable: true, selected, allowed: selected ? allowedBy.length > 0 : true, selectedBy, allowedBy };
  };

  const egress = sideEval('Egress', src.kind === 'pod' ? src : null, dst);
  const ingress = sideEval('Ingress', dst.kind === 'pod' ? dst : null, src);
  return { query: q, reachable: egress.allowed && ingress.allowed, exempt: null, egress, ingress };
}

// 独立数渲染出的策略条数（不调用 renderPolicies）
function refRenderedCount(policy) {
  const ing = refEff(policy, 'baseline.ingress');
  const egr = refEff(policy, 'baseline.egress');
  let n = REF_ING_COVER[ing].length + REF_EGR_COVER[egr].length + REF_PATHS.length * 2;
  if (refEff(policy, 'isolation.crossNamespace') === 'allowed') n += 2 * REF_NS.length;
  if (refEff(policy, 'internet.ingress') === 'allowed') n += REF_NS.length;
  if (refEff(policy, 'internet.egress') === 'allowed') n += REF_NS.length;
  return n;
}

// 独立机制谓词：求值观测是否显示出该规则码声称的隔离闸被越过
const refHas = (side, needle) => Array.isArray(side?.allowedBy) && side.allowedBy.some((id) => id.includes(needle));
function refMechanismOk(code, r) {
  if (r.reachable !== true) return false;
  switch (code) {
    case 'NP101':
      return r.exempt === null && r.egress.applicable === false && r.ingress.applicable === true
        && r.ingress.selected === false && r.ingress.allowed === true;
    case 'NP102':
      return r.exempt === null && r.egress.applicable === true && r.egress.selected === false && r.egress.allowed === true
        && r.ingress.applicable === false;
    case 'NP103':
      return r.exempt === null && refHas(r.egress, 'allow-cross-ns-egress') && refHas(r.ingress, 'allow-cross-ns-ingress');
    case 'NP104':
      return r.exempt === null && r.egress.applicable === false && refHas(r.ingress, 'allow-internet-ingress');
    case 'NP105':
      return r.exempt === null && r.ingress.applicable === false && refHas(r.egress, 'allow-internet-egress');
    case 'NP106':
      return r.exempt === null && refHas(r.egress, 'allow-web-to-api-egress') && refHas(r.ingress, 'allow-web-to-api-ingress');
    case 'NP107':
      return r.exempt === null && refHas(r.egress, 'allow-api-to-dns-egress') && refHas(r.ingress, 'allow-api-to-dns-ingress');
    case 'NP108':
      return r.exempt === 'host-network';
    default:
      return false;
  }
}

// 独立推导结构证明义务（顺序与证明层一致：opaque 在前按登记顺序，再 8 条义务）
function refObligations(policy) {
  const opaque = refOpaque(policy);
  const list = opaque.map((n) => ({ id: `OPAQUE-${n}`, status: 'unproven' }));
  const blocked = (id, names) => {
    const l = names.filter((n) => refGet(policy, n) === 'opaque');
    if (l.length === 0) return false;
    list.push({ id, status: 'unproven' });
    return true;
  };
  if (!blocked('P-DEFAULT-DENY-INGRESS', ['baseline.ingress', 'isolation.crossNamespace', 'internet.ingress'])) {
    const v = refEff(policy, 'baseline.ingress');
    const masked = refEff(policy, 'isolation.crossNamespace') === 'allowed' || refEff(policy, 'internet.ingress') === 'allowed';
    list.push({ id: 'P-DEFAULT-DENY-INGRESS', status: v === 'cluster' || masked ? 'sound' : 'unsound' });
  }
  if (!blocked('P-DEFAULT-DENY-EGRESS', ['baseline.egress', 'isolation.crossNamespace', 'internet.egress'])) {
    const v = refEff(policy, 'baseline.egress');
    const masked = refEff(policy, 'isolation.crossNamespace') === 'allowed' || refEff(policy, 'internet.egress') === 'allowed';
    list.push({ id: 'P-DEFAULT-DENY-EGRESS', status: v === 'cluster' || masked ? 'sound' : 'unsound' });
  }
  if (!blocked('P-CROSS-NS-DENIED', ['isolation.crossNamespace'])) {
    list.push({ id: 'P-CROSS-NS-DENIED', status: refEff(policy, 'isolation.crossNamespace') === 'denied' ? 'sound' : 'unsound' });
  }
  if (!blocked('P-INTERNET-INGRESS-BLOCKED', ['internet.ingress'])) {
    list.push({ id: 'P-INTERNET-INGRESS-BLOCKED', status: refEff(policy, 'internet.ingress') === 'blocked' ? 'sound' : 'unsound' });
  }
  if (!blocked('P-INTERNET-EGRESS-BLOCKED', ['internet.egress'])) {
    list.push({ id: 'P-INTERNET-EGRESS-BLOCKED', status: refEff(policy, 'internet.egress') === 'blocked' ? 'sound' : 'unsound' });
  }
  if (!blocked('P-PORTS-EXACT', ['ports.mode'])) {
    list.push({ id: 'P-PORTS-EXACT', status: refEff(policy, 'ports.mode') === 'exact' ? 'sound' : 'unsound' });
  }
  if (!blocked('P-UDP-DENIED', ['protocols.allowed'])) {
    list.push({ id: 'P-UDP-DENIED', status: refEff(policy, 'protocols.allowed').includes('UDP') ? 'unsound' : 'sound' });
  }
  if (!blocked('P-HOSTNET-DENIED', ['hostNetwork.allowed'])) {
    list.push({ id: 'P-HOSTNET-DENIED', status: refEff(policy, 'hostNetwork.allowed') !== true ? 'sound' : 'unsound' });
  }
  return list;
}
function refProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}
function refVerdict(codes) {
  if (codes.some((c) => /^NP10[1-8]$/.test(c))) return 'bypassable';
  if (codes.some((c) => c === 'NP111' || c === 'NP112')) return 'unproven';
  return 'sound';
}

// 独立推导「应出现的见证集合 + 发现码集合」
function refExpected(policy, opts = {}) {
  const resetFn = opts.resetFn ?? refReset;
  const isolateFn = opts.isolateFn ?? refIsolate;
  const evalFn = opts.evalFn ?? refEval;
  const mechanismOk = opts.mechanismOk ?? refMechanismOk;
  const renderedCountFn = opts.renderedCountFn ?? refRenderedCount;
  const opaque = refOpaque(policy);
  const witnesses = [];
  for (const code of REF_WITNESS_CODES) {
    const own = REF_RULES[code].own;
    if (REF_RELEVANT[code].some((n) => refGet(policy, n) === 'opaque')) continue;
    if (!refDeviant(policy, own)) continue;
    const breachOf = (p) => {
      if (refGet(p, own) === 'opaque') return null;
      let r;
      try { r = evalFn(p, REF_PROBES[code]); } catch { return null; }
      return r.reachable === true && mechanismOk(code, r) ? r : null;
    };
    const reachableOf = (p) => {
      if (refGet(p, own) === 'opaque') return false;
      try { return evalFn(p, REF_PROBES[code]).reachable === true; } catch { return false; }
    };
    if (!breachOf(policy)) continue;
    let nec = null;
    if (!reachableOf(resetFn(policy, own))) nec = 'controlled';
    else {
      const iso = isolateFn(policy, own);
      if (refDeviant(iso, own) && breachOf(iso) && !reachableOf(resetFn(iso, own))) nec = 'masked';
    }
    if (!nec) continue;
    const evalPolicy = nec === 'masked' ? isolateFn(policy, own) : policy;
    const fin = breachOf(evalPolicy);
    if (!fin) continue;
    witnesses.push({
      code, kind: REF_RULES[code].kind, rootDial: own, necessity: nec,
      result: fin, renderedPolicies: renderedCountFn(evalPolicy), config: refConfig(evalPolicy),
    });
  }
  const codes = witnesses.map((w) => w.code);
  if (opaque.length > 0) codes.push('NP111');
  codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
  return { witnesses, codes, opaque };
}

// ════════════════════════════════════════════════════════════════════
// 工具
// ════════════════════════════════════════════════════════════════════
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = canon(v[k]);
    return out;
  }
  return v;
}
const eq = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));

function mkRaw(name, dials = {}) {
  const raw = { schema: 'netpolproof.policy.v1', name, baseline: {}, isolation: {}, internet: {}, ports: {}, protocols: {}, hostNetwork: {} };
  for (const [k, v] of Object.entries(dials)) {
    const [s, kk] = k.split('.');
    raw[s][kk] = Array.isArray(v) ? [...v] : v;
  }
  return raw;
}
function loadFixture(name) {
  return validatePolicy(JSON.parse(readFileSync(join(FIX, name), 'utf8')));
}
const VALID_FIXTURES = readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();

// ════════════════════════════════════════════════════════════════════
// A. 语义向量表（手写期望）
// ════════════════════════════════════════════════════════════════════
const VECTORS = [
  {
    name: 'strict-attacker-to-web', dials: {}, query: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'strict-web-to-api-8080', dials: {}, query: { from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['frontend/default-deny-egress', 'frontend/allow-web-to-api-egress'],
        allowedBy: ['frontend/allow-web-to-api-egress[0]'],
      },
      ingress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['backend/default-deny-ingress', 'backend/allow-web-to-api-ingress', 'backend/allow-prometheus-to-api-ingress'],
        allowedBy: ['backend/allow-web-to-api-ingress[0]'],
      },
    },
  },
  {
    name: 'strict-web-to-api-9090', dials: {}, query: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'strict-api-to-db', dials: {}, query: { from: 'backend/api', to: 'data/db', port: 5432, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-api-to-db-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['data/allow-api-to-db-ingress[0]'] },
    },
  },
  {
    name: 'strict-api-to-dns-tcp', dials: {}, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-api-to-dns-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['data/allow-api-to-dns-ingress[0]'] },
    },
  },
  {
    name: 'strict-api-to-dns-udp', dials: {}, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'strict-prometheus-to-api-9090', dials: {}, query: { from: 'monitoring/prometheus', to: 'backend/api', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['monitoring/allow-prometheus-to-api-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-prometheus-to-api-ingress[0]'] },
    },
  },
  {
    name: 'strict-web-to-db', dials: {}, query: { from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'strict-db-to-attacker', dials: {}, query: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, selectedBy: ['data/default-deny-egress'], allowedBy: [] },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'crossns-web-to-db', dials: { 'isolation.crossNamespace': 'allowed' }, query: { from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['frontend/default-deny-egress', 'frontend/allow-web-to-api-egress', 'frontend/allow-cross-ns-egress'],
        allowedBy: ['frontend/allow-cross-ns-egress[0]'],
      },
      ingress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['data/default-deny-ingress', 'data/allow-api-to-db-ingress', 'data/allow-cross-ns-ingress'],
        allowedBy: ['data/allow-cross-ns-ingress[0]'],
      },
    },
  },
  {
    name: 'crossns-api-to-dns-udp', dials: { 'isolation.crossNamespace': 'allowed' }, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-cross-ns-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['data/allow-cross-ns-ingress[0]'] },
    },
  },
  {
    name: 'internet-in-attacker-to-web', dials: { 'internet.ingress': 'allowed' }, query: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['frontend/default-deny-ingress', 'frontend/allow-internet-ingress'],
        allowedBy: ['frontend/allow-internet-ingress[0]'],
      },
    },
  },
  {
    name: 'internet-in-attacker-to-worker', dials: { 'internet.ingress': 'allowed' }, query: { from: 'attacker', to: 'backend/worker', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-internet-ingress[0]'] },
    },
  },
  {
    name: 'internet-out-db-to-attacker', dials: { 'internet.egress': 'allowed' }, query: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['data/default-deny-egress', 'data/allow-internet-egress'],
        allowedBy: ['data/allow-internet-egress[0]'],
      },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'ports-any-web-to-api-9090', dials: { 'ports.mode': 'any' }, query: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['frontend/allow-web-to-api-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-web-to-api-ingress[0]'] },
    },
  },
  {
    name: 'protocols-udp-api-to-dns-udp', dials: { 'protocols.allowed': ['TCP', 'UDP'] }, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-api-to-dns-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['data/allow-api-to-dns-ingress[0]'] },
    },
  },
  {
    name: 'protocols-udp-only-api-to-dns-tcp', dials: { 'protocols.allowed': ['UDP'] }, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'protocols-udp-only-api-to-dns-udp', dials: { 'protocols.allowed': ['UDP'] }, query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: true, allowed: true, allowedBy: ['backend/allow-api-to-dns-egress[0]'] },
      ingress: { applicable: true, selected: true, allowed: true, allowedBy: ['data/allow-api-to-dns-ingress[0]'] },
    },
  },
  {
    name: 'hostnet-agent-to-db', dials: { 'hostNetwork.allowed': true }, query: { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: 'host-network',
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'hostnet-db-to-agent', dials: { 'hostNetwork.allowed': true }, query: { from: 'data/db', to: 'monitoring/agent', port: 9100, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: 'host-network',
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-in-none-attacker-to-web', dials: { 'baseline.ingress': 'none' }, query: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: true, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-in-partial-attacker-to-web', dials: { 'baseline.ingress': 'partial' }, query: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: true, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-in-partial-attacker-to-db', dials: { 'baseline.ingress': 'partial' }, query: { from: 'attacker', to: 'data/db', port: 5432, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'baseline-eg-partial-db-to-attacker', dials: { 'baseline.egress': 'partial' }, query: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-eg-partial-web-to-attacker', dials: { 'baseline.egress': 'partial' }, query: { from: 'frontend/web', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: false,
        selectedBy: ['frontend/default-deny-egress', 'frontend/allow-web-to-api-egress'], allowedBy: [],
      },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-eg-none-api-to-attacker', dials: { 'baseline.egress': 'none' }, query: { from: 'backend/api', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: false,
        selectedBy: ['backend/allow-api-to-db-egress', 'backend/allow-api-to-dns-egress'], allowedBy: [],
      },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'baseline-eg-none-db-to-attacker', dials: { 'baseline.egress': 'none' }, query: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: { applicable: true, selected: false, allowed: true, allowedBy: [] },
      ingress: { applicable: false, selected: false, allowed: true, allowedBy: [] },
    },
  },
  {
    name: 'ports-any-web-to-worker', dials: { 'ports.mode': 'any' }, query: { from: 'frontend/web', to: 'backend/worker', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: false, exempt: null,
      egress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
      ingress: { applicable: true, selected: true, allowed: false, allowedBy: [] },
    },
  },
  {
    name: 'crossns-same-ns-api-to-worker', dials: { 'isolation.crossNamespace': 'allowed' }, query: { from: 'backend/api', to: 'backend/worker', port: 9090, protocol: 'TCP' },
    expect: {
      reachable: true, exempt: null,
      egress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['backend/default-deny-egress', 'backend/allow-api-to-db-egress', 'backend/allow-api-to-dns-egress', 'backend/allow-cross-ns-egress'],
        allowedBy: ['backend/allow-cross-ns-egress[0]'],
      },
      ingress: {
        applicable: true, selected: true, allowed: true,
        selectedBy: ['backend/default-deny-ingress', 'backend/allow-cross-ns-ingress'],
        allowedBy: ['backend/allow-cross-ns-ingress[0]'],
      },
    },
  },
];

function checkVectors(refFn = refEval) {
  const problems = [];
  let checked = 0;
  for (const v of VECTORS) {
    const policy = validatePolicy(mkRaw(`vec-${v.name}`, v.dials));
    const got = evaluateReachability(topologyFor(policy), renderPolicies(policy), v.query);
    const exp = v.expect;
    const fails = [];
    if (got.reachable !== exp.reachable) fails.push(`reachable=${got.reachable}（期望 ${exp.reachable}）`);
    if (got.exempt !== exp.exempt) fails.push(`exempt=${JSON.stringify(got.exempt)}（期望 ${JSON.stringify(exp.exempt)}）`);
    for (const side of ['egress', 'ingress']) {
      const e = exp[side] ?? {};
      for (const k of ['applicable', 'selected', 'allowed']) {
        if (e[k] !== undefined && got[side][k] !== e[k]) fails.push(`${side}.${k}=${got[side][k]}（期望 ${e[k]}）`);
      }
      for (const k of ['selectedBy', 'allowedBy']) {
        if (e[k] !== undefined && !eq(got[side][k], e[k])) fails.push(`${side}.${k}=${JSON.stringify(got[side][k])}（期望 ${JSON.stringify(e[k])}）`);
      }
    }
    if (fails.length > 0) problems.push(`向量 ${v.name}：${fails.join('；')}`);
    let ref;
    try { ref = refFn(policy, v.query); } catch (e) { ref = { error: String(e?.message ?? e) }; }
    if (!eq(got, ref)) problems.push(`向量 ${v.name}：求值器结果与参考实现不一致`);
    checked += 1;
  }
  return { problems, checked };
}

// ════════════════════════════════════════════════════════════════════
// B. 求值网格：864 份策略 × 全部端点对 × 端口协议
// ════════════════════════════════════════════════════════════════════
const GRID_POLICIES = [];
{
  let i = 0;
  for (const bi of ['cluster', 'partial', 'none']) {
    for (const be of ['cluster', 'partial', 'none']) {
      for (const cn of ['denied', 'allowed']) {
        for (const ii of ['blocked', 'allowed']) {
          for (const ie of ['blocked', 'allowed']) {
            for (const pm of ['exact', 'any']) {
              for (const pr of [['TCP'], ['TCP', 'UDP'], ['UDP']]) {
                for (const hn of [false, true]) {
                  GRID_POLICIES.push(validatePolicy(mkRaw(`grid-${i}`, {
                    'baseline.ingress': bi, 'baseline.egress': be, 'isolation.crossNamespace': cn,
                    'internet.ingress': ii, 'internet.egress': ie, 'ports.mode': pm,
                    'protocols.allowed': pr, 'hostNetwork.allowed': hn,
                  })));
                  i += 1;
                }
              }
            }
          }
        }
      }
    }
  }
}

function gridQueries(policy) {
  const eps = [
    { ref: 'frontend/web', ports: [[8080, 'TCP']] },
    { ref: 'backend/api', ports: [[8080, 'TCP'], [9090, 'TCP']] },
    { ref: 'backend/worker', ports: [[9090, 'TCP']] },
    { ref: 'data/db', ports: [[5432, 'TCP']] },
    { ref: 'data/dns', ports: [[53, 'TCP'], [53, 'UDP']] },
    { ref: 'monitoring/prometheus', ports: [[9090, 'TCP']] },
    { ref: 'attacker', ports: [[443, 'TCP'], [53, 'UDP']] },
  ];
  if (refEff(policy, 'hostNetwork.allowed') === true) eps.push({ ref: 'monitoring/agent', ports: [[9100, 'TCP']] });
  const out = [];
  for (const src of eps) {
    for (const dst of eps) {
      if (src.ref === dst.ref) continue;
      for (const [port, protocol] of dst.ports) out.push({ from: src.ref, to: dst.ref, port, protocol });
    }
  }
  return out;
}

function checkEvaluator(evalFn = refEval) {
  const problems = [];
  let cells = 0;
  let queries = 0;
  for (const policy of GRID_POLICIES) {
    const topo = topologyFor(policy);
    const manifest = renderPolicies(policy);
    for (const q of gridQueries(policy)) {
      cells += 1;
      let got;
      let want;
      try { got = evaluateReachability(topo, manifest, q); } catch (e) { got = { error: String(e?.message ?? e) }; }
      try { want = evalFn(policy, q); } catch (e) { want = { error: String(e?.message ?? e) }; }
      if (!eq(got, want)) {
        problems.push(`策略 ${policy.name} 查询 ${q.from} → ${q.to}:${q.port}/${q.protocol}：求值器与参考实现不一致`);
        if (problems.length > 10) return { problems, cells, queries };
      }
    }
    queries = gridQueries(policy).length;
  }
  return { problems, cells, queries };
}

// ════════════════════════════════════════════════════════════════════
// C. 见证复核（夹具）
// ════════════════════════════════════════════════════════════════════
function checkWitnesses(opts = {}) {
  const problems = [];
  let witnessCount = 0;
  let obCount = 0;
  for (const f of VALID_FIXTURES) {
    const policy = loadFixture(f);
    const audit = auditPolicy(policy);
    const exp = refExpected(policy, opts);
    const gotCodes = audit.findings.map((x) => x.code);
    if (gotCodes.join(',') !== exp.codes.join(',')) {
      problems.push(`${f}：发现码集合 ${JSON.stringify(gotCodes)} ≠ 参考 ${JSON.stringify(exp.codes)}`);
    }
    if (gotCodes.includes('NP112')) problems.push(`${f}：出现两层矛盾 NP112`);
    if (audit.opaqueDials.join(',') !== exp.opaque.join(',')) problems.push(`${f}：opaqueDials 与参考不一致`);

    const obs = refObligations(policy);
    const gotObs = audit.proof.obligations.map((o) => `${o.id}:${o.status}`);
    if (gotObs.join(',') !== obs.map((o) => `${o.id}:${o.status}`).join(',')) {
      problems.push(`${f}：结构证明义务 ${gotObs.join(',')} ≠ 参考 ${obs.map((o) => `${o.id}:${o.status}`).join(',')}`);
    }
    if (audit.proof.status !== refProofStatus(obs)) problems.push(`${f}：结构证明 status=${audit.proof.status} ≠ 参考 ${refProofStatus(obs)}`);
    if (audit.verdict !== refVerdict(exp.codes)) problems.push(`${f}：结论 ${audit.verdict} ≠ 参考 ${refVerdict(exp.codes)}`);
    if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[audit.verdict]) problems.push(`${f}：退出码与结论不符`);
    obCount += 1;

    for (const w of exp.witnesses) {
      const fd = audit.findings.find((x) => x.code === w.code);
      if (!fd) { problems.push(`${f}：缺少发现 ${w.code}`); continue; }
      if (!fd.witness) { problems.push(`${f}/${w.code}：发现缺 witness`); continue; }
      const wi = fd.witness;
      const pairs = [
        ['kind', wi.kind, w.kind],
        ['rootDial', wi.rootDial, w.rootDial],
        ['necessity', wi.necessity, w.necessity],
        ['query', wi.query, REF_PROBES[w.code]],
        ['reachable', wi.reachable, w.result.reachable],
        ['exempt', wi.exempt, w.result.exempt],
        ['egress', wi.egress, w.result.egress],
        ['ingress', wi.ingress, w.result.ingress],
        ['renderedPolicies', wi.renderedPolicies, w.renderedPolicies],
        ['config', wi.config, w.config],
      ];
      for (const [k, a, b] of pairs) {
        if (!eq(a, b)) problems.push(`${f}/${w.code}：witness.${k}=${JSON.stringify(a)} ≠ 参考 ${JSON.stringify(b)}`);
      }
      if (fd.subject !== w.rootDial) problems.push(`${f}/${w.code}：发现 subject=${fd.subject} ≠ 根因 dial ${w.rootDial}`);
      witnessCount += 1;
    }
    // 与公开 API collectWitnesses / provePolicy 直接对账
    const direct = collectWitnesses(policy);
    if (JSON.stringify(direct) !== JSON.stringify(audit.witnesses)) problems.push(`${f}：collectWitnesses 与 auditPolicy.witnesses 不一致`);
    const pp = provePolicy(policy);
    if (pp.status !== audit.proof.status || JSON.stringify(pp.obligations) !== JSON.stringify(audit.proof.obligations)) {
      problems.push(`${f}：provePolicy 与 auditPolicy.proof 不一致`);
    }
    for (const x of audit.findings) {
      if (x.code === 'NP111' || x.code === 'NP112') {
        if ('witness' in x) problems.push(`${f}/${x.code}：元层发现不应带 witness`);
      } else if (!x.witness) {
        problems.push(`${f}/${x.code}：非元层发现缺少 witness`);
      }
    }
  }
  return { problems, witnessCount, obCount, fixtures: VALID_FIXTURES.length };
}

// ════════════════════════════════════════════════════════════════════
// D. 策略网格不变量
// ════════════════════════════════════════════════════════════════════
function invariantViolations(audit, policy) {
  const out = [];
  const codes = audit.findings.map((x) => x.code);
  const exp = refExpected(policy);
  if (codes.join(',') !== exp.codes.join(',')) out.push(`发现码集合不符：实际 ${JSON.stringify(codes)} 参考 ${JSON.stringify(exp.codes)}`);
  if (codes.includes('NP112')) out.push('出现了 NP112');
  const v = refVerdict(exp.codes);
  if (audit.verdict !== v) out.push(`结论 ${audit.verdict} ≠ 参考 ${v}`);
  if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[v]) out.push('退出码与结论不符');
  const obs = refObligations(policy);
  if (audit.proof.status !== refProofStatus(obs)) out.push(`证明 status=${audit.proof.status} 不符`);
  const gotObs = audit.proof.obligations.map((o) => `${o.id}:${o.status}`).join(',');
  if (gotObs !== obs.map((o) => `${o.id}:${o.status}`).join(',')) out.push('结构证明义务与参考不一致');
  for (const w of exp.witnesses) {
    const fd = audit.findings.find((x) => x.code === w.code);
    if (!fd || !fd.witness) { out.push(`${w.code} 缺见证`); continue; }
    if (fd.witness.necessity !== w.necessity || fd.witness.rootDial !== w.rootDial) out.push(`${w.code} 见证归因/根因不符`);
    if (fd.witness.renderedPolicies !== w.renderedPolicies) out.push(`${w.code} renderedPolicies 不符`);
    if (!eq(fd.witness.config, w.config)) out.push(`${w.code} config 不符`);
  }
  return out;
}
function checkInvariant(auditFn = (policy) => auditPolicy(policy)) {
  const problems = [];
  let checked = 0;
  for (const policy of GRID_POLICIES) {
    checked += 1;
    const audit = auditFn(policy);
    const bad = invariantViolations(audit, policy);
    if (bad.length > 0) {
      problems.push(`策略 ${policy.name} 违反不变量：${bad.join('；')}`);
      if (problems.length > 10) break;
    }
  }
  return { problems, checked };
}

// ════════════════════════════════════════════════════════════════════
// E. 受控实验：证明对账器真的会红（不是只会打印一致的机器）
// ════════════════════════════════════════════════════════════════════
function controlledExperiments() {
  const rows = [];
  const record = (name, fn) => {
    let n = 0;
    let msg = '';
    try {
      const r = fn();
      n = r.problems.length;
      msg = r.problems[0] ?? '';
    } catch (e) {
      n = 1;
      msg = String(e?.message ?? e);
    }
    rows.push({ name, caught: n > 0, n, msg });
  };
  record('参考求值器 reachable 取反 → 语义向量表报红', () => checkVectors((p, q) => {
    const r = refEval(p, q);
    return { ...r, reachable: !r.reachable };
  }));
  record('参考求值器 reachable 取反 → 求值网格报红', () => checkEvaluator((p, q) => {
    const r = refEval(p, q);
    return { ...r, reachable: !r.reachable };
  }));
  record('参考求值器抹掉 hostNetwork 豁免 → 求值网格报红', () => checkEvaluator((p, q) => {
    const r = refEval(p, q);
    return r.exempt === null ? r : { ...r, exempt: null };
  }));
  record('参考求值器漏掉 allowedBy → 语义向量表报红', () => checkVectors((p, q) => {
    const r = refEval(p, q);
    return { ...r, egress: { ...r.egress, allowedBy: [] } };
  }));
  record('复位函数原样返回（归因造假）→ 见证复核报红', () => checkWitnesses({ resetFn: (p) => p }));
  record('机制谓词恒假 → 见证复核报红', () => checkWitnesses({ mechanismOk: () => false }));
  record('参考求值器恒判不可达 → 见证复核报红', () => checkWitnesses({
    evalFn: (p, q) => {
      const r = refEval(p, q);
      return r.exempt === 'host-network' ? r : { ...r, reachable: false };
    },
  }));
  record('渲染策略条数恒 0 → 见证复核报红', () => checkWitnesses({ renderedCountFn: () => 0 }));
  record('审计结果塞入 NP112 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, { code: 'NP112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', subject: 'crosscheck', message: 'x' }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结论强改 sound → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    const bad = invariantViolations({ ...r, verdict: 'sound' }, target);
    return { problems: bad };
  });
  record('审计发现删一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0);
    const r = auditPolicy(target);
    const bad = invariantViolations({ ...r, findings: r.findings.slice(1) }, target);
    return { problems: bad };
  });
  return rows;
}

// ════════════════════════════════════════════════════════════════════
// 主流程
// ════════════════════════════════════════════════════════════════════
const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();
const ctrlProblems = ctrl.filter((c) => !c.caught).map((c) => `受控实验「${c.name}」未被对账器抓住（problems=${c.n}）`);
const ctrlSilent = ctrl.filter((c) => c.caught && !c.msg).map((c) => `受控实验「${c.name}」没有给出原因`);
const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrlProblems, ...ctrlSilent];
const ctrlOk = ctrl.filter((c) => c.caught).length;

if (problems.length === 0) {
  console.log(`语义向量 ${vec.checked}/${VECTORS.length} · 求值网格 ${GRID_POLICIES.length} 策略 × 全部端点对×端口协议 = ${grid.cells} 格逐字段一致 · 夹具 ${wit.fixtures} 份：结构证明义务 ${wit.obCount} 份独立重算一致、见证 ${wit.witnessCount} 条参考重放 + 机制谓词 + 受控归因全部成立 · 网格不变量 ${inv.checked} 份策略无 NP112 · 受控实验 ${ctrlOk}/${ctrl.length} 项全部报红`);
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 30)) console.log(`问题 ${p}`);
  if (problems.length > 30) console.log(`…… 另有 ${problems.length - 30} 条`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
