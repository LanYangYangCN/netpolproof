// L1：参考渲染器 —— 把「一份网络隔离策略声明」按 Kubernetes NetworkPolicy 语义落地成具体 manifest。
//
// 这是声明的**参考实现**：每个 dial 取值都对应确定的 NetworkPolicy 对象，不读文件、不看时钟、不连集群。
//   baseline.ingress=cluster   → 4 个命名空间各一条 default-deny-ingress（podSelector: {}，policyTypes: [Ingress]）
//   baseline.ingress=partial   → 只在 data / monitoring 两条（frontend / backend 漏了）
//   baseline.ingress=none      → 一条都没有
//   baseline.egress 同理（partial 时漏的是 data）
//   APP_PATHS 的 4 条应用路径 → 源侧一条 Egress 允许 + 目标侧一条 Ingress 允许（podSelector + namespaceSelector 双条件）
//     ports.mode=exact → ports: [{ port, protocol }] × protocols.allowed
//     ports.mode=any   → 省略 ports 字段（= 目标 Pod 全部端口与协议）
//   isolation.crossNamespace=allowed → 每个命名空间一条 allow-cross-ns-ingress / allow-cross-ns-egress（namespaceSelector: {}）
//   internet.ingress=allowed  → 每个命名空间一条 allow-internet-ingress（from ipBlock 0.0.0.0/0 except 10.244.0.0/16）
//   internet.egress=allowed   → 每个命名空间一条 allow-internet-egress（to 同一个 ipBlock）
//   hostNetwork.allowed=true  → 不改 manifest：hostNetwork Pod 不受 NetworkPolicy 约束（由 topologyFor 把它放进拓扑）
//
// 输出顺序固定（先基线、再应用路径、再跨命名空间、再互联网），保证报告与见证逐字节确定。
import { DEFAULTS, getDial } from './policy.mjs';
import { NAMESPACE_NAMES, APP_PATHS, CLUSTER_CIDR, INTERNET_CIDR, podSpec } from './topology.mjs';

const eff = (policy, name) => {
  const v = getDial(policy, name);
  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;
};

// 基线默认拒绝覆盖到的命名空间：cluster = 全部 4 个；partial = 漏掉一部分；none = 一个都没有。
export const DENY_COVERAGE = {
  ingress: {
    cluster: ['frontend', 'backend', 'data', 'monitoring'],
    partial: ['data', 'monitoring'],
    none: [],
  },
  egress: {
    cluster: ['frontend', 'backend', 'data', 'monitoring'],
    partial: ['frontend', 'backend', 'monitoring'],
    none: [],
  },
};

export function renderPolicies(policy) {
  const out = [];
  const ing = eff(policy, 'baseline.ingress');
  const egr = eff(policy, 'baseline.egress');
  const portsMode = eff(policy, 'ports.mode');
  const protocols = eff(policy, 'protocols.allowed');

  for (const ns of NAMESPACE_NAMES) {
    if (DENY_COVERAGE.ingress[ing].includes(ns)) {
      out.push({ name: 'default-deny-ingress', namespace: ns, podSelector: {}, policyTypes: ['Ingress'] });
    }
  }
  for (const ns of NAMESPACE_NAMES) {
    if (DENY_COVERAGE.egress[egr].includes(ns)) {
      out.push({ name: 'default-deny-egress', namespace: ns, podSelector: {}, policyTypes: ['Egress'] });
    }
  }

  for (const path of APP_PATHS) {
    const src = podSpec(path.from);
    const dst = podSpec(path.to);
    const ports = portsMode === 'any' ? null : protocols.map((p) => ({ port: path.port, protocol: p }));
    const egressRule = {
      to: [{ podSelector: { matchLabels: { ...dst.labels } }, namespaceSelector: { matchLabels: { tier: dst.namespace } } }],
      ...(ports ? { ports } : {}),
    };
    const ingressRule = {
      from: [{ podSelector: { matchLabels: { ...src.labels } }, namespaceSelector: { matchLabels: { tier: src.namespace } } }],
      ...(ports ? { ports } : {}),
    };
    out.push({
      name: `allow-${path.name}-egress`, namespace: src.namespace,
      podSelector: { matchLabels: { ...src.labels } }, policyTypes: ['Egress'], egress: [egressRule],
    });
    out.push({
      name: `allow-${path.name}-ingress`, namespace: dst.namespace,
      podSelector: { matchLabels: { ...dst.labels } }, policyTypes: ['Ingress'], ingress: [ingressRule],
    });
  }

  if (eff(policy, 'isolation.crossNamespace') === 'allowed') {
    for (const ns of NAMESPACE_NAMES) {
      out.push({
        name: 'allow-cross-ns-ingress', namespace: ns, podSelector: {}, policyTypes: ['Ingress'],
        ingress: [{ from: [{ namespaceSelector: {} }] }],
      });
    }
    for (const ns of NAMESPACE_NAMES) {
      out.push({
        name: 'allow-cross-ns-egress', namespace: ns, podSelector: {}, policyTypes: ['Egress'],
        egress: [{ to: [{ namespaceSelector: {} }] }],
      });
    }
  }

  const internetBlock = { cidr: INTERNET_CIDR, except: [CLUSTER_CIDR] };
  if (eff(policy, 'internet.ingress') === 'allowed') {
    for (const ns of NAMESPACE_NAMES) {
      out.push({
        name: 'allow-internet-ingress', namespace: ns, podSelector: {}, policyTypes: ['Ingress'],
        ingress: [{ from: [{ ipBlock: { ...internetBlock, except: [...internetBlock.except] } }] }],
      });
    }
  }
  if (eff(policy, 'internet.egress') === 'allowed') {
    for (const ns of NAMESPACE_NAMES) {
      out.push({
        name: 'allow-internet-egress', namespace: ns, podSelector: {}, policyTypes: ['Egress'],
        egress: [{ to: [{ ipBlock: { ...internetBlock, except: [...internetBlock.except] } }] }],
      });
    }
  }

  return out;
}
