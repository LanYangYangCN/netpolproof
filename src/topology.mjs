// L1：规范拓扑 —— 本工具审的是一份「集群网络隔离策略声明」，它在**一份固定的规范拓扑**上被求值：
// 4 个命名空间、6 个普通 Pod、1 个 hostNetwork Pod（仅在声明放行 hostNetwork 时出现）、1 个公网端点。
// 规范拓扑是模型的一部分（不是用户输入）：每条见证都落在同一张图上，才能互相比较、逐格枚举。
//
//   frontend    web(8080/TCP)
//   backend     api(8080/TCP, 9090/TCP)   worker(9090/TCP)
//   data        db(5432/TCP)              dns(53/TCP, 53/UDP)
//   monitoring  prometheus(9090/TCP)      agent(9100/TCP, hostNetwork, 节点 IP 10.0.0.5)
//   external    attacker(203.0.113.10)
//
// 声明的合法应用路径（APP_PATHS）永远被渲染成允许规则；其余流量都由隔离 dial 决定。
import { ManifestError, ScenarioError } from './errors.mjs';
import { getDial, DEFAULTS } from './policy.mjs';

export const CLUSTER_CIDR = '10.244.0.0/16';
export const INTERNET_CIDR = '0.0.0.0/0';
export const NODE_IP = '10.0.0.5';
export const ATTACKER_IP = '203.0.113.10';

export const NAMESPACE_NAMES = ['frontend', 'backend', 'data', 'monitoring'];

export const NAMESPACES = [
  { name: 'frontend', labels: { tier: 'frontend' } },
  { name: 'backend', labels: { tier: 'backend' } },
  { name: 'data', labels: { tier: 'data' } },
  { name: 'monitoring', labels: { tier: 'monitoring' } },
];

export const BASE_PODS = [
  { ref: 'frontend/web', name: 'web', namespace: 'frontend', labels: { app: 'web', tier: 'frontend' }, ip: '10.244.1.10', hostNetwork: false, ports: [{ port: 8080, protocol: 'TCP' }] },
  { ref: 'backend/api', name: 'api', namespace: 'backend', labels: { app: 'api', tier: 'backend' }, ip: '10.244.2.10', hostNetwork: false, ports: [{ port: 8080, protocol: 'TCP' }, { port: 9090, protocol: 'TCP' }] },
  { ref: 'backend/worker', name: 'worker', namespace: 'backend', labels: { app: 'worker', tier: 'backend' }, ip: '10.244.2.11', hostNetwork: false, ports: [{ port: 9090, protocol: 'TCP' }] },
  { ref: 'data/db', name: 'db', namespace: 'data', labels: { app: 'db', tier: 'data' }, ip: '10.244.3.10', hostNetwork: false, ports: [{ port: 5432, protocol: 'TCP' }] },
  { ref: 'data/dns', name: 'dns', namespace: 'data', labels: { app: 'dns', tier: 'data' }, ip: '10.244.3.11', hostNetwork: false, ports: [{ port: 53, protocol: 'TCP' }, { port: 53, protocol: 'UDP' }] },
  { ref: 'monitoring/prometheus', name: 'prometheus', namespace: 'monitoring', labels: { app: 'prometheus', tier: 'monitoring' }, ip: '10.244.4.10', hostNetwork: false, ports: [{ port: 9090, protocol: 'TCP' }] },
];

export const HOST_NETWORK_POD = {
  ref: 'monitoring/agent', name: 'agent', namespace: 'monitoring', labels: { app: 'agent', tier: 'monitoring' },
  ip: NODE_IP, hostNetwork: true, ports: [{ port: 9100, protocol: 'TCP' }],
};

export const EXTERNALS = [
  { ref: 'attacker', ip: ATTACKER_IP, note: '公网地址（集群外）' },
];

// 声明的合法应用路径（永远渲染成允许规则）。
export const APP_PATHS = [
  { name: 'web-to-api', from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' },
  { name: 'api-to-db', from: 'backend/api', to: 'data/db', port: 5432, protocol: 'TCP' },
  { name: 'api-to-dns', from: 'backend/api', to: 'data/dns', port: 53, protocol: 'TCP' },
  { name: 'prometheus-to-api', from: 'monitoring/prometheus', to: 'backend/api', port: 9090, protocol: 'TCP' },
];

function clonePod(p) {
  return { ...p, labels: { ...p.labels }, ports: p.ports.map((x) => ({ ...x })) };
}

// 规范拓扑里某个 Pod 的规格（按引用取；不在规范拓扑里返回 null）。
export function podSpec(ref) {
  if (ref === HOST_NETWORK_POD.ref) return HOST_NETWORK_POD;
  return BASE_PODS.find((p) => p.ref === ref) ?? null;
}

// 策略声明 → 该声明下的规范拓扑：只有声明放行 hostNetwork 时，hostNetwork Pod 才存在。
export function topologyFor(policy) {
  const v = getDial(policy, 'hostNetwork.allowed');
  const hostNetworkAllowed = (v === undefined || v === 'opaque' ? DEFAULTS['hostNetwork.allowed'] : v) === true;
  const pods = hostNetworkAllowed ? [...BASE_PODS, HOST_NETWORK_POD] : [...BASE_PODS];
  return {
    namespaces: NAMESPACES.map((n) => ({ name: n.name, labels: { ...n.labels } })),
    pods: pods.map(clonePod),
    externals: EXTERNALS.map((e) => ({ ...e })),
  };
}

export function validateTopology(topology) {
  if (topology === null || typeof topology !== 'object' || Array.isArray(topology)) {
    throw new ManifestError('topology 必须是 { namespaces, pods, externals } 对象');
  }
  if (!Array.isArray(topology.namespaces) || !Array.isArray(topology.pods) || !Array.isArray(topology.externals)) {
    throw new ManifestError('topology 必须带 namespaces / pods / externals 三个数组');
  }
  const seen = new Set();
  for (const ns of topology.namespaces) {
    if (ns === null || typeof ns !== 'object' || typeof ns.name !== 'string' || ns.name.length === 0) {
      throw new ManifestError('topology.namespaces 的元素必须带非空 name');
    }
  }
  for (const pod of topology.pods) {
    if (pod === null || typeof pod !== 'object' || typeof pod.ref !== 'string' || typeof pod.namespace !== 'string'
      || typeof pod.ip !== 'string' || !Array.isArray(pod.ports)) {
      throw new ManifestError('topology.pods 的元素必须带 ref / namespace / ip / ports');
    }
    if (seen.has(pod.ref)) throw new ManifestError(`topology.pods 里 ${pod.ref} 出现了两次`);
    seen.add(pod.ref);
  }
  for (const ext of topology.externals) {
    if (ext === null || typeof ext !== 'object' || typeof ext.ref !== 'string' || typeof ext.ip !== 'string') {
      throw new ManifestError('topology.externals 的元素必须带 ref / ip');
    }
    if (seen.has(ext.ref)) throw new ManifestError(`topology 里端点 ${ext.ref} 出现了两次`);
    seen.add(ext.ref);
  }
  return topology;
}

// 按引用解析端点：Pod 或外部端点；找不到一律 ScenarioError（绝不静默当成「不存在所以不可达」）。
export function resolveEndpoint(topology, ref) {
  validateTopology(topology);
  const pod = topology.pods.find((p) => p.ref === ref);
  if (pod) return { kind: 'pod', ...pod };
  const ext = topology.externals.find((e) => e.ref === ref);
  if (ext) return { kind: 'external', ...ext };
  const known = [...topology.pods.map((p) => p.ref), ...topology.externals.map((e) => e.ref)];
  throw new ScenarioError(`拓扑里没有端点 ${JSON.stringify(ref)}（可用：${known.join(', ')}）`);
}

export function namespaceLabels(topology, name) {
  const ns = topology.namespaces.find((n) => n.name === name);
  return ns ? (ns.labels ?? {}) : {};
}
