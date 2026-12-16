// L1：规范拓扑与参考渲染器 —— 固定 4 命名空间 / 6 Pod / 1 hostNetwork Pod / 1 公网端点，策略声明 → manifest。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CLUSTER_CIDR, INTERNET_CIDR, NODE_IP, ATTACKER_IP, NAMESPACE_NAMES, NAMESPACES, BASE_PODS, HOST_NETWORK_POD, EXTERNALS,
  APP_PATHS, podSpec, topologyFor, validateTopology, resolveEndpoint, namespaceLabels,
} from '../src/topology.mjs';
import { DENY_COVERAGE, renderPolicies } from '../src/render.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { ManifestError, ScenarioError } from '../src/errors.mjs';

const pol = (over = {}) => validatePolicy({ schema: 'netpolproof.policy.v1', name: 'test', ...over });
const names = (list) => list.map((p) => `${p.namespace}/${p.name}`);

test('topology：常量（CIDR / IP / 命名空间 / Pod / 外部端点）固定', () => {
  assert.equal(CLUSTER_CIDR, '10.244.0.0/16');
  assert.equal(INTERNET_CIDR, '0.0.0.0/0');
  assert.equal(NODE_IP, '10.0.0.5');
  assert.equal(ATTACKER_IP, '203.0.113.10');
  assert.deepEqual(NAMESPACE_NAMES, ['frontend', 'backend', 'data', 'monitoring']);
  assert.deepEqual(NAMESPACES.map((n) => n.name), NAMESPACE_NAMES);
  assert.deepEqual(NAMESPACES.map((n) => n.labels.tier), NAMESPACE_NAMES);
  assert.deepEqual(EXTERNALS.map((e) => e.ref), ['attacker']);
  assert.equal(EXTERNALS[0].ip, ATTACKER_IP);
  assert.equal(HOST_NETWORK_POD.ref, 'monitoring/agent');
  assert.equal(HOST_NETWORK_POD.hostNetwork, true);
  assert.equal(HOST_NETWORK_POD.ip, NODE_IP);
  assert.deepEqual(HOST_NETWORK_POD.ports, [{ port: 9100, protocol: 'TCP' }]);
});

test('topology：BASE_PODS 的端点、端口与 IP 唯一', () => {
  assert.deepEqual(BASE_PODS.map((p) => p.ref), [
    'frontend/web', 'backend/api', 'backend/worker', 'data/db', 'data/dns', 'monitoring/prometheus',
  ]);
  assert.equal(new Set(BASE_PODS.map((p) => p.ref)).size, 6);
  assert.equal(new Set(BASE_PODS.map((p) => p.ip)).size, 6);
  for (const p of BASE_PODS) {
    assert.equal(p.hostNetwork, false, p.ref);
    assert.equal(p.ports.length > 0, true, p.ref);
    for (const port of p.ports) assert.equal(['TCP', 'UDP'].includes(port.protocol), true, `${p.ref} 端口协议`);
    assert.equal(p.ref, `${p.namespace}/${p.name}`);
  }
  const api = BASE_PODS.find((p) => p.ref === 'backend/api');
  assert.deepEqual(api.ports, [{ port: 8080, protocol: 'TCP' }, { port: 9090, protocol: 'TCP' }]);
  const dns = BASE_PODS.find((p) => p.ref === 'data/dns');
  assert.deepEqual(dns.ports, [{ port: 53, protocol: 'TCP' }, { port: 53, protocol: 'UDP' }]);
  assert.deepEqual(APP_PATHS.map((p) => p.name), ['web-to-api', 'api-to-db', 'api-to-dns', 'prometheus-to-api']);
  assert.equal(APP_PATHS.every((p) => p.protocol === 'TCP'), true);
});

test('topology：podSpec 按引用取规格，未知引用返回 null', () => {
  assert.equal(podSpec('frontend/web'), BASE_PODS[0]);
  assert.equal(podSpec('monitoring/agent'), HOST_NETWORK_POD);
  assert.equal(podSpec('data/db'), BASE_PODS.find((p) => p.ref === 'data/db'));
  assert.equal(podSpec('nope/nope'), null);
  assert.equal(podSpec('attacker'), null);
  assert.equal(podSpec(undefined), null);
});

test('topology：topologyFor 随 hostNetwork.allowed 增减 hostNetwork Pod（opaque 按默认）', () => {
  const strict = topologyFor(pol());
  assert.equal(strict.pods.length, 6);
  assert.equal(strict.pods.some((p) => p.ref === 'monitoring/agent'), false);
  assert.equal(strict.namespaces.length, 4);
  assert.equal(strict.externals.length, 1);
  const loose = topologyFor(pol({ hostNetwork: { allowed: true } }));
  assert.equal(loose.pods.length, 7);
  const agent = loose.pods.find((p) => p.ref === 'monitoring/agent');
  assert.equal(agent.hostNetwork, true);
  assert.equal(agent.ip, NODE_IP);
  const opaque = topologyFor(pol({ hostNetwork: { allowed: 'opaque' } }));
  assert.equal(opaque.pods.length, 6);
  assert.equal(topologyFor({}).pods.length, 6);
});

test('topology：topologyFor 返回深拷贝（改结果不影响常量）', () => {
  const t1 = topologyFor(pol({ hostNetwork: { allowed: true } }));
  const web = t1.pods.find((p) => p.ref === 'frontend/web');
  web.labels.app = 'hacked';
  web.ports.push({ port: 1, protocol: 'TCP' });
  t1.namespaces[0].labels.tier = 'hacked';
  t1.externals[0].ip = '0.0.0.0';
  assert.equal(BASE_PODS[0].labels.app, 'web');
  assert.equal(BASE_PODS[0].ports.length, 1);
  assert.equal(NAMESPACES[0].labels.tier, 'frontend');
  assert.equal(EXTERNALS[0].ip, ATTACKER_IP);
  const t2 = topologyFor(pol({ hostNetwork: { allowed: true } }));
  assert.equal(t2.pods.find((p) => p.ref === 'frontend/web').labels.app, 'web');
  assert.equal(t2.externals[0].ip, ATTACKER_IP);
});

test('topology：validateTopology 拒绝缺字段 / 重复端点 / 非对象', () => {
  const good = topologyFor(pol());
  assert.equal(validateTopology(good), good);
  assert.throws(() => validateTopology(null), ManifestError);
  assert.throws(() => validateTopology(null), /topology 必须是/);
  assert.throws(() => validateTopology([]), ManifestError);
  assert.throws(() => validateTopology({ namespaces: [], pods: [] }), /必须带 namespaces \/ pods \/ externals 三个数组/);
  assert.throws(() => validateTopology({ namespaces: [{}], pods: [], externals: [] }), /namespaces 的元素必须带非空 name/);
  assert.throws(() => validateTopology({ namespaces: [], pods: [{ ref: 'a/b' }], externals: [] }), /pods 的元素必须带 ref \/ namespace \/ ip \/ ports/);
  const dupPod = { namespaces: [], pods: [{ ref: 'a/b', namespace: 'a', ip: '1.1.1.1', ports: [] }, { ref: 'a/b', namespace: 'a', ip: '1.1.1.2', ports: [] }], externals: [] };
  assert.throws(() => validateTopology(dupPod), /topology\.pods 里 a\/b 出现了两次/);
  assert.throws(() => validateTopology({ namespaces: [], pods: [], externals: [{ ref: 'x' }] }), /externals 的元素必须带 ref \/ ip/);
  const dupExt = { namespaces: [], pods: [{ ref: 'x', namespace: 'a', ip: '1.1.1.1', ports: [] }], externals: [{ ref: 'x', ip: '2.2.2.2' }] };
  assert.throws(() => validateTopology(dupExt), /端点 x 出现了两次/);
});

test('topology：resolveEndpoint 解析 Pod 与外部端点，未知引用抛 ScenarioError', () => {
  const t = topologyFor(pol());
  const web = resolveEndpoint(t, 'frontend/web');
  assert.equal(web.kind, 'pod');
  assert.equal(web.ref, 'frontend/web');
  assert.equal(web.ip, '10.244.1.10');
  assert.equal(web.namespace, 'frontend');
  const att = resolveEndpoint(t, 'attacker');
  assert.equal(att.kind, 'external');
  assert.equal(att.ip, ATTACKER_IP);
  assert.throws(() => resolveEndpoint(t, 'monitoring/agent'), ScenarioError);
  assert.throws(() => resolveEndpoint(t, 'monitoring/agent'), /拓扑里没有端点 "monitoring\/agent"/);
  assert.throws(() => resolveEndpoint(t, 'nope'), /可用：frontend\/web, backend\/api/);
  const loose = topologyFor(pol({ hostNetwork: { allowed: true } }));
  assert.equal(resolveEndpoint(loose, 'monitoring/agent').hostNetwork, true);
});

test('topology：namespaceLabels 取命名空间标签，未知命名空间为空对象', () => {
  const t = topologyFor(pol());
  assert.deepEqual(namespaceLabels(t, 'frontend'), { tier: 'frontend' });
  assert.deepEqual(namespaceLabels(t, 'data'), { tier: 'data' });
  assert.deepEqual(namespaceLabels(t, 'nope'), {});
  const noLabels = { namespaces: [{ name: 'x' }], pods: [], externals: [] };
  assert.deepEqual(namespaceLabels(noLabels, 'x'), {});
});

test('render：DENY_COVERAGE 覆盖表（cluster 全 4、partial 漏 frontend/backend 与 data、none 空）', () => {
  assert.deepEqual(DENY_COVERAGE.ingress.cluster, ['frontend', 'backend', 'data', 'monitoring']);
  assert.deepEqual(DENY_COVERAGE.ingress.partial, ['data', 'monitoring']);
  assert.deepEqual(DENY_COVERAGE.ingress.none, []);
  assert.deepEqual(DENY_COVERAGE.egress.cluster, ['frontend', 'backend', 'data', 'monitoring']);
  assert.deepEqual(DENY_COVERAGE.egress.partial, ['frontend', 'backend', 'monitoring']);
  assert.deepEqual(DENY_COVERAGE.egress.none, []);
  assert.equal(DENY_COVERAGE.egress.partial.includes('data'), false);
});

test('render：默认严格策略渲染 —— 8 条 default-deny + 8 条路径规则（4 路径 × 进出）', () => {
  const list = renderPolicies(pol());
  assert.equal(list.length, 16);
  assert.deepEqual(names(list), [
    'frontend/default-deny-ingress', 'backend/default-deny-ingress', 'data/default-deny-ingress', 'monitoring/default-deny-ingress',
    'frontend/default-deny-egress', 'backend/default-deny-egress', 'data/default-deny-egress', 'monitoring/default-deny-egress',
    'frontend/allow-web-to-api-egress', 'backend/allow-web-to-api-ingress',
    'backend/allow-api-to-db-egress', 'data/allow-api-to-db-ingress',
    'backend/allow-api-to-dns-egress', 'data/allow-api-to-dns-ingress',
    'monitoring/allow-prometheus-to-api-egress', 'backend/allow-prometheus-to-api-ingress',
  ]);
  for (const p of list.slice(0, 4)) {
    assert.deepEqual(p.podSelector, {});
    assert.deepEqual(p.policyTypes, ['Ingress']);
    assert.equal('ingress' in p, false);
  }
  for (const p of list.slice(4, 8)) {
    assert.deepEqual(p.podSelector, {});
    assert.deepEqual(p.policyTypes, ['Egress']);
    assert.equal('egress' in p, false);
  }
  const egress = list.find((p) => p.namespace === 'frontend' && p.name === 'allow-web-to-api-egress');
  assert.deepEqual(egress.podSelector, { matchLabels: { app: 'web', tier: 'frontend' } });
  assert.deepEqual(egress.policyTypes, ['Egress']);
  assert.deepEqual(egress.egress, [{
    to: [{ podSelector: { matchLabels: { app: 'api', tier: 'backend' } }, namespaceSelector: { matchLabels: { tier: 'backend' } } }],
    ports: [{ port: 8080, protocol: 'TCP' }],
  }]);
  const ingress = list.find((p) => p.namespace === 'backend' && p.name === 'allow-web-to-api-ingress');
  assert.deepEqual(ingress.podSelector, { matchLabels: { app: 'api', tier: 'backend' } });
  assert.deepEqual(ingress.ingress, [{
    from: [{ podSelector: { matchLabels: { app: 'web', tier: 'frontend' } }, namespaceSelector: { matchLabels: { tier: 'frontend' } } }],
    ports: [{ port: 8080, protocol: 'TCP' }],
  }]);
});

test('render：ports.mode=exact 的端口条目按 protocols.allowed 展开；any 省略 ports', () => {
  const udp = renderPolicies(pol({ protocols: { allowed: ['TCP', 'UDP'] } }));
  const dns = udp.find((p) => p.namespace === 'backend' && p.name === 'allow-api-to-dns-egress');
  assert.deepEqual(dns.egress[0].ports, [{ port: 53, protocol: 'TCP' }, { port: 53, protocol: 'UDP' }]);
  const onlyUdp = renderPolicies(pol({ protocols: { allowed: ['UDP'] } }));
  const dns2 = onlyUdp.find((p) => p.namespace === 'backend' && p.name === 'allow-api-to-dns-egress');
  assert.deepEqual(dns2.egress[0].ports, [{ port: 53, protocol: 'UDP' }]);
  const any = renderPolicies(pol({ ports: { mode: 'any' } }));
  assert.equal(any.length, 16);
  for (const p of any) {
    const rule = p.egress?.[0] ?? p.ingress?.[0];
    if (rule) assert.equal('ports' in rule, false, `${p.namespace}/${p.name} 不应带 ports`);
  }
  const both = renderPolicies(pol({ ports: { mode: 'any' }, protocols: { allowed: ['TCP', 'UDP'] } }));
  const web = both.find((p) => p.namespace === 'frontend' && p.name === 'allow-web-to-api-egress');
  assert.equal('ports' in web.egress[0], false);
});

test('render：crossNamespace=allowed 渲染 allow-cross-ns-ingress/egress（namespaceSelector: {}）', () => {
  const list = renderPolicies(pol({ isolation: { crossNamespace: 'allowed' } }));
  assert.equal(list.length, 24);
  const cross = list.slice(16);
  assert.deepEqual(names(cross), [
    'frontend/allow-cross-ns-ingress', 'backend/allow-cross-ns-ingress', 'data/allow-cross-ns-ingress', 'monitoring/allow-cross-ns-ingress',
    'frontend/allow-cross-ns-egress', 'backend/allow-cross-ns-egress', 'data/allow-cross-ns-egress', 'monitoring/allow-cross-ns-egress',
  ]);
  for (const p of cross.slice(0, 4)) {
    assert.deepEqual(p.podSelector, {});
    assert.deepEqual(p.policyTypes, ['Ingress']);
    assert.deepEqual(p.ingress, [{ from: [{ namespaceSelector: {} }] }]);
  }
  for (const p of cross.slice(4)) {
    assert.deepEqual(p.podSelector, {});
    assert.deepEqual(p.policyTypes, ['Egress']);
    assert.deepEqual(p.egress, [{ to: [{ namespaceSelector: {} }] }]);
  }
});

test('render：internet.ingress/egress=allowed 渲染 ipBlock 0.0.0.0/0 except 10.244.0.0/16', () => {
  const ing = renderPolicies(pol({ internet: { ingress: 'allowed' } }));
  assert.equal(ing.length, 20);
  const block = ing.slice(16);
  assert.deepEqual(names(block), [
    'frontend/allow-internet-ingress', 'backend/allow-internet-ingress', 'data/allow-internet-ingress', 'monitoring/allow-internet-ingress',
  ]);
  for (const p of block) {
    assert.deepEqual(p.podSelector, {});
    assert.deepEqual(p.policyTypes, ['Ingress']);
    assert.deepEqual(p.ingress, [{ from: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] } }] }]);
  }
  const egr = renderPolicies(pol({ internet: { egress: 'allowed' } }));
  assert.equal(egr.length, 20);
  for (const p of egr.slice(16)) {
    assert.deepEqual(p.policyTypes, ['Egress']);
    assert.deepEqual(p.egress, [{ to: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] } }] }]);
  }
  // 返回的 ipBlock 是拷贝：改一条不影响另一条
  const b = renderPolicies(pol({ internet: { ingress: 'allowed', egress: 'allowed' } }));
  assert.equal(b.length, 24);
  b.slice(16, 20)[0].ingress[0].from[0].ipBlock.except.push('10.0.0.0/8');
  assert.deepEqual(b.slice(20)[0].egress[0].to[0].ipBlock.except, ['10.244.0.0/16']);
  assert.deepEqual(b.slice(17, 18)[0].ingress[0].from[0].ipBlock.except, ['10.244.0.0/16']);
});

test('render：输出顺序固定（基线 → 路径 → 跨命名空间 → 互联网），且不修改策略', () => {
  const p = pol({ baseline: { ingress: 'partial', egress: 'none' }, isolation: { crossNamespace: 'allowed' }, internet: { ingress: 'allowed' } });
  const snap = JSON.stringify(p);
  const list = renderPolicies(p);
  assert.equal(JSON.stringify(p), snap);
  // partial ingress = 2 条；none egress = 0；路径 8；cross-ns 8；internet ingress 4 → 22
  assert.equal(list.length, 22);
  assert.deepEqual(names(list.slice(0, 2)), ['data/default-deny-ingress', 'monitoring/default-deny-ingress']);
  assert.equal(list[2].name, 'allow-web-to-api-egress');
  assert.equal(list[10].name, 'allow-cross-ns-ingress');
  assert.equal(list[18].name, 'allow-internet-ingress');
  assert.equal(renderPolicies(p).length, list.length);
  assert.deepEqual(renderPolicies(p), list);
  // opaque dial 按默认值渲染
  const opaque = renderPolicies(pol({ baseline: { ingress: 'opaque', egress: 'opaque' }, isolation: { crossNamespace: 'opaque' }, internet: { ingress: 'opaque', egress: 'opaque' }, ports: { mode: 'opaque' }, protocols: { allowed: 'opaque' }, hostNetwork: { allowed: 'opaque' } }));
  assert.deepEqual(opaque, renderPolicies(pol()));
});
