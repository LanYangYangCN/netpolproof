// L1：确定性求值器 —— 流可达性（出向 ∧ 入向）、默认放行 / 默认拒绝、hostNetwork 豁免、输入校验。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeQuery, validatePolicies, peerMatches, evaluateDirection, evaluateReachability,
} from '../src/engine.mjs';
import { topologyFor, resolveEndpoint } from '../src/topology.mjs';
import { renderPolicies } from '../src/render.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { ManifestError, ScenarioError } from '../src/errors.mjs';

const pol = (over = {}) => validatePolicy({ schema: 'netpolproof.policy.v1', name: 'test', ...over });
const strict = pol();
const evalStrict = (query, policy = strict) => evaluateReachability(topologyFor(policy), renderPolicies(policy), query);

test('engine：normalizeQuery 校验并缺省 protocol=TCP', () => {
  const q = normalizeQuery({ from: 'frontend/web', to: 'backend/api', port: 8080 });
  assert.deepEqual(q, { from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' });
  assert.deepEqual(Object.keys(q), ['from', 'to', 'port', 'protocol']);
  assert.equal(normalizeQuery({ from: 'a/b', to: 'c/d', port: 53, protocol: 'UDP' }).protocol, 'UDP');
  assert.equal(normalizeQuery({ from: 'a/b', to: 'c/d', port: 53, protocol: 'SCTP' }).protocol, 'SCTP');
  assert.throws(() => normalizeQuery(null), ScenarioError);
  assert.throws(() => normalizeQuery([]), /查询必须是/);
  assert.throws(() => normalizeQuery({ to: 'c/d', port: 80 }), /query\.from 必须是非空字符串/);
  assert.throws(() => normalizeQuery({ from: 'a/b', port: 80 }), /query\.to 必须是非空字符串/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'a/b', port: 80 }), /不能是同一个端点/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: 0 }), /query\.port 必须是 1–65535 的整数/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: 65536 }), /query\.port/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: 80.5 }), /query\.port/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: '80' }), /query\.port/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: 80, protocol: 'ICMP' }), /query\.protocol 必须是 TCP \/ UDP \/ SCTP/);
  assert.throws(() => normalizeQuery({ from: 'a/b', to: 'c/d', port: 80, protocol: 'tcp' }), /query\.protocol/);
});

test('engine：validatePolicies 拒绝非法策略形状（ManifestError）', () => {
  assert.throws(() => validatePolicies('x'), ManifestError);
  assert.throws(() => validatePolicies('x'), /policies 必须是 NetworkPolicy 数组/);
  assert.throws(() => validatePolicies([null]), /policies\[0\] 必须是对象/);
  assert.throws(() => validatePolicies([{ namespace: 'a' }]), /policies\[0\]\.name 必须是非空字符串/);
  assert.throws(() => validatePolicies([{ name: 'p' }]), /policies\[0\]\.namespace 必须是非空字符串/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: 'x' }]), /podSelector 必须是选择器对象/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: { matchLabels: [] } }]), /matchLabels 必须是对象/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: { matchLabels: { app: 1 } } }]), /matchLabels\.app 必须是字符串/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: { matchExpressions: {} } }]), /matchExpressions 必须是数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: { matchExpressions: [{ key: 'app' }] } }]), /matchExpressions 的元素必须带 key 与 operator/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', podSelector: { matchExpressions: [{ key: 'app', operator: 'In', values: [1] }] } }]), /matchExpressions 的 values 必须是字符串数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', policyTypes: 'Ingress' }]), /policyTypes 必须是 Ingress \/ Egress 的数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', policyTypes: ['Both'] }]), /policyTypes 必须是 Ingress \/ Egress 的数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: {} }]), /\.ingress 必须是数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', egress: ['x'] }]), /egress\[0\] 必须是对象/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [], extra: 1 }] }]), /ingress\[0\] 里不认识的字段：extra/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: 'x' }] }]), /ingress\[0\]\.from 必须是数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: ['x'] }] }]), /ingress\[0\]\.from\[0\] 必须是对象/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [{ port: 80 }] }] }]), /不认识的字段：port/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [{ ipBlock: { cidr: '0.0.0.0/0' }, podSelector: {} }] }] }]), /ipBlock 不能与选择器同时出现/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [{ ipBlock: { cidr: 'bad' } }] }] }]), /ipBlock 必须带合法 cidr/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['bad'] } }] }] }]), /ipBlock\.except 必须是合法 CIDR 字符串数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ from: [{ ipBlock: { cidr: '0.0.0.0/0', except: 'x' } }] }] }]), /ipBlock\.except 必须是合法 CIDR 字符串数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ ports: {} }] }]), /ports 必须是数组/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ ports: ['x'] }] }]), /ports\[0\] 必须是对象/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ ports: [{ endPort: 90 }] }] }]), /ports\[0\] 里不认识的字段：endPort/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ ports: [{ port: 0 }] }] }]), /ports\[0\]\.port 必须是 1–65535 的整数/);
  assert.throws(() => validatePolicies([{ name: 'p', namespace: 'a', ingress: [{ ports: [{ port: 80, protocol: 'ICMP' }] }] }]), /ports\[0\]\.protocol 必须是 TCP \/ UDP \/ SCTP/);
});

test('engine：validatePolicies 接受空清单与合法清单，返回原数组', () => {
  const empty = [];
  assert.equal(validatePolicies(empty), empty);
  const manifest = renderPolicies(strict);
  assert.equal(validatePolicies(manifest), manifest);
  const minimal = [{ name: 'p', namespace: 'a' }];
  assert.equal(validatePolicies(minimal), minimal);
  assert.doesNotThrow(() => validatePolicies([{
    name: 'p', namespace: 'a', podSelector: { matchLabels: { app: 'web' } }, policyTypes: ['Ingress', 'Egress'],
    ingress: [{ from: [{ namespaceSelector: {}, podSelector: { matchExpressions: [{ key: 'app', operator: 'Exists' }] } }], ports: [{ port: 8080 }, { protocol: 'UDP' }] }],
    egress: [{ to: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['10.0.0.0/8'] } }] }],
  }]));
});

test('engine：peerMatches 四种形态（空 peer / podSelector / namespaceSelector / ipBlock）', () => {
  const t = topologyFor(strict);
  const web = resolveEndpoint(t, 'frontend/web');
  const api = resolveEndpoint(t, 'backend/api');
  const db = resolveEndpoint(t, 'data/db');
  const attacker = resolveEndpoint(t, 'attacker');
  assert.equal(peerMatches({}, attacker, 'frontend', t), true);
  assert.equal(peerMatches({}, web, 'frontend', t), true);
  assert.equal(peerMatches({ podSelector: { matchLabels: { app: 'api' } } }, api, 'backend', t), true);
  assert.equal(peerMatches({ podSelector: { matchLabels: { app: 'api' } } }, api, 'frontend', t), false);
  assert.equal(peerMatches({ podSelector: { matchLabels: { app: 'api' } } }, attacker, 'backend', t), false);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'data' } } }, db, 'backend', t), true);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'data' } } }, web, 'backend', t), false);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'data' } } }, attacker, 'backend', t), false);
  assert.equal(peerMatches({ namespaceSelector: {} }, web, 'backend', t), true);
  assert.equal(peerMatches({ namespaceSelector: {} }, attacker, 'backend', t), false);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'backend' } }, podSelector: { matchLabels: { app: 'api' } } }, api, 'data', t), true);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'backend' } }, podSelector: { matchLabels: { app: 'api' } } }, resolveEndpoint(t, 'backend/worker'), 'data', t), false);
  assert.equal(peerMatches({ namespaceSelector: { matchLabels: { tier: 'data' } }, podSelector: { matchLabels: { app: 'api' } } }, api, 'data', t), false);
  assert.equal(peerMatches({ ipBlock: { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] } }, attacker, 'frontend', t), true);
  assert.equal(peerMatches({ ipBlock: { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] } }, web, 'frontend', t), false);
  assert.equal(peerMatches({ ipBlock: { cidr: '10.244.0.0/16' } }, web, 'frontend', t), true);
  assert.equal(peerMatches({ ipBlock: { cidr: '10.244.0.0/16' } }, attacker, 'frontend', t), false);
});

test('engine：evaluateDirection 外部端点不参与策略、无策略选中默认放行、选中后默认拒绝', () => {
  const t = topologyFor(strict);
  const manifest = renderPolicies(strict);
  const web = resolveEndpoint(t, 'frontend/web');
  const api = resolveEndpoint(t, 'backend/api');
  const attacker = resolveEndpoint(t, 'attacker');
  assert.deepEqual(evaluateDirection({ topology: t, policies: manifest, pod: null, peer: web, port: 8080, protocol: 'TCP', direction: 'Ingress' }),
    { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] });
  assert.deepEqual(evaluateDirection({ topology: t, policies: [], pod: web, peer: attacker, port: 8080, protocol: 'TCP', direction: 'Ingress' }),
    { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] });
  const denied = evaluateDirection({ topology: t, policies: manifest, pod: web, peer: attacker, port: 8080, protocol: 'TCP', direction: 'Ingress' });
  assert.equal(denied.applicable, true);
  assert.equal(denied.selected, true);
  assert.equal(denied.allowed, false);
  assert.deepEqual(denied.selectedBy, ['frontend/default-deny-ingress']);
  assert.deepEqual(denied.allowedBy, []);
  const ok = evaluateDirection({ topology: t, policies: manifest, pod: api, peer: web, port: 8080, protocol: 'TCP', direction: 'Ingress' });
  assert.equal(ok.allowed, true);
  assert.deepEqual(ok.selectedBy, ['backend/default-deny-ingress', 'backend/allow-web-to-api-ingress', 'backend/allow-prometheus-to-api-ingress']);
  assert.deepEqual(ok.allowedBy, ['backend/allow-web-to-api-ingress[0]']);
  // 只有 Egress 类型策略不会选中 Ingress 方向
  const onlyEgress = [{ name: 'e', namespace: 'frontend', podSelector: {}, policyTypes: ['Egress'], egress: [] }];
  assert.equal(evaluateDirection({ topology: t, policies: onlyEgress, pod: web, peer: attacker, port: 8080, protocol: 'TCP', direction: 'Ingress' }).selected, false);
  assert.equal(evaluateDirection({ topology: t, policies: onlyEgress, pod: web, peer: attacker, port: 8080, protocol: 'TCP', direction: 'Egress' }).selected, true);
});

test('engine：evaluateReachability 默认严格策略 —— 应用路径可达、未声明路径不可达', () => {
  const path = evalStrict({ from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' });
  assert.equal(path.reachable, true);
  assert.equal(path.exempt, null);
  assert.equal(path.egress.applicable, true);
  assert.equal(path.egress.selected, true);
  assert.equal(path.egress.allowed, true);
  assert.deepEqual(path.egress.allowedBy, ['frontend/allow-web-to-api-egress[0]']);
  assert.equal(path.ingress.allowed, true);
  assert.deepEqual(path.ingress.allowedBy, ['backend/allow-web-to-api-ingress[0]']);
  assert.deepEqual(path.query, { from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' });
  assert.equal(evalStrict({ from: 'backend/api', to: 'data/db', port: 5432, protocol: 'TCP' }).reachable, true);
  assert.equal(evalStrict({ from: 'backend/api', to: 'data/dns', port: 53, protocol: 'TCP' }).reachable, true);
  assert.equal(evalStrict({ from: 'monitoring/prometheus', to: 'backend/api', port: 9090, protocol: 'TCP' }).reachable, true);
  // 未声明的跨命名空间流
  const cross = evalStrict({ from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' });
  assert.equal(cross.reachable, false);
  assert.equal(cross.egress.allowed, false);
  assert.equal(cross.ingress.allowed, false);
  // 路径端口之外的端口
  assert.equal(evalStrict({ from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' }).reachable, false);
  // 协议不对
  assert.equal(evalStrict({ from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' }).reachable, false);
  // 互联网进出
  const inb = evalStrict({ from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' });
  assert.equal(inb.reachable, false);
  assert.equal(inb.egress.applicable, false);
  assert.equal(inb.egress.allowed, true);
  assert.equal(inb.ingress.allowed, false);
  const outb = evalStrict({ from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' });
  assert.equal(outb.reachable, false);
  assert.equal(outb.egress.allowed, false);
  assert.equal(outb.ingress.applicable, false);
  assert.equal(outb.ingress.allowed, true);
  // 同命名空间内未声明流也拒绝
  assert.equal(evalStrict({ from: 'backend/api', to: 'backend/worker', port: 9090, protocol: 'TCP' }).reachable, false);
});

test('engine：baseline 缺口 —— 未被任何策略选中的 Pod 保持默认放行', () => {
  const pIng = pol({ baseline: { ingress: 'partial' } });
  const r1 = evalStrict({ from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' }, pIng);
  assert.equal(r1.reachable, true);
  assert.equal(r1.exempt, null);
  assert.equal(r1.egress.applicable, false);
  assert.equal(r1.ingress.applicable, true);
  assert.equal(r1.ingress.selected, false);
  assert.equal(r1.ingress.allowed, true);
  assert.deepEqual(r1.ingress.selectedBy, []);
  assert.deepEqual(r1.ingress.allowedBy, []);
  // backend 仍有默认拒绝：公网打 api 仍不可达
  assert.equal(evalStrict({ from: 'attacker', to: 'backend/api', port: 8080, protocol: 'TCP' }, pIng).reachable, false);
  // 出向 partial 漏掉 data：db 可直连公网
  const pEgr = pol({ baseline: { egress: 'partial' } });
  const r2 = evalStrict({ from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' }, pEgr);
  assert.equal(r2.reachable, true);
  assert.equal(r2.egress.selected, false);
  assert.equal(r2.egress.allowed, true);
  assert.equal(r2.ingress.applicable, false);
  // frontend 仍被出向基线覆盖：web 打公网仍不可达
  assert.equal(evalStrict({ from: 'frontend/web', to: 'attacker', port: 443, protocol: 'TCP' }, pEgr).reachable, false);
  // 双向都 none：未被任何路径规则选中的方向默认放行；被路径规则选中的仍只放行声明的路径
  const pNone = pol({ baseline: { ingress: 'none', egress: 'none' } });
  assert.equal(evalStrict({ from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' }, pNone).reachable, true);
  assert.equal(evalStrict({ from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' }, pNone).reachable, true);
  // data/db 仍被 allow-api-to-db-ingress 选中：公网直连 5432 仍被拒
  const rNone = evalStrict({ from: 'attacker', to: 'data/db', port: 5432, protocol: 'TCP' }, pNone);
  assert.equal(rNone.reachable, false);
  assert.equal(rNone.ingress.selected, true);
  assert.equal(rNone.ingress.allowed, false);
  assert.equal(rNone.ingress.selectedBy.includes('data/allow-api-to-db-ingress'), true);
});

test('engine：hostNetwork Pod 任一端 → 双向豁免 exempt=host-network', () => {
  const p = pol({ hostNetwork: { allowed: true } });
  const t = topologyFor(p);
  assert.equal(t.pods.length, 7);
  const manifest = renderPolicies(p);
  const out = evaluateReachability(t, manifest, { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' });
  assert.equal(out.reachable, true);
  assert.equal(out.exempt, 'host-network');
  assert.deepEqual(out.egress, { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true });
  assert.deepEqual(out.ingress, { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true });
  const back = evaluateReachability(t, manifest, { from: 'data/db', to: 'monitoring/agent', port: 9100, protocol: 'TCP' });
  assert.equal(back.reachable, true);
  assert.equal(back.exempt, 'host-network');
  // 默认策略里 agent 不在拓扑
  assert.throws(() => evalStrict({ from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' }), ScenarioError);
});

test('engine：evaluateReachability 对未暴露端口 / 未知端点 / 非法查询抛 ScenarioError', () => {
  assert.throws(() => evalStrict({ from: 'backend/api', to: 'data/db', port: 6379, protocol: 'TCP' }), ScenarioError);
  assert.throws(() => evalStrict({ from: 'backend/api', to: 'data/db', port: 6379, protocol: 'TCP' }), /目标 Pod data\/db 没有声明端口 6379\/TCP/);
  assert.throws(() => evalStrict({ from: 'backend/api', to: 'data/db', port: 5432, protocol: 'UDP' }), /没有声明端口 5432\/UDP/);
  assert.throws(() => evalStrict({ from: 'backend/api', to: 'data/dns', port: 53, protocol: 'SCTP' }), /没有声明端口 53\/SCTP/);
  assert.throws(() => evalStrict({ from: 'backend/api', to: 'nope/nope', port: 80, protocol: 'TCP' }), /拓扑里没有端点 "nope\/nope"/);
  assert.equal(evalStrict({ from: 'attacker', to: 'data/db', port: 5432, protocol: 'TCP' }).reachable, false);
  assert.throws(() => evalStrict(null), ScenarioError);
  // 外部端点的端口不做暴露检查（公网地址任意端口都可作为目标）
  assert.equal(evalStrict({ from: 'data/db', to: 'attacker', port: 8443, protocol: 'TCP' }).reachable, false);
  // 拓扑或策略清单不合法 → ManifestError
  assert.throws(() => evaluateReachability(topologyFor(strict), 'not-array', { from: 'frontend/web', to: 'backend/api', port: 8080 }), ManifestError);
  assert.throws(() => evaluateReachability({ namespaces: [] }, [], { from: 'frontend/web', to: 'backend/api', port: 8080 }), ManifestError);
});

test('engine：evaluateReachability 不修改拓扑与策略输入，且确定性', () => {
  const p = pol({ baseline: { ingress: 'partial' }, isolation: { crossNamespace: 'allowed' }, hostNetwork: { allowed: true } });
  const t = topologyFor(p);
  const manifest = renderPolicies(p);
  const ps = JSON.stringify(p);
  const ts = JSON.stringify(t);
  const ms = JSON.stringify(manifest);
  const q = { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' };
  const a = evaluateReachability(t, manifest, q);
  const b = evaluateReachability(t, manifest, q);
  assert.deepEqual(a, b);
  assert.equal(JSON.stringify(p), ps);
  assert.equal(JSON.stringify(t), ts);
  assert.equal(JSON.stringify(manifest), ms);
  assert.deepEqual(q, { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' });
  assert.equal(evaluateReachability(t, manifest, { from: 'frontend/web', to: 'backend/api', port: 8080, protocol: 'TCP' }).reachable, true);
});
