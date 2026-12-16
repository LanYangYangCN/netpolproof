// L0：网络原语 —— 协议 / 端口 / IPv4 CIDR / 标签选择器 / NetworkPolicy 默认化。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PROTOCOLS, DIAL_PROTOCOLS, KNOWN_PORTS, POLICY_TYPES, parseIPv4, parseCidr, inCidr, ipBlockMatches,
  selectorMatches, defaultPolicyTypes, portEntryMatches,
} from '../src/netpol.mjs';

test('netpol：常量 PROTOCOLS / DIAL_PROTOCOLS / KNOWN_PORTS / POLICY_TYPES 固定', () => {
  assert.deepEqual(PROTOCOLS, ['TCP', 'UDP', 'SCTP']);
  assert.deepEqual(DIAL_PROTOCOLS, ['TCP', 'UDP']);
  assert.deepEqual(KNOWN_PORTS, [53, 443, 5432, 6379, 8080, 9090, 9100]);
  assert.deepEqual(POLICY_TYPES, ['Ingress', 'Egress']);
  assert.equal(DIAL_PROTOCOLS.every((p) => PROTOCOLS.includes(p)), true);
});

test('netpol：parseIPv4 拒绝非法格式与越界，接受 0 与 255', () => {
  assert.equal(parseIPv4('0.0.0.0'), 0);
  assert.equal(parseIPv4('255.255.255.255'), 4294967295);
  assert.equal(parseIPv4('10.244.3.10'), ((10 * 256 + 244) * 256 + 3) * 256 + 10);
  assert.equal(parseIPv4('1.2.3'), null);
  assert.equal(parseIPv4('1.2.3.4.5'), null);
  assert.equal(parseIPv4('256.0.0.1'), null);
  assert.equal(parseIPv4('01.2.3.4'), null);
  assert.equal(parseIPv4('1.2.3.-1'), null);
  assert.equal(parseIPv4('a.b.c.d'), null);
  assert.equal(parseIPv4('1.2.3.4 '), null);
  assert.equal(parseIPv4(123), null);
  assert.equal(parseIPv4(null), null);
});

test('netpol：parseCidr 解析 base/mask，拒绝越界前缀与坏格式', () => {
  const c16 = parseCidr('10.244.0.0/16');
  assert.deepEqual(c16, { base: ((10 * 256 + 244) * 256) * 256, mask: 0xFFFF0000 });
  assert.deepEqual(parseCidr('0.0.0.0/0'), { base: 0, mask: 0 });
  const c32 = parseCidr('203.0.113.10/32');
  assert.equal(c32.mask, 0xFFFFFFFF);
  assert.equal(c32.base, parseIPv4('203.0.113.10'));
  assert.equal(parseCidr('10.0.0.0/33'), null);
  assert.equal(parseCidr('10.0.0.0'), null);
  assert.equal(parseCidr('10.0.0.0/'), null);
  assert.equal(parseCidr('10.0.0.0/-1'), null);
  assert.equal(parseCidr('10.0.0.0/100'), null);
  assert.equal(parseCidr('999.0.0.0/8'), null);
  assert.equal(parseCidr(null), null);
});

test('netpol：inCidr 命中与边界（/0 匹配全部、/32 只匹配单地址）', () => {
  assert.equal(inCidr('203.0.113.10', '0.0.0.0/0'), true);
  assert.equal(inCidr('10.244.3.10', '10.244.0.0/16'), true);
  assert.equal(inCidr('10.244.255.255', '10.244.0.0/16'), true);
  assert.equal(inCidr('10.245.0.1', '10.244.0.0/16'), false);
  assert.equal(inCidr('10.0.0.5', '10.0.0.5/32'), true);
  assert.equal(inCidr('10.0.0.6', '10.0.0.5/32'), false);
  assert.equal(inCidr('10.0.0.5', parseCidr('10.0.0.0/8')), true);
  assert.equal(inCidr(parseIPv4('10.0.0.5'), parseCidr('10.0.0.0/8')), true);
  assert.equal(inCidr('nonsense', '10.0.0.0/8'), false);
  assert.equal(inCidr('10.0.0.5', 'nonsense'), false);
});

test('netpol：ipBlockMatches 的 cidr 命中与 except 排除', () => {
  const internet = { cidr: '0.0.0.0/0', except: ['10.244.0.0/16'] };
  assert.equal(ipBlockMatches('203.0.113.10', internet), true);
  assert.equal(ipBlockMatches('10.244.3.10', internet), false);
  assert.equal(ipBlockMatches('10.0.0.5', internet), true);
  assert.equal(ipBlockMatches('203.0.113.10', { cidr: '0.0.0.0/0' }), true);
  assert.equal(ipBlockMatches('203.0.113.10', { cidr: '0.0.0.0/0', except: [] }), true);
  assert.equal(ipBlockMatches('203.0.113.10', { cidr: '0.0.0.0/0', except: '10.244.0.0/16' }), true); // 非数组 except 视为空
  assert.equal(ipBlockMatches('203.0.113.10', { cidr: '10.0.0.0/8' }), false);
  assert.equal(ipBlockMatches('203.0.113.10', null), false);
  assert.equal(ipBlockMatches('203.0.113.10', {}), false);
  assert.equal(ipBlockMatches(undefined, internet), false);
  assert.equal(ipBlockMatches('203.0.113.10', { cidr: 'bad/8' }), false);
});

test('netpol：selectorMatches 的 matchLabels / matchExpressions 四种算子与空选择器', () => {
  const labels = { app: 'web', tier: 'frontend' };
  assert.equal(selectorMatches({}, labels), true);
  assert.equal(selectorMatches(undefined, labels), true);
  assert.equal(selectorMatches(null, labels), true);
  assert.equal(selectorMatches({ matchLabels: {} }, labels), true);
  assert.equal(selectorMatches({ matchLabels: { app: 'web' } }, labels), true);
  assert.equal(selectorMatches({ matchLabels: { app: 'web', tier: 'frontend' } }, labels), true);
  assert.equal(selectorMatches({ matchLabels: { app: 'api' } }, labels), false);
  assert.equal(selectorMatches({ matchLabels: { app: 'web', zone: 'a' } }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'tier', operator: 'In', values: ['frontend', 'backend'] }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'tier', operator: 'In', values: ['data'] }] }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'zone', operator: 'In', values: ['a'] }] }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'tier', operator: 'NotIn', values: ['data'] }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'tier', operator: 'NotIn', values: ['frontend'] }] }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'zone', operator: 'NotIn', values: ['a'] }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'Exists' }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'zone', operator: 'Exists' }] }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'zone', operator: 'DoesNotExist' }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'DoesNotExist' }] }, labels), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'Exists' }, { key: 'tier', operator: 'In', values: ['frontend'] }] }, labels), true);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'Exists' }, { key: 'tier', operator: 'In', values: ['data'] }] }, labels), false);
  assert.equal(selectorMatches({ matchLabels: { app: 'web' }, matchExpressions: [{ key: 'tier', operator: 'Exists' }] }, labels), true);
  assert.equal(selectorMatches({}, undefined), true);
  assert.equal(selectorMatches({ matchLabels: { app: 'web' } }, undefined), false);
});

test('netpol：selectorMatches 拒绝非法选择器形状', () => {
  assert.equal(selectorMatches('x', {}), false);
  assert.equal(selectorMatches([], {}), false);
  assert.equal(selectorMatches({ matchLabels: 'app=web' }, {}), false);
  assert.equal(selectorMatches({ matchLabels: null }, {}), false);
  assert.equal(selectorMatches({ matchExpressions: {} }, {}), false);
  assert.equal(selectorMatches({ matchExpressions: [null] }, {}), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app' }] }, {}), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 1, operator: 'Exists' }] }, {}), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'Unknown' }] }, { app: 'web' }), false);
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'In' }] }, { app: 'web' }), false); // values 缺省为空 → 不命中
  assert.equal(selectorMatches({ matchExpressions: [{ key: 'app', operator: 'Exists', values: 'x' }] }, { app: 'web' }), true);
});

test('netpol：defaultPolicyTypes 的 K8s 默认化（显式声明照用、含 egress 规则加 Egress）', () => {
  assert.deepEqual(defaultPolicyTypes({ policyTypes: ['Egress'] }), ['Egress']);
  assert.deepEqual(defaultPolicyTypes({ policyTypes: ['Ingress', 'Egress'] }), ['Ingress', 'Egress']);
  assert.deepEqual(defaultPolicyTypes({}), ['Ingress']);
  assert.deepEqual(defaultPolicyTypes({ egress: [] }), ['Ingress']);
  assert.deepEqual(defaultPolicyTypes({ egress: [{ to: [] }] }), ['Ingress', 'Egress']);
  assert.deepEqual(defaultPolicyTypes({ policyTypes: [], egress: [{ to: [] }] }), ['Ingress', 'Egress']);
  assert.deepEqual(defaultPolicyTypes({ policyTypes: [], egress: [] }), ['Ingress']);
  assert.deepEqual(defaultPolicyTypes({ policyTypes: 'Ingress', egress: [{ to: [] }] }), ['Ingress', 'Egress']);
  assert.deepEqual(defaultPolicyTypes(null), ['Ingress']);
  const p = { policyTypes: ['Egress'] };
  const out = defaultPolicyTypes(p);
  out.push('Ingress');
  assert.deepEqual(p.policyTypes, ['Egress']);
});

test('netpol：portEntryMatches 的 protocol 缺省 TCP 与 port 缺省全端口', () => {
  assert.equal(portEntryMatches({ port: 8080, protocol: 'TCP' }, 8080, 'TCP'), true);
  assert.equal(portEntryMatches({ port: 8080, protocol: 'TCP' }, 8080, 'UDP'), false);
  assert.equal(portEntryMatches({ port: 8080, protocol: 'TCP' }, 9090, 'TCP'), false);
  assert.equal(portEntryMatches({ port: 8080 }, 8080, 'TCP'), true);
  assert.equal(portEntryMatches({ port: 8080 }, 8080, 'UDP'), false);
  assert.equal(portEntryMatches({ protocol: 'UDP' }, 53, 'UDP'), true);
  assert.equal(portEntryMatches({ protocol: 'UDP' }, 53, 'TCP'), false);
  assert.equal(portEntryMatches({}, 9090, 'TCP'), true);
  assert.equal(portEntryMatches({}, 9090, 'UDP'), false);
  assert.equal(portEntryMatches({ port: null }, 53, 'TCP'), true);
  assert.equal(portEntryMatches({ port: 53, protocol: 'UDP' }, 53, 'UDP'), true);
  assert.equal(portEntryMatches(null, 80, 'TCP'), false);
  assert.equal(portEntryMatches('8080', 8080, 'TCP'), false);
});
