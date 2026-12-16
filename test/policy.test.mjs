// L1：策略校验与归一的单元测试。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, LIST_DIAL_NAMES, ENUM_DIAL_NAMES, BOOL_DIAL_NAMES,
  validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXDIR = join(ROOT, 'examples', 'fixtures');
const base = (body = {}) => ({ schema: SCHEMA, name: 't', ...body });
const rejects = (raw, re) => assert.throws(() => validatePolicy(raw), (e) => e instanceof PolicyError && re.test(e.message));

test('policy：常量 SCHEMA / SECTIONS / OPAQUE 固定', () => {
  assert.equal(SCHEMA, 'netpolproof.policy.v1');
  assert.equal(OPAQUE, 'opaque');
  assert.deepEqual(SECTIONS, ['baseline', 'isolation', 'internet', 'ports', 'protocols', 'hostNetwork']);
});

test('policy：默认值是一份严格策略（DIAL_SPECS 8 项，默认与 DEFAULTS 一致）', () => {
  assert.equal(DIAL_SPECS.length, 8);
  assert.equal(DIAL_NAMES.length, 8);
  assert.deepEqual(DEFAULTS, {
    'baseline.ingress': 'cluster',
    'baseline.egress': 'cluster',
    'isolation.crossNamespace': 'denied',
    'internet.ingress': 'blocked',
    'internet.egress': 'blocked',
    'ports.mode': 'exact',
    'protocols.allowed': ['TCP'],
    'hostNetwork.allowed': false,
  });
  for (const spec of DIAL_SPECS) {
    assert.deepEqual(DEFAULTS[spec.name], spec.default, spec.name);
    if (Array.isArray(DEFAULTS[spec.name])) assert.notEqual(DEFAULTS[spec.name], spec.default, `${spec.name} 的默认数组与 DIAL_SPECS 共享引用`);
  }
});

test('policy：DIAL_NAMES 顺序固定，LIST / ENUM / BOOL 划分正确', () => {
  assert.deepEqual(DIAL_NAMES, [
    'baseline.ingress', 'baseline.egress', 'isolation.crossNamespace', 'internet.ingress', 'internet.egress',
    'ports.mode', 'protocols.allowed', 'hostNetwork.allowed',
  ]);
  assert.deepEqual(LIST_DIAL_NAMES, ['protocols.allowed']);
  assert.deepEqual(ENUM_DIAL_NAMES, [
    'baseline.ingress', 'baseline.egress', 'isolation.crossNamespace', 'internet.ingress', 'internet.egress', 'ports.mode',
  ]);
  assert.deepEqual(BOOL_DIAL_NAMES, ['hostNetwork.allowed']);
  assert.deepEqual([...LIST_DIAL_NAMES, ...ENUM_DIAL_NAMES, ...BOOL_DIAL_NAMES].sort(), [...DIAL_NAMES].sort());
});

test('policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入', () => {
  const p = validatePolicy({ schema: SCHEMA });
  assert.equal(p.schema, SCHEMA);
  assert.equal(p.name, 'unnamed');
  for (const name of DIAL_NAMES) assert.deepEqual(getDial(p, name), DEFAULTS[name], name);
  const raw = base({ baseline: { ingress: 'partial' }, protocols: { allowed: ['TCP', 'UDP'] } });
  const snapshot = JSON.stringify(raw);
  const out = validatePolicy(raw);
  assert.equal(out.baseline.ingress, 'partial');
  assert.equal(out.baseline.egress, 'cluster');
  assert.deepEqual(out.protocols.allowed, ['TCP', 'UDP']);
  assert.equal(JSON.stringify(raw), snapshot);
  assert.notEqual(out.baseline, raw.baseline);
  assert.notEqual(out.protocols.allowed, raw.protocols.allowed);
  raw.protocols.allowed.push('SCTP');
  assert.deepEqual(out.protocols.allowed, ['TCP', 'UDP']);
});

test('policy：enum dial 非法取值 / 非字符串抛 PolicyError', () => {
  rejects(base({ baseline: { ingress: 'all' } }), /baseline\.ingress/);
  rejects(base({ baseline: { ingress: 1 } }), /baseline\.ingress/);
  rejects(base({ baseline: { egress: 'full' } }), /baseline\.egress/);
  rejects(base({ baseline: { egress: true } }), /baseline\.egress/);
  rejects(base({ isolation: { crossNamespace: 'blocked' } }), /isolation\.crossNamespace/);
  rejects(base({ isolation: { crossNamespace: 0 } }), /isolation\.crossNamespace/);
  rejects(base({ internet: { ingress: 'denied' } }), /internet\.ingress/);
  rejects(base({ internet: { ingress: null } }), /internet\.ingress/);
  rejects(base({ internet: { egress: 'denied' } }), /internet\.egress/);
  rejects(base({ ports: { mode: 'limited' } }), /ports\.mode/);
  rejects(base({ ports: { mode: [] } }), /ports\.mode/);
  // 合法边界值不抛
  assert.equal(validatePolicy(base({ baseline: { ingress: 'partial' } })).baseline.ingress, 'partial');
  assert.equal(validatePolicy(base({ baseline: { egress: 'none' } })).baseline.egress, 'none');
  assert.equal(validatePolicy(base({ isolation: { crossNamespace: 'allowed' } })).isolation.crossNamespace, 'allowed');
  assert.equal(validatePolicy(base({ internet: { ingress: 'allowed' } })).internet.ingress, 'allowed');
  assert.equal(validatePolicy(base({ internet: { egress: 'allowed' } })).internet.egress, 'allowed');
  assert.equal(validatePolicy(base({ ports: { mode: 'any' } })).ports.mode, 'any');
});

test('policy：bool dial 非布尔抛 PolicyError', () => {
  rejects(base({ hostNetwork: { allowed: 'true' } }), /hostNetwork\.allowed/);
  rejects(base({ hostNetwork: { allowed: 1 } }), /hostNetwork\.allowed/);
  rejects(base({ hostNetwork: { allowed: null } }), /hostNetwork\.allowed/);
  assert.equal(validatePolicy(base({ hostNetwork: { allowed: true } })).hostNetwork.allowed, true);
  assert.equal(validatePolicy(base({ hostNetwork: { allowed: false } })).hostNetwork.allowed, false);
});

test('policy：list dial 类型错 / 未知取值 / 重复元素 / 非字符串元素 / 空数组抛 PolicyError', () => {
  rejects(base({ protocols: { allowed: 'TCP' } }), /protocols\.allowed 必须是取值数组或 "opaque"/);
  rejects(base({ protocols: { allowed: ['TCP', 'SCTP'] } }), /protocols\.allowed.*SCTP/);
  rejects(base({ protocols: { allowed: ['TCP', 'TCP'] } }), /protocols\.allowed.*TCP/);
  rejects(base({ protocols: { allowed: [1, 2] } }), /protocols\.allowed/);
  rejects(base({ protocols: { allowed: [null] } }), /protocols\.allowed/);
  rejects(base({ protocols: { allowed: [] } }), /protocols\.allowed 不能是空数组/);
  rejects(base({ protocols: { allowed: ['tcp'] } }), /protocols\.allowed/);
  assert.deepEqual(validatePolicy(base({ protocols: { allowed: ['UDP'] } })).protocols.allowed, ['UDP']);
  assert.deepEqual(validatePolicy(base({ protocols: { allowed: ['UDP', 'TCP'] } })).protocols.allowed, ['UDP', 'TCP']);
});

test('policy：opaque 对四类 dial 都合法，opaqueDials 按登记顺序', () => {
  const p = validatePolicy(base({
    baseline: { ingress: 'opaque', egress: 'opaque' },
    isolation: { crossNamespace: 'opaque' },
    internet: { ingress: 'opaque', egress: 'opaque' },
    ports: { mode: 'opaque' },
    protocols: { allowed: 'opaque' },
    hostNetwork: { allowed: 'opaque' },
  }));
  assert.equal(p.baseline.ingress, OPAQUE);
  assert.equal(p.hostNetwork.allowed, OPAQUE);
  assert.deepEqual(opaqueDials(p), DIAL_NAMES);
  const q = validatePolicy(base({ hostNetwork: { allowed: 'opaque' }, ports: { mode: 'opaque' }, baseline: { ingress: 'opaque' } }));
  assert.deepEqual(opaqueDials(q), ['baseline.ingress', 'ports.mode', 'hostNetwork.allowed']);
  assert.deepEqual(opaqueDials(validatePolicy(base())), []);
  rejects(base({ hostNetwork: { allowed: 'Opaque' } }), /hostNetwork\.allowed/);
  rejects(base({ protocols: { allowed: 'OPAQUE' } }), /protocols\.allowed/);
});

test('policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError', () => {
  rejects(base({ extra: true }), /不认识的字段：extra/);
  rejects(base({ baseline: { deny: 'cluster' } }), /baseline 里不认识的字段：deny/);
  rejects(base({ internet: { in: 'blocked' } }), /internet 里不认识的字段：in/);
  rejects(base({ hostNetwork: { enabled: true } }), /hostNetwork 里不认识的字段：enabled/);
  rejects(base({ baseline: [] }), /baseline 必须是 JSON 对象/);
  rejects(base({ isolation: 'denied' }), /isolation 必须是 JSON 对象/);
  rejects(base({ ports: null }), /ports 必须是 JSON 对象/);
  rejects(null, /策略必须是 JSON 对象/);
  rejects([], /策略必须是 JSON 对象/);
  rejects('x', /策略必须是 JSON 对象/);
});

test('policy：schema 不符 / name 非空字符串校验', () => {
  rejects({ schema: 'netpolproof.policy.v0', name: 't' }, /schema 必须是/);
  rejects({ name: 't' }, /schema 必须是/);
  rejects(base({ name: '' }), /name 必须是非空字符串/);
  rejects(base({ name: 42 }), /name 必须是非空字符串/);
  assert.equal(validatePolicy(base({ name: 'abc' })).name, 'abc');
});

test('policy：getDial / setDial / clonePolicy 语义', () => {
  const p = validatePolicy(base({ baseline: { ingress: 'partial' }, protocols: { allowed: ['TCP', 'UDP'] } }));
  assert.equal(getDial(p, 'baseline.ingress'), 'partial');
  assert.equal(getDial(p, 'hostNetwork.allowed'), false);
  assert.equal(getDial(p, 'nope.nope'), undefined);
  const q = setDial(p, 'hostNetwork.allowed', true);
  assert.equal(q.hostNetwork.allowed, true);
  assert.equal(p.hostNetwork.allowed, false);
  assert.notEqual(q.hostNetwork, p.hostNetwork);
  const r = setDial(p, 'protocols.allowed', ['UDP']);
  assert.deepEqual(r.protocols.allowed, ['UDP']);
  assert.deepEqual(p.protocols.allowed, ['TCP', 'UDP']);
  const arr = ['TCP'];
  const s = setDial(p, 'protocols.allowed', arr);
  arr.push('UDP');
  assert.deepEqual(s.protocols.allowed, ['TCP']);
  assert.throws(() => setDial(p, 'nope.allowed', []), /未知 dial：nope\.allowed/);
  assert.throws(() => setDial(p, 'protocols.nope', []), /未知 dial：protocols\.nope/);
  const c = clonePolicy(p);
  assert.deepEqual(c, p);
  assert.notEqual(c.protocols.allowed, p.protocols.allowed);
  assert.notEqual(c.baseline, p.baseline);
  assert.notEqual(c.hostNetwork, p.hostNetwork);
  c.protocols.allowed.push('UDP');
  c.baseline.ingress = 'none';
  assert.deepEqual(p.protocols.allowed, ['TCP', 'UDP']);
  assert.equal(p.baseline.ingress, 'partial');
  const o = validatePolicy(base({ protocols: { allowed: 'opaque' }, hostNetwork: { allowed: 'opaque' } }));
  const oc = clonePolicy(o);
  assert.equal(oc.protocols.allowed, 'opaque');
  assert.equal(oc.hostNetwork.allowed, 'opaque');
});

test('policy：全部非法夹具在结构校验层抛 PolicyError', () => {
  const invalid = readdirSync(FIXDIR).filter((n) => n.startsWith('invalid-') && n !== 'invalid-json.json').sort();
  assert.equal(invalid.length, 15);
  for (const f of invalid) {
    const raw = JSON.parse(readFileSync(join(FIXDIR, f), 'utf8'));
    assert.throws(() => validatePolicy(raw), PolicyError, f);
  }
  assert.equal(readdirSync(FIXDIR).filter((n) => n.startsWith('invalid-')).length, 16);
});
