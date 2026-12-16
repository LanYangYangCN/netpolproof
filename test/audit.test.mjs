// L3：审计编排 —— 结构证明 × 见证搜索两层独立证据合成发现清单；交叉核对四判据。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { auditPolicy, crossCheck, OBLIGATION_CODES, CODE_TO_OBLIGATION, VERDICTS } from '../src/audit.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { RULES, RULES_BY_CODE, RULE_ORDER } from '../src/rules.mjs';

const FIX = fileURLToPath(new URL('../examples/fixtures/', import.meta.url));
const fixture = (name) => validatePolicy(JSON.parse(readFileSync(`${FIX}${name}.json`, 'utf8')));
const pol = (over = {}) => validatePolicy({ schema: 'netpolproof.policy.v1', name: 'test', ...over });
const codesOf = (r) => r.findings.map((f) => f.code);
const validFiles = readdirSync(FIX).filter((f) => f.endsWith('.json') && !f.startsWith('invalid-')).sort();

test('audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 覆盖 8 条义务与 8 条规则码', () => {
  assert.deepEqual(Object.keys(OBLIGATION_CODES), [
    'P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED', 'P-INTERNET-INGRESS-BLOCKED',
    'P-INTERNET-EGRESS-BLOCKED', 'P-PORTS-EXACT', 'P-UDP-DENIED', 'P-HOSTNET-DENIED',
  ]);
  assert.deepEqual(Object.values(OBLIGATION_CODES).flat(), ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  assert.deepEqual(Object.keys(CODE_TO_OBLIGATION), ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  for (const [obligation, codes] of Object.entries(OBLIGATION_CODES)) {
    for (const code of codes) assert.equal(CODE_TO_OBLIGATION[code], obligation);
  }
  // 映射的规则码都在规则表里且带 witnessKind
  for (const code of Object.keys(CODE_TO_OBLIGATION)) {
    assert.ok(RULES_BY_CODE.has(code), code);
    assert.ok(RULES_BY_CODE.get(code).witnessKind, code);
  }
  assert.equal(VERDICTS.SOUND, 'sound');
});

test('audit：默认严格策略 —— sound，键序固定，0 见证 0 发现', () => {
  for (const name of ['minimal', 'sound-strict']) {
    const policy = fixture(name);
    const r = auditPolicy(policy);
    assert.deepEqual(Object.keys(r), ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict'], name);
    assert.deepEqual(Object.keys(r.proof), ['status', 'obligations'], name);
    assert.equal(r.policy, name, name);
    assert.equal(r.verdict, 'sound', name);
    assert.equal(r.proof.status, 'sound', name);
    assert.equal(r.proof.obligations.length, 8, name);
    assert.deepEqual(r.witnesses, [], name);
    assert.deepEqual(r.findings, [], name);
    assert.deepEqual(r.opaqueDials, [], name);
  }
  // 未归一化的 {} 也走默认严格策略（name 为 undefined）
  const raw = auditPolicy({});
  assert.equal(raw.verdict, 'sound');
  assert.equal(raw.findings.length, 0);
  assert.equal(raw.policy, undefined);
});

test('audit：单缺陷策略 —— bypassable，发现与见证一一对应，subject 等于根因 dial', () => {
  const cases = [
    ['np101-missing-default-deny-ingress-none', 'NP101', 'baseline.ingress'],
    ['np101-missing-default-deny-ingress-partial', 'NP101', 'baseline.ingress'],
    ['np102-missing-default-deny-egress-none', 'NP102', 'baseline.egress'],
    ['np102-missing-default-deny-egress-partial', 'NP102', 'baseline.egress'],
    ['np103-cross-namespace-allowed', 'NP103', 'isolation.crossNamespace'],
    ['np104-internet-ingress-allowed', 'NP104', 'internet.ingress'],
    ['np105-internet-egress-allowed', 'NP105', 'internet.egress'],
    ['np106-all-ports-on-app-path', 'NP106', 'ports.mode'],
    ['np107-udp-only', 'NP107', 'protocols.allowed'],
    ['np107-udp-protocol-allowed', 'NP107', 'protocols.allowed'],
    ['np108-host-network-bypass', 'NP108', 'hostNetwork.allowed'],
  ];
  for (const [name, code, root] of cases) {
    const r = auditPolicy(fixture(name));
    assert.equal(r.verdict, 'bypassable', name);
    assert.equal(r.proof.status, 'unsound', name);
    assert.deepEqual(codesOf(r), [code], name);
    assert.deepEqual(r.witnesses.map((w) => w.code), [code], name);
    const f = r.findings[0];
    const rule = RULES_BY_CODE.get(code);
    assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness'], name);
    assert.equal(f.layer, rule.layer);
    assert.equal(f.severity, rule.severity);
    assert.equal(f.title, rule.title);
    assert.equal(f.subject, root, name);
    assert.equal(f.message, r.witnesses[0].message, name);
    assert.deepEqual(f.witness, r.witnesses[0].witness, name);
    assert.equal(f.witness.rootDial, root, name);
    assert.equal(f.witness.kind, rule.witnessKind, name);
    assert.equal(f.witness.necessity, 'controlled', name);
    // 对应义务 unsound，其余 7 条 sound
    const ob = Object.fromEntries(r.proof.obligations.map((o) => [o.id, o]));
    assert.equal(ob[CODE_TO_OBLIGATION[code]].status, 'unsound', name);
    for (const id of Object.keys(OBLIGATION_CODES)) {
      if (id !== CODE_TO_OBLIGATION[code]) assert.equal(ob[id].status, 'sound', `${name}/${id}`);
    }
  }
});

test('audit：multi-unsafe —— 6 条发现按规则表顺序排列，necessity 分布正确', () => {
  const r = auditPolicy(fixture('multi-unsafe'));
  assert.equal(r.verdict, 'bypassable');
  assert.equal(r.proof.status, 'unsound');
  assert.deepEqual(r.opaqueDials, []);
  assert.deepEqual(codesOf(r), ['NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  assert.deepEqual(r.witnesses.map((w) => w.code), ['NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  // 发现顺序严格按 RULE_ORDER 递增
  const orders = r.findings.map((f) => RULE_ORDER.get(f.code));
  assert.deepEqual(orders, [...orders].sort((a, b) => a - b));
  // 每条发现的 subject 等于对应见证的根因 dial
  for (const f of r.findings) {
    const w = r.witnesses.find((x) => x.code === f.code);
    assert.equal(f.subject, w.witness.rootDial, f.code);
    assert.deepEqual(f.witness, w.witness, f.code);
  }
  // necessity 分布
  const nec = Object.fromEntries(r.witnesses.map((w) => [w.code, w.witness.necessity]));
  assert.deepEqual(nec, {
    NP103: 'controlled', NP104: 'controlled', NP105: 'controlled', NP106: 'masked', NP107: 'masked', NP108: 'controlled',
  });
  // 结构证明里 6 条义务 unsound，2 条基线义务 sound（被遮蔽）
  const ob = Object.fromEntries(r.proof.obligations.map((o) => [o.id, o.status]));
  assert.deepEqual(ob, {
    'P-DEFAULT-DENY-INGRESS': 'sound',
    'P-DEFAULT-DENY-EGRESS': 'sound',
    'P-CROSS-NS-DENIED': 'unsound',
    'P-INTERNET-INGRESS-BLOCKED': 'unsound',
    'P-INTERNET-EGRESS-BLOCKED': 'unsound',
    'P-PORTS-EXACT': 'unsound',
    'P-UDP-DENIED': 'unsound',
    'P-HOSTNET-DENIED': 'unsound',
  });
});

test('audit：opaque 策略 —— 仅 NP111，无见证，message 列出全部 opaque dial，结论 unproven', () => {
  const cases = [
    ['np111-opaque-baseline', ['baseline.ingress'], '策略声明了模型外行为：baseline.ingress'],
    ['np111-opaque-crossns', ['isolation.crossNamespace'], '策略声明了模型外行为：isolation.crossNamespace'],
    ['np111-opaque-multi', ['ports.mode', 'protocols.allowed', 'hostNetwork.allowed'], '策略声明了模型外行为：ports.mode、protocols.allowed、hostNetwork.allowed'],
  ];
  for (const [name, opaque, message] of cases) {
    const r = auditPolicy(fixture(name));
    assert.equal(r.verdict, 'unproven', name);
    assert.equal(r.proof.status, 'unproven', name);
    assert.deepEqual(r.opaqueDials, opaque, name);
    assert.deepEqual(r.witnesses, [], name);
    assert.deepEqual(codesOf(r), ['NP111'], name);
    const f = r.findings[0];
    assert.equal(f.layer, 'meta', name);
    assert.equal(f.severity, 'unproven', name);
    assert.equal(f.title, 'opaque-dial', name);
    assert.equal(f.subject, 'policy', name);
    assert.equal(f.message, message, name);
    assert.equal('witness' in f, false, name);
    assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message'], name);
    // proof 的 OPAQUE-* 义务条数与 opaqueDials 一致
    assert.equal(r.proof.obligations.filter((o) => o.id.startsWith('OPAQUE-')).length, opaque.length, name);
  }
});

test('audit：opaque 与真实缺陷并存 —— bypassable（unsound 优先），发现排序 NP105/NP108/NP111', () => {
  const r = auditPolicy(fixture('unsafe-plus-opaque'));
  assert.equal(r.verdict, 'bypassable');
  assert.equal(r.proof.status, 'unsound');
  assert.deepEqual(r.opaqueDials, ['internet.ingress']);
  assert.deepEqual(codesOf(r), ['NP105', 'NP108', 'NP111']);
  assert.deepEqual(r.witnesses.map((w) => w.code), ['NP105', 'NP108']);
  const f111 = r.findings.find((f) => f.code === 'NP111');
  assert.equal(f111.severity, 'unproven');
  assert.equal(f111.subject, 'policy');
  assert.equal(f111.message, '策略声明了模型外行为：internet.ingress');
  assert.equal('witness' in f111, false);
  for (const code of ['NP105', 'NP108']) {
    const f = r.findings.find((x) => x.code === code);
    assert.equal(f.witness.necessity, 'controlled', code);
    assert.equal(f.subject, f.witness.rootDial, code);
  }
  // 排序：规则表顺序 NP105 < NP108 < NP111
  const orders = r.findings.map((f) => RULE_ORDER.get(f.code));
  assert.deepEqual(orders, [...orders].sort((a, b) => a - b));
  // 被 opaque 阻塞的义务 unproven，其余照常
  const ob = Object.fromEntries(r.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(ob['P-DEFAULT-DENY-INGRESS'], 'unproven');
  assert.equal(ob['P-INTERNET-INGRESS-BLOCKED'], 'unproven');
  assert.equal(ob['P-INTERNET-EGRESS-BLOCKED'], 'unsound');
  assert.equal(ob['P-HOSTNET-DENIED'], 'unsound');
  assert.equal(ob['P-CROSS-NS-DENIED'], 'sound');
});

test('audit：两层证据一致性 —— 所有合法夹具 crossCheck 为 null，无 NP112，发现与见证不矛盾', () => {
  assert.equal(validFiles.length, 22);
  for (const file of validFiles) {
    const r = auditPolicy(fixture(file.slice(0, -'.json'.length)));
    assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null, file);
    assert.equal(r.findings.some((f) => f.code === 'NP112'), false, file);
    // 带 witnessKind 的发现必有对应形态的见证
    for (const f of r.findings) {
      const rule = RULES_BY_CODE.get(f.code);
      if (!rule.witnessKind) continue;
      const ws = r.witnesses.filter((w) => w.code === f.code);
      assert.ok(ws.length > 0, `${file}/${f.code}`);
      assert.ok(ws.some((w) => w.witness.kind === rule.witnessKind), `${file}/${f.code}`);
      assert.equal(f.witness.kind, rule.witnessKind, `${file}/${f.code}`);
    }
    // 每条见证都对应一条发现
    for (const w of r.witnesses) {
      assert.ok(r.findings.some((f) => f.code === w.code), `${file}/${w.code}`);
      const o = r.proof.obligations.find((x) => x.id === CODE_TO_OBLIGATION[w.code]);
      assert.equal(o.status, 'unsound', `${file}/${w.code}`);
    }
    // verdict 与 findings 严重度一致
    const deciding = r.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
    const unproven = r.findings.some((f) => f.severity === 'unproven');
    assert.equal(r.verdict, deciding ? 'bypassable' : unproven ? 'unproven' : 'sound', file);
  }
});

test('audit：crossCheck 四类矛盾各自返回带规则码的说明', () => {
  // ① 证明判 unsound 但零见证
  {
    const msg = crossCheck({ status: 'unsound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'unsound' }] }, [], []);
    assert.match(msg, /结构证明判定 P-CROSS-NS-DENIED 不成立（应发 NP103 之一），但见证搜索未构造出任何复现：两层证据矛盾/);
  }
  // ① 的边界：义务不在 proof 里 → 跳过；义务 sound → 不触发
  assert.equal(crossCheck({ status: 'unsound', obligations: [{ id: 'P-OTHER', status: 'unsound' }] }, [], []), null);
  assert.equal(crossCheck({ status: 'sound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'sound' }] }, [], []), null);
  // ② 有见证但证明判 sound
  {
    const msg = crossCheck({ status: 'sound', obligations: [] }, [{ code: 'NP103' }], []);
    assert.match(msg, /见证搜索复现了违规（NP103），但结构证明判定 sound：两层证据矛盾/);
    const msg2 = crossCheck({ status: 'sound', obligations: [] }, [{ code: 'NP103' }, { code: 'NP104' }], []);
    assert.match(msg2, /NP103、NP104/);
  }
  // ③ 发现带 witnessKind 但没有见证
  {
    const msg = crossCheck({ status: 'unsound', obligations: [] }, [], [{ code: 'NP103' }]);
    assert.match(msg, /NP103 被判为缺陷（cross-namespace-allowed），但见证搜索未构造出任何复现/);
  }
  // ③ 见证形态不一致
  {
    const msg = crossCheck(
      { status: 'unsound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'unsound' }] },
      [{ code: 'NP103', witness: { kind: 'internet-ingress-allowed' } }],
      [{ code: 'NP103' }],
    );
    assert.match(msg, /NP103（cross-namespace-allowed）要求 cross-namespace-allowed 形态的见证，实际只有 internet-ingress-allowed：两层证据形态不一致/);
  }
  // ③ 见证没有 witness 字段 → 形态为空
  {
    const msg = crossCheck(
      { status: 'unsound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'unsound' }] },
      [{ code: 'NP103' }],
      [{ code: 'NP103' }],
    );
    assert.match(msg, /要求 cross-namespace-allowed 形态的见证，实际只有 ：两层证据形态不一致/);
  }
  // ③ 不带 witnessKind 的发现（NP111 / NP112）不要求见证
  assert.equal(crossCheck({ status: 'unproven', obligations: [] }, [], [{ code: 'NP111' }, { code: 'NP112' }]), null);
  // ④ 见证复现但对应义务不是 unsound
  {
    const msg = crossCheck(
      { status: 'unsound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'sound' }] },
      [{ code: 'NP103', witness: { kind: 'cross-namespace-allowed' } }],
      [],
    );
    assert.match(msg, /见证搜索复现了 NP103，但结构证明对应义务 P-CROSS-NS-DENIED 判定 sound：两层证据矛盾/);
    const msg2 = crossCheck(
      { status: 'unproven', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'unproven' }] },
      [{ code: 'NP103', witness: { kind: 'cross-namespace-allowed' } }],
      [],
    );
    assert.match(msg2, /判定 unproven：两层证据矛盾/);
  }
  // ④ 的边界：对应义务不在 proof 里 → 跳过 → null
  assert.equal(crossCheck({ status: 'unsound', obligations: [] }, [{ code: 'NP103' }], []), null);
  // 见证规则码不在映射里（如 NP112 混入 witnesses）→ 跳过 ④ → null
  assert.equal(crossCheck({ status: 'unsound', obligations: [] }, [{ code: 'NP112' }], []), null);
  // 四类都不触发 → null（一致）
  assert.equal(
    crossCheck(
      { status: 'unsound', obligations: [{ id: 'P-CROSS-NS-DENIED', status: 'unsound' }] },
      [{ code: 'NP103', witness: { kind: 'cross-namespace-allowed' } }],
      [{ code: 'NP103' }],
    ),
    null,
  );
});

test('audit：auditPolicy 不改输入、可重入，findings 每项来自 finding()', () => {
  const policy = fixture('multi-unsafe');
  const snap = JSON.stringify(policy);
  const a = auditPolicy(policy);
  const b = auditPolicy(policy);
  assert.equal(JSON.stringify(policy), snap);
  assert.deepEqual(a, b);
  // 两次调用返回的对象互不共享引用
  assert.notEqual(a.findings, b.findings);
  assert.notEqual(a.findings[0], b.findings[0]);
  assert.notEqual(a.witnesses, b.witnesses);
  // 规则表顺序与 RULE_ORDER 一致；每条发现的 title/layer/severity 与规则表一致
  for (const f of a.findings) {
    const rule = RULES_BY_CODE.get(f.code);
    assert.ok(rule, f.code);
    assert.equal(f.title, rule.title);
    assert.equal(f.layer, rule.layer);
    assert.equal(f.severity, rule.severity);
    assert.ok(RULES.some((r) => r.code === f.code));
  }
});
