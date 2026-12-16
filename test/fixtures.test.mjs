// 夹具矩阵：38 份夹具（22 合法 + 16 非法）的登记纪律、单缺陷隔离、休眠与 opaque、受控归因、见证可复现。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { validatePolicy, opaqueDials, DIAL_NAMES } from '../src/policy.mjs';
import { evaluateReachability } from '../src/engine.mjs';
import { renderPolicies } from '../src/render.mjs';
import { topologyFor } from '../src/topology.mjs';
import { collectWitnesses, KIND_OF_CODE, resetDial, isolateDial } from '../src/witness.mjs';
import { auditPolicy, crossCheck } from '../src/audit.mjs';
import { RULES, RULES_BY_CODE, WITNESS_KINDS } from '../src/rules.mjs';
import { PolicyError, ScenarioError } from '../src/errors.mjs';
import { exitCodeForVerdict } from '../src/verdict.mjs';

const FIX = fileURLToPath(new URL('../examples/fixtures/', import.meta.url));
const files = readdirSync(FIX).filter((f) => f.endsWith('.json')).sort();
const textOf = (f) => readFileSync(`${FIX}${f}`, 'utf8');
const invalidFiles = files.filter((f) => f.startsWith('invalid-'));
const validFiles = files.filter((f) => !f.startsWith('invalid-'));
const nameOf = (f) => f.slice(0, -'.json'.length);

const parsed = new Map();
for (const f of validFiles) parsed.set(nameOf(f), validatePolicy(JSON.parse(textOf(f))));

const audits = new Map();
const auditOf = (name) => {
  if (!audits.has(name)) audits.set(name, auditPolicy(parsed.get(name)));
  return audits.get(name);
};
const codesOf = (name) => auditOf(name).findings.map((f) => f.code);

const SINGLE_DEFECTS = [
  ['np101-missing-default-deny-ingress-none', 'NP101'],
  ['np101-missing-default-deny-ingress-partial', 'NP101'],
  ['np102-missing-default-deny-egress-none', 'NP102'],
  ['np102-missing-default-deny-egress-partial', 'NP102'],
  ['np103-cross-namespace-allowed', 'NP103'],
  ['np104-internet-ingress-allowed', 'NP104'],
  ['np105-internet-egress-allowed', 'NP105'],
  ['np106-all-ports-on-app-path', 'NP106'],
  ['np107-udp-only', 'NP107'],
  ['np107-udp-protocol-allowed', 'NP107'],
  ['np108-host-network-bypass', 'NP108'],
];

test('夹具矩阵：共 38 份（22 合法 + 16 非法），文件名与策略 name 一致，无制表符且以换行结尾', () => {
  assert.equal(files.length, 38);
  assert.equal(validFiles.length, 22);
  assert.equal(invalidFiles.length, 16);
  assert.equal(new Set(files).size, files.length);
  for (const f of files) {
    const t = textOf(f);
    assert.equal(t.includes('\t'), false, `${f} 不应含制表符`);
    assert.equal(t.endsWith('\n'), true, `${f} 应以换行结尾`);
  }
  for (const name of parsed.keys()) {
    assert.equal(parsed.get(name).name, name, `${name} 的 name 应与文件名一致`);
    assert.equal(nameOf(`${name}.json`), parsed.get(name).name);
  }
  // 夹具清单与预期集合一致（防止悄悄删夹具）
  assert.deepEqual(validFiles.map(nameOf), [
    'masked-baseline-by-crossns', 'masked-baseline-by-internet', 'masked-ports-by-crossns', 'masked-udp-by-any',
    'minimal', 'multi-unsafe',
    'np101-missing-default-deny-ingress-none', 'np101-missing-default-deny-ingress-partial',
    'np102-missing-default-deny-egress-none', 'np102-missing-default-deny-egress-partial',
    'np103-cross-namespace-allowed', 'np104-internet-ingress-allowed', 'np105-internet-egress-allowed',
    'np106-all-ports-on-app-path', 'np107-udp-only', 'np107-udp-protocol-allowed', 'np108-host-network-bypass',
    'np111-opaque-baseline', 'np111-opaque-crossns', 'np111-opaque-multi', 'sound-strict', 'unsafe-plus-opaque',
  ]);
});

test('夹具矩阵：非法夹具 15 份在结构校验层抛 PolicyError，invalid-json 在 JSON.parse 层失败', () => {
  for (const f of invalidFiles) {
    const t = textOf(f);
    if (f === 'invalid-json.json') {
      assert.throws(() => JSON.parse(t), SyntaxError, f);
      // 也确认它不是合法策略（无法走到 validatePolicy）
      continue;
    }
    let raw;
    assert.doesNotThrow(() => { raw = JSON.parse(t); }, f);
    assert.throws(() => validatePolicy(raw), PolicyError, f);
  }
  // 逐条确认错误信息指向真实原因
  const expectMsg = {
    'invalid-bool-type.json': /hostNetwork\.allowed 必须是 true \/ false 或 "opaque"（收到 "yes"）/,
    'invalid-enum-value.json': /baseline\.ingress 必须是 cluster \/ partial \/ none 或 "opaque"（收到 "all"）/,
    'invalid-list-duplicate.json': /protocols\.allowed 里 TCP 出现了不止一次/,
    'invalid-list-empty.json': /protocols\.allowed 不能是空数组/,
    'invalid-list-type.json': /protocols\.allowed 必须是取值数组或 "opaque"（收到 "TCP"）/,
    'invalid-list-unknown.json': /protocols\.allowed 含不认识的取值 "SCTP"/,
    'invalid-name-empty.json': /name 必须是非空字符串/,
    'invalid-name-type.json': /name 必须是非空字符串/,
    'invalid-no-schema.json': /schema 必须是 "netpolproof\.policy\.v1"（收到 undefined）/,
    'invalid-opaque-typo.json': /baseline\.ingress 必须是 cluster \/ partial \/ none 或 "opaque"（收到 "opaqe"）/,
    'invalid-root-array.json': /策略必须是 JSON 对象/,
    'invalid-schema.json': /schema 必须是 "netpolproof\.policy\.v1"（收到 "netpolproof\.policy\.v2"）/,
    'invalid-section-type.json': /baseline 必须是 JSON 对象/,
    'invalid-section-unknown-key.json': /baseline 里不认识的字段：sideways/,
    'invalid-top-field.json': /策略里不认识的字段：extra/,
  };
  for (const [f, re] of Object.entries(expectMsg)) {
    assert.throws(() => validatePolicy(JSON.parse(textOf(f))), re, f);
  }
});

test('夹具矩阵：validatePolicy 幂等，归一化结果与源文件一致', () => {
  for (const [name, p] of parsed) {
    const again = validatePolicy(p);
    assert.deepEqual(again, p, name);
    assert.equal(JSON.stringify(validatePolicy(p)), JSON.stringify(p), name);
    // 每个 dial 都在归一化结果里
    for (const dial of DIAL_NAMES) {
      const [section, key] = dial.split('.');
      assert.ok(section in p, `${name}/${section}`);
      assert.ok(key in p[section], `${name}/${dial}`);
    }
  }
});

test('夹具矩阵：每条带 witnessKind 的规则码都有夹具命中，NP112 不出现', () => {
  const hit = new Set();
  for (const name of parsed.keys()) {
    for (const code of codesOf(name)) hit.add(code);
  }
  for (const code of Object.keys(KIND_OF_CODE)) assert.ok(hit.has(code), `${code} 未被任何夹具命中`);
  assert.equal(hit.has('NP112'), false, 'NP112 只应在变异 / 注入测试里触发');
  assert.equal(hit.has('NP111'), true);
  for (const code of hit) assert.ok(RULES_BY_CODE.has(code), code);
  // WITNESS_KINDS 与规则表、KIND_OF_CODE 三向一致
  assert.deepEqual([...WITNESS_KINDS].sort(), Object.values(KIND_OF_CODE).sort());
  assert.deepEqual(WITNESS_KINDS, RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind));
});

test('夹具矩阵：单缺陷夹具矩阵（每个规则码 1–2 份，只命中对应规则码，其余义务 sound）', () => {
  assert.equal(SINGLE_DEFECTS.length, 11);
  for (const [name, code] of SINGLE_DEFECTS) {
    const r = auditOf(name);
    assert.equal(r.verdict, 'bypassable', name);
    assert.deepEqual(codesOf(name), [code], name);
    assert.equal(r.witnesses.length, 1, name);
    assert.equal(r.witnesses[0].code, code, name);
    assert.equal(r.witnesses[0].witness.necessity, 'controlled', name);
    assert.equal(r.witnesses[0].witness.kind, KIND_OF_CODE[code], name);
    assert.equal(r.witnesses[0].witness.rootDial, r.findings[0].subject, name);
    // 恰好 1 条义务 unsound，其余 7 条 sound
    const statuses = r.proof.obligations.map((o) => o.status);
    assert.equal(statuses.filter((s) => s === 'unsound').length, 1, name);
    assert.equal(statuses.filter((s) => s === 'sound').length, 7, name);
    // 退出码 1
    assert.equal(exitCodeForVerdict(r.verdict), 1, name);
  }
  // 每个带 witnessKind 的规则码至少 1 份单缺陷夹具（NP107 有 2 份）
  const perCode = {};
  for (const [, code] of SINGLE_DEFECTS) perCode[code] = (perCode[code] ?? 0) + 1;
  assert.deepEqual(perCode, { NP101: 2, NP102: 2, NP103: 1, NP104: 1, NP105: 1, NP106: 1, NP107: 2, NP108: 1 });
  // NP107 两份夹具（仅 UDP / TCP+UDP）的见证 query 与归因一致
  assert.deepEqual(auditOf('np107-udp-only').witnesses[0].witness.query, { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' });
  assert.deepEqual(auditOf('np107-udp-protocol-allowed').witnesses[0].witness.query, { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' });
});

test('夹具矩阵：sound 夹具 minimal / sound-strict 全绿', () => {
  for (const name of ['minimal', 'sound-strict']) {
    const r = auditOf(name);
    assert.equal(r.verdict, 'sound', name);
    assert.equal(r.proof.status, 'sound', name);
    assert.equal(r.proof.obligations.length, 8, name);
    assert.equal(r.proof.obligations.every((o) => o.status === 'sound'), true, name);
    assert.deepEqual(r.findings, [], name);
    assert.deepEqual(r.witnesses, [], name);
    assert.deepEqual(r.opaqueDials, [], name);
    assert.equal(exitCodeForVerdict(r.verdict), 0, name);
    assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null, name);
  }
  // minimal 与 sound-strict 归一化后完全等价
  assert.deepEqual(parsed.get('minimal'), { ...parsed.get('sound-strict'), name: 'minimal' });
});

test('夹具矩阵：opaque 夹具只出 NP111，opaqueDials 与证明义务对应', () => {
  const cases = [
    ['np111-opaque-baseline', ['baseline.ingress'], ['P-DEFAULT-DENY-INGRESS']],
    ['np111-opaque-crossns', ['isolation.crossNamespace'], ['P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED']],
    ['np111-opaque-multi', ['ports.mode', 'protocols.allowed', 'hostNetwork.allowed'], ['P-PORTS-EXACT', 'P-UDP-DENIED', 'P-HOSTNET-DENIED']],
  ];
  for (const [name, opaque, blocked] of cases) {
    const r = auditOf(name);
    assert.equal(r.verdict, 'unproven', name);
    assert.equal(r.proof.status, 'unproven', name);
    assert.deepEqual(r.opaqueDials, opaque, name);
    assert.deepEqual(opaqueDials(parsed.get(name)), opaque, name);
    assert.deepEqual(r.findings.map((f) => f.code), ['NP111'], name);
    assert.equal(r.findings[0].severity, 'unproven', name);
    assert.equal('witness' in r.findings[0], false, name);
    assert.equal(r.witnesses.length, 0, name);
    assert.equal(exitCodeForVerdict(r.verdict), 3, name);
    assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null, name);
    // 证明义务：OPAQUE-* 数量 = opaque 数，被阻塞义务 unproven，其余 sound
    const ob = Object.fromEntries(r.proof.obligations.map((o) => [o.id, o.status]));
    assert.equal(Object.keys(ob).filter((id) => id.startsWith('OPAQUE-')).length, opaque.length, name);
    for (const id of Object.keys(ob).filter((x) => !x.startsWith('OPAQUE-'))) {
      assert.equal(ob[id], blocked.includes(id) ? 'unproven' : 'sound', `${name}/${id}`);
    }
  }
});

test('夹具矩阵：masked 夹具的归因与见证矩阵', () => {
  const cases = [
    ['masked-baseline-by-crossns', ['NP103'], { NP103: 'controlled' }],
    ['masked-baseline-by-internet', ['NP104', 'NP105'], { NP104: 'masked', NP105: 'masked' }],
    ['masked-ports-by-crossns', ['NP103', 'NP106'], { NP103: 'controlled', NP106: 'masked' }],
    ['masked-udp-by-any', ['NP106', 'NP107'], { NP106: 'controlled', NP107: 'masked' }],
    ['multi-unsafe', ['NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108'], { NP103: 'controlled', NP104: 'controlled', NP105: 'controlled', NP106: 'masked', NP107: 'masked', NP108: 'controlled' }],
  ];
  for (const [name, codes, nec] of cases) {
    const r = auditOf(name);
    assert.equal(r.verdict, 'bypassable', name);
    assert.deepEqual(codesOf(name), codes, name);
    assert.deepEqual(Object.fromEntries(r.witnesses.map((w) => [w.code, w.witness.necessity])), nec, name);
    // 每条发现的 subject 与见证 rootDial 一致
    for (const f of r.findings) {
      const w = r.witnesses.find((x) => x.code === f.code);
      assert.equal(f.subject, w.witness.rootDial, `${name}/${f.code}`);
    }
    // 休眠的基线义务在 proof 里判 sound 并标注遮蔽
    if (name.startsWith('masked-baseline')) {
      const ob = Object.fromEntries(r.proof.obligations.map((o) => [o.id, o]));
      assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'sound', name);
      assert.equal(ob['P-DEFAULT-DENY-EGRESS'].status, 'sound', name);
      assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /缺口被遮蔽/, name);
      assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /缺口被遮蔽/, name);
    }
    assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null, name);
  }
  // masked-baseline-by-internet 的 NP104/NP105 都带 masked 归因且被隔离后仍复现
  const ws = auditOf('masked-baseline-by-internet').witnesses;
  assert.equal(ws[0].witness.rootDial, 'internet.ingress');
  assert.equal(ws[1].witness.rootDial, 'internet.egress');
  assert.equal(ws[0].witness.renderedPolicies, 20);
  assert.equal(ws[1].witness.renderedPolicies, 20);
});

test('夹具矩阵：unsafe-plus-opaque 同时有真实缺陷与弃权', () => {
  const r = auditOf('unsafe-plus-opaque');
  assert.equal(r.verdict, 'bypassable');
  assert.equal(r.proof.status, 'unsound');
  assert.deepEqual(r.opaqueDials, ['internet.ingress']);
  assert.deepEqual(codesOf('unsafe-plus-opaque'), ['NP105', 'NP108', 'NP111']);
  assert.deepEqual(r.witnesses.map((w) => w.code), ['NP105', 'NP108']);
  assert.equal(r.witnesses.every((w) => w.witness.necessity === 'controlled'), true);
  // opaque 阻塞的探针（NP101 / NP104）没有见证
  assert.equal(r.witnesses.some((w) => w.code === 'NP101' || w.code === 'NP104'), false);
  assert.equal(exitCodeForVerdict(r.verdict), 1);
  assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null);
});

test('夹具矩阵：受控 / 遮蔽归因可复现（resetDial / isolateDial 实测）', () => {
  const reachableOf = (policy, query) => {
    try {
      return evaluateReachability(topologyFor(policy), renderPolicies(policy), query).reachable;
    } catch (e) {
      // NP108：hostNetwork.allowed 复位后规范拓扑里不再有 monitoring/agent —— 端点消失，该流自然不可达
      if (e instanceof ScenarioError) return false;
      throw e;
    }
  };
  let controlled = 0;
  let masked = 0;
  for (const [name, policy] of parsed) {
    for (const w of collectWitnesses(policy)) {
      const root = w.witness.rootDial;
      assert.ok(DIAL_NAMES.includes(root), `${name}/${w.code}`);
      assert.equal(reachableOf(policy, w.witness.query), true, `${name}/${w.code} 原策略应可达`);
      if (w.witness.necessity === 'controlled') {
        controlled += 1;
        // 只把 own 改回默认值 → 该流不再可达
        assert.equal(reachableOf(resetDial(policy, root), w.witness.query), false, `${name}/${w.code} 受控归因失败`);
      } else {
        masked += 1;
        assert.equal(w.witness.necessity, 'masked', `${name}/${w.code}`);
        // 改回 own 后仍可达（被别的偏离 dial 遮蔽）
        assert.equal(reachableOf(resetDial(policy, root), w.witness.query), true, `${name}/${w.code} 应被遮蔽`);
        // 隔离其它偏离 dial 后独立复现
        const iso = isolateDial(policy, root);
        assert.equal(reachableOf(iso, w.witness.query), true, `${name}/${w.code} 隔离后应仍可达`);
        // 再改回 own → 不再可达
        assert.equal(reachableOf(resetDial(iso, root), w.witness.query), false, `${name}/${w.code} 隔离后改回 own 应不可达`);
      }
    }
  }
  assert.equal(controlled, 20);
  assert.equal(masked, 6);
  // 所有带 witnessKind 的规则码都在夹具矩阵里出现过
  const allCodes = new Set();
  for (const name of parsed.keys()) for (const w of auditOf(name).witnesses) allCodes.add(w.code);
  assert.deepEqual([...allCodes].sort(), Object.keys(KIND_OF_CODE).sort());
  assert.equal(RULES.filter((r) => r.witness === 'fixture').length, 9);
});
