// L0：规则表 / 结论 / 错误 / 版本 的单元测试。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from '../src/rules.mjs';
import {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from '../src/verdict.mjs';
import {
  UsageError, PolicyError, ManifestError, ScenarioError, ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO,
} from '../src/errors.mjs';
import { VERSION } from '../src/version.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

test('规则表：10 条规则码按 NP101..NP112 登记，层级与严重度合法', () => {
  assert.equal(RULES.length, 10);
  assert.deepEqual(RULES.map((r) => r.code), ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108', 'NP111', 'NP112']);
  assert.deepEqual(LAYERS, ['baseline', 'isolation', 'internet', 'ports', 'protocol', 'hostnet', 'meta']);
  assert.deepEqual(RULES.map((r) => r.severity), ['critical', 'error', 'critical', 'critical', 'error', 'error', 'error', 'critical', 'unproven', 'unproven']);
  assert.deepEqual(RULES.map((r) => r.layer), ['baseline', 'baseline', 'isolation', 'internet', 'internet', 'ports', 'protocol', 'hostnet', 'meta', 'meta']);
  for (const r of RULES) {
    assert.equal(LAYERS.includes(r.layer), true, `${r.code} 的层级 ${r.layer}`);
    assert.equal(SEVERITIES.includes(r.severity), true, `${r.code} 的严重度 ${r.severity}`);
    assert.equal(typeof r.title, 'string', r.code);
    assert.equal(r.title.length > 0, true, r.code);
    assert.equal(r.summary.length >= 20, true, `${r.code} 的 summary 过短`);
    assert.equal(RULES_BY_CODE.get(r.code), r, `${r.code} 的映射不是规则对象本身`);
    assert.equal(RULE_ORDER.get(r.code), RULES.indexOf(r), `${r.code} 的序号`);
  }
  assert.equal(RULE_ORDER.get('NP101'), 0);
  assert.equal(RULE_ORDER.get('NP112'), 9);
});

test('规则表：层级分布（baseline/isolation/internet/ports/protocol/hostnet/meta）与 meta 只放弃权', () => {
  const count = (layer) => RULES.filter((r) => r.layer === layer).length;
  assert.equal(count('baseline'), 2);
  assert.equal(count('isolation'), 1);
  assert.equal(count('internet'), 2);
  assert.equal(count('ports'), 1);
  assert.equal(count('protocol'), 1);
  assert.equal(count('hostnet'), 1);
  assert.equal(count('meta'), 2);
  for (const r of RULES) {
    if (r.layer === 'meta') assert.equal(r.severity, 'unproven', r.code);
    else assert.equal(r.severity === 'unproven', false, r.code);
  }
  assert.deepEqual(RULES.filter((r) => r.layer === 'meta').map((r) => r.code), ['NP111', 'NP112']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'baseline').map((r) => r.code), ['NP101', 'NP102']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'internet').map((r) => r.code), ['NP104', 'NP105']);
});

test('规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码', () => {
  assert.deepEqual([...BREACH_CODES].sort(), ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  assert.equal(BREACH_CODES.has('NP111'), false);
  assert.equal(BREACH_CODES.has('NP112'), false);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  for (const r of RULES) {
    if (r.breach) assert.equal(BREACH_CODES.has(r.code), true, r.code);
  }
});

test('规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复', () => {
  assert.equal(new Set(WITNESS_KINDS).size, WITNESS_KINDS.length);
  const fromRules = RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind);
  assert.deepEqual([...WITNESS_KINDS].sort(), [...fromRules].sort());
  assert.equal(WITNESS_KINDS.length, 8);
  for (const r of RULES) {
    if (r.witnessKind) {
      assert.equal(r.witness, 'fixture', `${r.code} 带形态却不由夹具触发`);
      assert.equal(r.breach, true, `${r.code} 带形态却不是 breach`);
    }
  }
  assert.equal(RULES.find((r) => r.code === 'NP111').witness, 'fixture');
  assert.equal(RULES.find((r) => r.code === 'NP112').witness, 'mutation');
});

test('规则表：LAYER_LABELS 覆盖每个层级且含中文说明', () => {
  for (const layer of LAYERS) {
    const label = LAYER_LABELS[layer];
    assert.equal(typeof label, 'string', layer);
    assert.equal(label.includes(' —— '), true, `${layer} 的标签缺少 —— 说明`);
    assert.equal(label.split(' —— ')[1].trim().length >= 8, true, `${layer} 的说明过短`);
  }
  assert.equal(LAYER_LABELS.baseline.split(' —— ')[0], '基线层');
  assert.equal(LAYER_LABELS.isolation.split(' —— ')[0], '隔离层');
  assert.equal(LAYER_LABELS.internet.split(' —— ')[0], '边界层');
  assert.equal(LAYER_LABELS.ports.split(' —— ')[0], '端口层');
  assert.equal(LAYER_LABELS.protocol.split(' —— ')[0], '协议层');
  assert.equal(LAYER_LABELS.hostnet.split(' —— ')[0], '宿主网络层');
  assert.equal(LAYER_LABELS.meta.split(' —— ')[0], '元层');
});

test('finding：未登记的规则码抛错', () => {
  assert.throws(() => finding('NP999', 'x', 'y'), /未登记的规则码：NP999/);
  assert.throws(() => finding('', 'x', 'y'), /未登记的规则码/);
  assert.doesNotThrow(() => finding('NP101', 'x', 'y'));
});

test('finding：带 witness 才出现 witness 键，字段与规则表一致', () => {
  const plain = finding('NP104', 'internet.ingress', '互联网入向被放行');
  assert.deepEqual(Object.keys(plain), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal('witness' in plain, false);
  assert.equal(plain.code, 'NP104');
  assert.equal(plain.layer, 'internet');
  assert.equal(plain.severity, 'critical');
  assert.equal(plain.title, 'internet-ingress-allowed');
  assert.equal(plain.subject, 'internet.ingress');
  const w = { kind: 'internet-ingress-allowed' };
  const withW = finding('NP102', 'baseline.egress', 'msg', w);
  assert.deepEqual(Object.keys(withW), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.equal(withW.witness, w);
  assert.equal(withW.severity, 'error');
  assert.equal(withW.layer, 'baseline');
});

test('verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）', () => {
  assert.equal(effectOfSeverity('critical'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('error'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('unproven'), VERDICTS.UNPROVEN);
  assert.equal(effectOfSeverity('warning'), null);
  assert.equal(effectOfSeverity('nonsense'), null);
});

test('verdict：verdictFromFindings 优先级 bypassable > unproven > sound', () => {
  assert.equal(verdictFromFindings([]), VERDICTS.SOUND);
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), VERDICTS.SOUND);
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), VERDICTS.UNPROVEN);
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'unproven' }]), VERDICTS.UNPROVEN);
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), VERDICTS.BYPASSABLE);
  assert.equal(verdictFromFindings([{ severity: 'error' }, { severity: 'unproven' }]), VERDICTS.BYPASSABLE);
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }]), VERDICTS.BYPASSABLE);
});

test('verdict：exitCodeForVerdict 与未知结论回落 2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('bypassable'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('unknown'), EXIT_CODES.USAGE);
  assert.equal(exitCodeForVerdict(undefined), 2);
  assert.equal(EXIT_CODES.SOUND, 0);
  assert.equal(EXIT_CODES.BYPASSABLE, 1);
  assert.equal(EXIT_CODES.USAGE, 2);
  assert.equal(EXIT_CODES.UNPROVEN, 3);
});

test('verdict：combineProofStatuses 合成顺序 unsound > unproven > sound', () => {
  assert.equal(combineProofStatuses([]), 'sound');
  assert.equal(combineProofStatuses(['sound', 'sound']), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound']), 'unsound');
  assert.equal(combineProofStatuses(['unsound', 'unproven', 'sound']), 'unsound');
  assert.equal(combineProofStatuses(['warning']), 'sound');
});

test('errors：四类错误的 name 与 code', () => {
  const u = new UsageError('u');
  assert.equal(u.name, 'UsageError');
  assert.equal(u.code, ERR_USAGE);
  assert.equal(u instanceof Error, true);
  const p = new PolicyError('p');
  assert.equal(p.name, 'PolicyError');
  assert.equal(p.code, ERR_POLICY);
  assert.equal(p instanceof Error, true);
  const m = new ManifestError('m');
  assert.equal(m.name, 'ManifestError');
  assert.equal(m.code, ERR_MANIFEST);
  assert.equal(m instanceof Error, true);
  const s = new ScenarioError('s');
  assert.equal(s.name, 'ScenarioError');
  assert.equal(s.code, ERR_SCENARIO);
  assert.equal(s instanceof Error, true);
  assert.equal(ERR_USAGE, 'ERR_USAGE');
  assert.equal(ERR_POLICY, 'ERR_POLICY');
  assert.equal(ERR_MANIFEST, 'ERR_MANIFEST');
  assert.equal(ERR_SCENARIO, 'ERR_SCENARIO');
});

test('version：VERSION 与 package.json 一致', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  assert.equal(VERSION, '0.1.0');
});
