// L2：见证搜索 —— 8 个专用流探针真跑参考渲染器 + 规范拓扑 + 求值器，受控 / 遮蔽归因。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  KIND_OF_CODE, ALL_DIALS, PROBE_QUERIES, isDeviant, resetDial, isolateDial, effectiveConfig, collectWitnesses,
} from '../src/witness.mjs';
import { validatePolicy, DEFAULTS, DIAL_NAMES } from '../src/policy.mjs';
import { RULES, RULES_BY_CODE, WITNESS_KINDS } from '../src/rules.mjs';
import { evaluateReachability } from '../src/engine.mjs';
import { renderPolicies } from '../src/render.mjs';
import { topologyFor } from '../src/topology.mjs';

const FIX = fileURLToPath(new URL('../examples/fixtures/', import.meta.url));
const fixture = (name) => validatePolicy(JSON.parse(readFileSync(`${FIX}${name}.json`, 'utf8')));
const pol = (over = {}) => validatePolicy({ schema: 'netpolproof.policy.v1', name: 'test', ...over });
const codesOf = (ws) => ws.map((w) => w.code);
const W_KEYS = ['kind', 'rootDial', 'necessity', 'query', 'reachable', 'exempt', 'egress', 'ingress', 'renderedPolicies', 'config'];
const SIDE_KEYS = ['applicable', 'selected', 'allowed', 'selectedBy', 'allowedBy'];

test('witness：KIND_OF_CODE 与规则表 witnessKind 一一对应，ALL_DIALS 等于 DIAL_NAMES', () => {
  assert.equal(ALL_DIALS, DIAL_NAMES);
  assert.deepEqual(Object.keys(KIND_OF_CODE), ['NP101', 'NP102', 'NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
  const kinds = [];
  for (const [code, kind] of Object.entries(KIND_OF_CODE)) {
    const rule = RULES_BY_CODE.get(code);
    assert.ok(rule, code);
    assert.equal(rule.witnessKind, kind, code);
    assert.equal(rule.breach, true, code);
    kinds.push(kind);
  }
  assert.deepEqual([...kinds].sort(), [...WITNESS_KINDS].sort());
  assert.equal(new Set(kinds).size, 8);
  // 带 witnessKind 的规则码恰好就是 KIND_OF_CODE 的 8 条；元层两条没有形态
  const withKind = RULES.filter((r) => r.witnessKind).map((r) => r.code);
  assert.deepEqual(withKind, Object.keys(KIND_OF_CODE));
  assert.equal(RULES_BY_CODE.get('NP111').witnessKind, null);
  assert.equal(RULES_BY_CODE.get('NP112').witnessKind, null);
});

test('witness：PROBE_QUERIES 每条规则码的流查询固定', () => {
  assert.deepEqual(PROBE_QUERIES, {
    NP101: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    NP102: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    NP103: { from: 'frontend/web', to: 'data/db', port: 5432, protocol: 'TCP' },
    NP104: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' },
    NP105: { from: 'data/db', to: 'attacker', port: 443, protocol: 'TCP' },
    NP106: { from: 'frontend/web', to: 'backend/api', port: 9090, protocol: 'TCP' },
    NP107: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' },
    NP108: { from: 'monitoring/agent', to: 'data/db', port: 5432, protocol: 'TCP' },
  });
  assert.deepEqual(Object.keys(PROBE_QUERIES), Object.keys(KIND_OF_CODE));
});

test('witness：isDeviant 对默认 / opaque / 缺失返回 false，对偏离返回 true，数组顺序敏感', () => {
  const strict = pol();
  for (const name of DIAL_NAMES) assert.equal(isDeviant(strict, name), false, name);
  // 缺失 dial 与 {} 都按默认值 → 不偏离
  assert.equal(isDeviant({}, 'baseline.ingress'), false);
  assert.equal(isDeviant({}, 'protocols.allowed'), false);
  // opaque 不算偏离（由证明层弃权）
  const op = pol({ baseline: { ingress: 'opaque' }, ports: { mode: 'opaque' }, protocols: { allowed: 'opaque' }, hostNetwork: { allowed: 'opaque' } });
  assert.equal(isDeviant(op, 'baseline.ingress'), false);
  assert.equal(isDeviant(op, 'ports.mode'), false);
  assert.equal(isDeviant(op, 'protocols.allowed'), false);
  assert.equal(isDeviant(op, 'hostNetwork.allowed'), false);
  // 各 dial 偏离
  assert.equal(isDeviant(pol({ baseline: { ingress: 'partial' } }), 'baseline.ingress'), true);
  assert.equal(isDeviant(pol({ baseline: { ingress: 'none' } }), 'baseline.ingress'), true);
  assert.equal(isDeviant(pol({ baseline: { ingress: 'partial' } }), 'baseline.egress'), false);
  assert.equal(isDeviant(pol({ baseline: { egress: 'partial' } }), 'baseline.egress'), true);
  assert.equal(isDeviant(pol({ isolation: { crossNamespace: 'allowed' } }), 'isolation.crossNamespace'), true);
  assert.equal(isDeviant(pol({ internet: { ingress: 'allowed' } }), 'internet.ingress'), true);
  assert.equal(isDeviant(pol({ internet: { egress: 'allowed' } }), 'internet.egress'), true);
  assert.equal(isDeviant(pol({ ports: { mode: 'any' } }), 'ports.mode'), true);
  assert.equal(isDeviant(pol({ protocols: { allowed: ['UDP'] } }), 'protocols.allowed'), true);
  assert.equal(isDeviant(pol({ protocols: { allowed: ['TCP', 'UDP'] } }), 'protocols.allowed'), true);
  assert.equal(isDeviant(pol({ hostNetwork: { allowed: true } }), 'hostNetwork.allowed'), true);
  // 数组比较按顺序：['UDP','TCP'] 与默认 ['TCP'] 不同 → 偏离；等长且同序才不偏离
  assert.equal(isDeviant(pol({ protocols: { allowed: ['TCP', 'UDP'] } }), 'protocols.allowed'), true);
  assert.equal(isDeviant(pol({ protocols: { allowed: ['UDP', 'TCP'] } }), 'protocols.allowed'), true);
  assert.equal(isDeviant({ protocols: { allowed: ['TCP'] } }, 'protocols.allowed'), false);
});

test('witness：resetDial / isolateDial / effectiveConfig 语义与不改输入', () => {
  const p = pol({
    baseline: { ingress: 'partial' },
    isolation: { crossNamespace: 'allowed' },
    ports: { mode: 'any' },
    protocols: { allowed: ['TCP', 'UDP'] },
    hostNetwork: { allowed: true },
  });
  const snap = JSON.stringify(p);

  // resetDial：只把指定 dial 改回默认，其余原样
  const r1 = resetDial(p, 'ports.mode');
  assert.equal(r1.ports.mode, 'exact');
  assert.equal(r1.isolation.crossNamespace, 'allowed');
  assert.deepEqual(r1.protocols.allowed, ['TCP', 'UDP']);
  assert.equal(r1.hostNetwork.allowed, true);
  assert.equal(r1.baseline.ingress, 'partial');
  assert.equal(JSON.stringify(p), snap);
  // 重置数组 dial 返回独立拷贝
  const r2 = resetDial(p, 'protocols.allowed');
  assert.deepEqual(r2.protocols.allowed, ['TCP']);
  r2.protocols.allowed.push('SCTP');
  assert.deepEqual(DEFAULTS['protocols.allowed'], ['TCP']);
  assert.deepEqual(p.protocols.allowed, ['TCP', 'UDP']);
  // 重置 bool dial
  assert.equal(resetDial(p, 'hostNetwork.allowed').hostNetwork.allowed, false);

  // isolateDial：只保留 own 的偏离，其余全部复位
  const iso = isolateDial(p, 'ports.mode');
  assert.equal(iso.ports.mode, 'any');
  assert.equal(iso.baseline.ingress, 'cluster');
  assert.equal(iso.baseline.egress, 'cluster');
  assert.equal(iso.isolation.crossNamespace, 'denied');
  assert.equal(iso.internet.ingress, 'blocked');
  assert.equal(iso.internet.egress, 'blocked');
  assert.deepEqual(iso.protocols.allowed, ['TCP']);
  assert.equal(iso.hostNetwork.allowed, false);
  assert.equal(JSON.stringify(p), snap);
  // 隔离默认 dial 本身 → 全默认
  const isoDef = isolateDial(p, 'baseline.egress');
  assert.equal(isDeviant(isoDef, 'baseline.egress'), false);
  for (const name of DIAL_NAMES) assert.equal(isDeviant(isoDef, name), false, name);
  // 隔离数组 dial 保留其偏离值
  const isoArr = isolateDial(p, 'protocols.allowed');
  assert.deepEqual(isoArr.protocols.allowed, ['TCP', 'UDP']);
  assert.equal(isoArr.ports.mode, 'exact');
  assert.equal(isoArr.hostNetwork.allowed, false);

  // effectiveConfig：opaque / 缺失按默认值，返回深拷贝
  const ec = effectiveConfig(p);
  assert.deepEqual(Object.keys(ec), DIAL_NAMES);
  assert.equal(ec['ports.mode'], 'any');
  assert.deepEqual(ec['protocols.allowed'], ['TCP', 'UDP']);
  ec['protocols.allowed'].push('SCTP');
  assert.deepEqual(p.protocols.allowed, ['TCP', 'UDP']);
  const op = pol({ baseline: { ingress: 'opaque' }, ports: { mode: 'opaque' }, protocols: { allowed: 'opaque' }, hostNetwork: { allowed: 'opaque' } });
  const ecOp = effectiveConfig(op);
  assert.equal(ecOp['baseline.ingress'], 'cluster');
  assert.equal(ecOp['ports.mode'], 'exact');
  assert.deepEqual(ecOp['protocols.allowed'], ['TCP']);
  assert.equal(ecOp['hostNetwork.allowed'], false);
  // 改返回的数组不污染 DEFAULTS
  ecOp['protocols.allowed'].push('UDP');
  assert.deepEqual(DEFAULTS['protocols.allowed'], ['TCP']);
});

test('witness：默认严格策略与 opaque 策略无见证；相关 dial 为 opaque 时跳过探针', () => {
  assert.deepEqual(collectWitnesses(pol()), []);
  assert.deepEqual(collectWitnesses(pol({ baseline: { ingress: 'cluster', egress: 'cluster' }, isolation: { crossNamespace: 'denied' }, internet: { ingress: 'blocked', egress: 'blocked' }, ports: { mode: 'exact' }, protocols: { allowed: ['TCP'] }, hostNetwork: { allowed: false } })), []);
  // opaque 策略：所有相关 dial 都是 opaque 或未偏离 → 无见证
  assert.deepEqual(collectWitnesses(fixture('np111-opaque-baseline')), []);
  assert.deepEqual(collectWitnesses(fixture('np111-opaque-crossns')), []);
  assert.deepEqual(collectWitnesses(fixture('np111-opaque-multi')), []);
  // protocols.allowed opaque + ports.mode=any → 只跳过 NP107，NP106 仍出见证
  {
    const ws = collectWitnesses(pol({ protocols: { allowed: 'opaque' }, ports: { mode: 'any' } }));
    assert.deepEqual(codesOf(ws), ['NP106']);
    assert.equal(ws[0].witness.necessity, 'controlled');
  }
  // ports.mode opaque + protocols.allowed=['TCP','UDP'] → 只跳过 NP106，NP107 仍出见证
  {
    const ws = collectWitnesses(pol({ ports: { mode: 'opaque' }, protocols: { allowed: ['TCP', 'UDP'] } }));
    assert.deepEqual(codesOf(ws), ['NP107']);
    assert.equal(ws[0].witness.necessity, 'controlled');
    assert.equal(ws[0].witness.renderedPolicies, 16);
  }
  // baseline.ingress opaque 会跳过 NP101（relevant 含 baseline.ingress），但不影响 NP102
  {
    const ws = collectWitnesses(pol({ baseline: { ingress: 'opaque', egress: 'partial' } }));
    assert.deepEqual(codesOf(ws), ['NP102']);
    assert.equal(ws[0].witness.necessity, 'controlled');
  }
  // internet.ingress opaque 会跳过 NP101（relevant 含 internet.ingress），但不影响 NP102
  {
    const ws = collectWitnesses(pol({ baseline: { ingress: 'partial', egress: 'partial' }, internet: { ingress: 'opaque' } }));
    assert.deepEqual(codesOf(ws), ['NP102']);
  }
  // internet.egress opaque 会跳过 NP102，但不影响 NP101
  {
    const ws = collectWitnesses(pol({ baseline: { ingress: 'partial', egress: 'partial' }, internet: { egress: 'opaque' } }));
    assert.deepEqual(codesOf(ws), ['NP101']);
  }
  // isolation.crossNamespace opaque 会跳过 NP101/NP102（relevant 含它），但 NP103 的 own 也是 opaque → 无见证
  assert.deepEqual(collectWitnesses(pol({ baseline: { ingress: 'partial', egress: 'partial' }, isolation: { crossNamespace: 'opaque' } })), []);
});

test('witness：8 个单缺陷探针的见证内容（根因 dial、受控归因、观测字段、message）', () => {
  const cases = [
    ['np101-missing-default-deny-ingress-none', 'NP101', 'baseline.ingress', 12, 'none', /frontend\/web 没有被任何 Ingress 策略选中（baseline\.ingress=none）/, { egress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] }, ingress: { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] } }],
    ['np101-missing-default-deny-ingress-partial', 'NP101', 'baseline.ingress', 14, 'partial', /baseline\.ingress=partial/, null],
    ['np102-missing-default-deny-egress-none', 'NP102', 'baseline.egress', 12, 'none', /data\/db 没有被任何 Egress 策略选中（baseline\.egress=none）/, { egress: { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] }, ingress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] } }],
    ['np102-missing-default-deny-egress-partial', 'NP102', 'baseline.egress', 15, 'partial', /baseline\.egress=partial/, null],
    ['np103-cross-namespace-allowed', 'NP103', 'isolation.crossNamespace', 24, 'allowed', /allow-cross-ns-egress \/ allow-cross-ns-ingress/, { egress: { applicable: true, selected: true, allowed: true, selectedBy: ['frontend/default-deny-egress', 'frontend/allow-web-to-api-egress', 'frontend/allow-cross-ns-egress'], allowedBy: ['frontend/allow-cross-ns-egress[0]'] }, ingress: { applicable: true, selected: true, allowed: true, selectedBy: ['data/default-deny-ingress', 'data/allow-api-to-db-ingress', 'data/allow-cross-ns-ingress'], allowedBy: ['data/allow-cross-ns-ingress[0]'] } }],
    ['np104-internet-ingress-allowed', 'NP104', 'internet.ingress', 20, 'allowed', /allow-internet-ingress（ipBlock 0\.0\.0\.0\/0，except 10\.244\.0\.0\/16）放行了公网地址 203\.0\.113\.10/, { egress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] }, ingress: { applicable: true, selected: true, allowed: true, selectedBy: ['frontend/default-deny-ingress', 'frontend/allow-internet-ingress'], allowedBy: ['frontend/allow-internet-ingress[0]'] } }],
    ['np105-internet-egress-allowed', 'NP105', 'internet.egress', 20, 'allowed', /allow-internet-egress（ipBlock 0\.0\.0\.0\/0，except 10\.244\.0\.0\/16）放行了集群内 Pod 到公网 203\.0\.113\.10:443/, { egress: { applicable: true, selected: true, allowed: true, selectedBy: ['data/default-deny-egress', 'data/allow-internet-egress'], allowedBy: ['data/allow-internet-egress[0]'] }, ingress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [] } }],
    ['np106-all-ports-on-app-path', 'NP106', 'ports.mode', 16, 'any', /省略 ports 字段，路径端口 8080 之外的 metrics 端口 9090 也被放行/, { egress: { applicable: true, selected: true, allowed: true, selectedBy: ['frontend/default-deny-egress', 'frontend/allow-web-to-api-egress'], allowedBy: ['frontend/allow-web-to-api-egress[0]'] }, ingress: { applicable: true, selected: true, allowed: true, selectedBy: ['backend/default-deny-ingress', 'backend/allow-web-to-api-ingress', 'backend/allow-prometheus-to-api-ingress'], allowedBy: ['backend/allow-web-to-api-ingress[0]'] } }],
    ['np107-udp-protocol-allowed', 'NP107', 'protocols.allowed', 16, 'UDP', /protocols\.allowed=\[TCP, UDP\] 含 UDP，allow-api-to-dns-egress \/ allow-api-to-dns-ingress 在 53 端口同时渲染了 UDP 条目/, { egress: { applicable: true, selected: true, allowed: true, selectedBy: ['backend/default-deny-egress', 'backend/allow-api-to-db-egress', 'backend/allow-api-to-dns-egress'], allowedBy: ['backend/allow-api-to-dns-egress[0]'] }, ingress: { applicable: true, selected: true, allowed: true, selectedBy: ['data/default-deny-ingress', 'data/allow-api-to-dns-ingress'], allowedBy: ['data/allow-api-to-dns-ingress[0]'] } }],
    ['np107-udp-only', 'NP107', 'protocols.allowed', 16, 'UDP', /protocols\.allowed=\[UDP\] 含 UDP/, null],
    ['np108-host-network-bypass', 'NP108', 'hostNetwork.allowed', 16, 'true', /可达且 exempt=host-network：hostNetwork\.allowed=true，hostNetwork Pod（节点 IP 10\.0\.0\.5）的流量不受 NetworkPolicy 约束/, { egress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true }, ingress: { applicable: false, selected: false, allowed: true, selectedBy: [], allowedBy: [], exempt: true } }],
  ];
  for (const [file, code, root, rp, cfg, msgRe, sides] of cases) {
    const ws = collectWitnesses(fixture(file));
    assert.deepEqual(codesOf(ws), [code], file);
    const w = ws[0];
    assert.equal(w.witness.kind, KIND_OF_CODE[code], file);
    assert.equal(w.witness.rootDial, root, file);
    assert.equal(w.witness.necessity, 'controlled', file);
    assert.deepEqual(w.witness.query, PROBE_QUERIES[code], file);
    assert.equal(w.witness.reachable, true, file);
    assert.equal(w.witness.renderedPolicies, rp, file);
    const expectedCfg = code === 'NP108' ? true : code === 'NP107' ? (file === 'np107-udp-only' ? ['UDP'] : ['TCP', 'UDP']) : cfg;
    if (Array.isArray(expectedCfg)) assert.deepEqual(w.witness.config[root], expectedCfg, file);
    else assert.equal(w.witness.config[root], expectedCfg, file);
    assert.match(w.message, msgRe, file);
    if (code === 'NP108') {
      assert.equal(w.witness.exempt, 'host-network', file);
    } else {
      assert.equal(w.witness.exempt, null, file);
      assert.equal(w.witness.egress.exempt, undefined, file);
    }
    if (sides) {
      assert.deepEqual(w.witness.egress, sides.egress, `${file} egress`);
      assert.deepEqual(w.witness.ingress, sides.ingress, `${file} ingress`);
    }
  }
});

test('witness：masked 归因 —— 被其它偏离 dial 遮蔽时隔离后独立复现', () => {
  // masked-baseline-by-crossns：基线缺口被 crossNamespace=allowed 遮蔽 → 只出 NP103（controlled）
  {
    const ws = collectWitnesses(fixture('masked-baseline-by-crossns'));
    assert.deepEqual(codesOf(ws), ['NP103']);
    assert.equal(ws[0].witness.necessity, 'controlled');
    assert.equal(ws[0].witness.renderedPolicies, 21);
  }
  // masked-baseline-by-internet：两条基线缺口被互联网放行遮蔽 → NP104 / NP105 都是 masked
  {
    const ws = collectWitnesses(fixture('masked-baseline-by-internet'));
    assert.deepEqual(codesOf(ws), ['NP104', 'NP105']);
    for (const w of ws) {
      assert.equal(w.witness.necessity, 'masked', w.code);
      assert.equal(w.witness.renderedPolicies, 20, w.code);
      // 见证记录的是隔离后的策略配置：baseline 已复位为 cluster
      assert.equal(w.witness.config['baseline.ingress'], 'cluster', w.code);
      assert.equal(w.witness.config['baseline.egress'], 'cluster', w.code);
    }
    assert.equal(ws[0].witness.rootDial, 'internet.ingress');
    assert.equal(ws[0].witness.config['internet.ingress'], 'allowed');
    assert.equal(ws[0].witness.config['internet.egress'], 'blocked');
    assert.equal(ws[1].witness.rootDial, 'internet.egress');
    assert.equal(ws[1].witness.config['internet.egress'], 'allowed');
    assert.equal(ws[1].witness.config['internet.ingress'], 'blocked');
  }
  // masked-ports-by-crossns：NP103 controlled（策略原样），NP106 masked（隔离后 ports.mode=any、crossNamespace 复位 denied）
  {
    const ws = collectWitnesses(fixture('masked-ports-by-crossns'));
    assert.deepEqual(codesOf(ws), ['NP103', 'NP106']);
    assert.equal(ws[0].witness.necessity, 'controlled');
    assert.equal(ws[0].witness.renderedPolicies, 24);
    assert.equal(ws[0].witness.config['ports.mode'], 'any');
    assert.equal(ws[1].witness.necessity, 'masked');
    assert.equal(ws[1].witness.rootDial, 'ports.mode');
    assert.equal(ws[1].witness.renderedPolicies, 16);
    assert.equal(ws[1].witness.config['isolation.crossNamespace'], 'denied');
    assert.equal(ws[1].witness.config['ports.mode'], 'any');
  }
  // masked-udp-by-any：NP106 controlled（策略原样，protocols 仍含 UDP），NP107 masked（隔离后 ports.mode 复位 exact）
  {
    const ws = collectWitnesses(fixture('masked-udp-by-any'));
    assert.deepEqual(codesOf(ws), ['NP106', 'NP107']);
    assert.equal(ws[0].witness.necessity, 'controlled');
    assert.equal(ws[0].witness.renderedPolicies, 16);
    assert.deepEqual(ws[0].witness.config['protocols.allowed'], ['TCP', 'UDP']);
    assert.equal(ws[1].witness.necessity, 'masked');
    assert.equal(ws[1].witness.rootDial, 'protocols.allowed');
    assert.equal(ws[1].witness.renderedPolicies, 16);
    assert.equal(ws[1].witness.config['ports.mode'], 'exact');
    assert.deepEqual(ws[1].witness.config['protocols.allowed'], ['TCP', 'UDP']);
  }
  // multi-unsafe：6 条见证，NP106 / NP107 masked，其余 controlled；masked 的见证配置是隔离后的
  {
    const ws = collectWitnesses(fixture('multi-unsafe'));
    assert.deepEqual(codesOf(ws), ['NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108']);
    assert.deepEqual(ws.map((w) => w.witness.necessity), ['controlled', 'controlled', 'controlled', 'masked', 'masked', 'controlled']);
    for (const w of ws) {
      if (w.witness.necessity === 'controlled') {
        assert.equal(w.witness.renderedPolicies, 29, w.code);
        assert.equal(w.witness.config['ports.mode'], 'any', w.code);
        assert.equal(w.witness.config['hostNetwork.allowed'], true, w.code);
      } else {
        assert.equal(w.witness.renderedPolicies, 16, w.code);
        assert.equal(w.witness.config['baseline.ingress'], 'cluster', w.code);
        assert.equal(w.witness.config['isolation.crossNamespace'], 'denied', w.code);
        assert.equal(w.witness.config['hostNetwork.allowed'], false, w.code);
      }
    }
    assert.equal(ws.find((w) => w.code === 'NP106').witness.config['ports.mode'], 'any');
    assert.deepEqual(ws.find((w) => w.code === 'NP106').witness.config['protocols.allowed'], ['TCP']);
    assert.equal(ws.find((w) => w.code === 'NP107').witness.config['ports.mode'], 'exact');
    assert.deepEqual(ws.find((w) => w.code === 'NP107').witness.config['protocols.allowed'], ['TCP', 'UDP']);
  }
  // unsafe-plus-opaque：opaque 的 internet.ingress 相关探针被跳过；NP105 / NP108 controlled，渲染 18 条
  {
    const ws = collectWitnesses(fixture('unsafe-plus-opaque'));
    assert.deepEqual(codesOf(ws), ['NP105', 'NP108']);
    for (const w of ws) {
      assert.equal(w.witness.necessity, 'controlled');
      assert.equal(w.witness.renderedPolicies, 18);
      assert.equal(w.witness.config['internet.ingress'], 'blocked');
      assert.equal(w.witness.config['internet.egress'], 'allowed');
    }
  }
});

test('witness：见证键序固定，且见证观测可用同一策略重跑求值器复现', () => {
  const names = [
    'np101-missing-default-deny-ingress-partial', 'np102-missing-default-deny-egress-partial', 'np103-cross-namespace-allowed',
    'np104-internet-ingress-allowed', 'np105-internet-egress-allowed', 'np106-all-ports-on-app-path', 'np107-udp-protocol-allowed',
    'np108-host-network-bypass', 'masked-baseline-by-internet', 'masked-ports-by-crossns', 'masked-udp-by-any', 'multi-unsafe', 'unsafe-plus-opaque',
  ];
  let seen = 0;
  for (const name of names) {
    const policy = fixture(name);
    const ws = collectWitnesses(policy);
    assert.ok(ws.length > 0, name);
    for (const w of ws) {
      seen += 1;
      assert.deepEqual(Object.keys(w), ['code', 'message', 'witness'], name);
      assert.deepEqual(Object.keys(w.witness), W_KEYS, `${name}/${w.code}`);
      assert.deepEqual(Object.keys(w.witness.config), DIAL_NAMES, `${name}/${w.code}`);
      for (const side of ['egress', 'ingress']) {
        const keys = Object.keys(w.witness[side]);
        assert.deepEqual(keys.slice(0, 5), SIDE_KEYS, `${name}/${w.code}/${side}`);
        if (w.code === 'NP108') assert.deepEqual(keys, [...SIDE_KEYS, 'exempt'], `${name}/${w.code}/${side}`);
      }
      // 可复现：按见证的归因形态选策略（masked 用隔离后的策略），重跑渲染器 + 拓扑 + 求值器应得同样观测
      const evalPolicy = w.witness.necessity === 'masked' ? isolateDial(policy, w.witness.rootDial) : policy;
      const manifest = renderPolicies(evalPolicy);
      assert.equal(manifest.length, w.witness.renderedPolicies, `${name}/${w.code}`);
      const res = evaluateReachability(topologyFor(evalPolicy), manifest, w.witness.query);
      assert.equal(res.reachable, w.witness.reachable, `${name}/${w.code}`);
      assert.equal(res.exempt, w.witness.exempt, `${name}/${w.code}`);
      assert.deepEqual(res.egress, w.witness.egress, `${name}/${w.code} egress`);
      assert.deepEqual(res.ingress, w.witness.ingress, `${name}/${w.code} ingress`);
    }
  }
  assert.equal(seen, 22);
});

test('witness：未知 dial 名 resetDial / isolateDial 抛错', () => {
  const p = pol();
  for (const bad of ['baseline', 'nope', 'baseline.nope', '', 'protocols.allowed ', 'Protocols.allowed']) {
    assert.throws(() => resetDial(p, bad), /未知 dial/, bad);
    assert.throws(() => isolateDial(p, bad), /未知 dial/, bad);
  }
  assert.throws(() => resetDial(p, 'nope'), new RegExp('未知 dial：nope'));
  assert.throws(() => isolateDial(p, 'x.y'), /未知 dial：x\.y/);
});
