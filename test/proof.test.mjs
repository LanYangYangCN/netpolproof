// L2：结构证明 —— 8 条义务的 sound / unsound / unproven / 遮蔽判据，只读 dial 不构造流查询。
import test from 'node:test';
import assert from 'node:assert/strict';
import { provePolicy } from '../src/proof.mjs';
import { validatePolicy } from '../src/policy.mjs';

const pol = (over = {}) => validatePolicy({ schema: 'netpolproof.policy.v1', name: 'test', ...over });
const OBLIGATION_IDS = [
  'P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED', 'P-INTERNET-INGRESS-BLOCKED',
  'P-INTERNET-EGRESS-BLOCKED', 'P-PORTS-EXACT', 'P-UDP-DENIED', 'P-HOSTNET-DENIED',
];
const byId = (proof) => Object.fromEntries(proof.obligations.map((o) => [o.id, o]));

test('proof：默认严格策略 8 条义务全 sound，status sound，opaqueDials 空', () => {
  const p = provePolicy(pol());
  assert.equal(p.status, 'sound');
  assert.deepEqual(p.opaqueDials, []);
  assert.deepEqual(p.obligations.map((o) => o.id), OBLIGATION_IDS);
  for (const o of p.obligations) {
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.claim, 'string');
    assert.ok(o.claim.length > 10, `${o.id} 应有主张说明`);
    assert.equal(typeof o.detail, 'string');
    assert.ok(o.detail.length > 5, `${o.id} 应有细节`);
  }
  // 每一条义务都有真实 claim / detail，不是占位
  assert.match(byId(p)['P-DEFAULT-DENY-INGRESS'].detail, /baseline\.ingress=cluster/);
  assert.match(byId(p)['P-DEFAULT-DENY-EGRESS'].detail, /baseline\.egress=cluster/);
  assert.match(byId(p)['P-CROSS-NS-DENIED'].detail, /isolation\.crossNamespace=denied/);
  assert.match(byId(p)['P-INTERNET-INGRESS-BLOCKED'].detail, /internet\.ingress=blocked/);
  assert.match(byId(p)['P-INTERNET-EGRESS-BLOCKED'].detail, /internet\.egress=blocked/);
  assert.match(byId(p)['P-PORTS-EXACT'].detail, /ports\.mode=exact/);
  assert.match(byId(p)['P-UDP-DENIED'].detail, /protocols\.allowed=\[TCP\]：不含 UDP/);
  assert.match(byId(p)['P-HOSTNET-DENIED'].detail, /hostNetwork\.allowed=false/);
});

test('proof：各 dial 偏离 → 对应义务 unsound 且其余义务 sound', () => {
  const cases = [
    [{ baseline: { ingress: 'none' } }, 'P-DEFAULT-DENY-INGRESS', /baseline\.ingress=none/],
    [{ baseline: { ingress: 'partial' } }, 'P-DEFAULT-DENY-INGRESS', /baseline\.ingress=partial/],
    [{ baseline: { egress: 'none' } }, 'P-DEFAULT-DENY-EGRESS', /baseline\.egress=none/],
    [{ baseline: { egress: 'partial' } }, 'P-DEFAULT-DENY-EGRESS', /baseline\.egress=partial/],
    [{ isolation: { crossNamespace: 'allowed' } }, 'P-CROSS-NS-DENIED', /isolation\.crossNamespace=allowed/],
    [{ internet: { ingress: 'allowed' } }, 'P-INTERNET-INGRESS-BLOCKED', /internet\.ingress=allowed/],
    [{ internet: { egress: 'allowed' } }, 'P-INTERNET-EGRESS-BLOCKED', /internet\.egress=allowed/],
    [{ ports: { mode: 'any' } }, 'P-PORTS-EXACT', /ports\.mode=any/],
    [{ protocols: { allowed: ['UDP'] } }, 'P-UDP-DENIED', /protocols\.allowed=\[UDP\] 含 UDP/],
    [{ protocols: { allowed: ['TCP', 'UDP'] } }, 'P-UDP-DENIED', /protocols\.allowed=\[TCP, UDP\] 含 UDP/],
    [{ hostNetwork: { allowed: true } }, 'P-HOSTNET-DENIED', /hostNetwork\.allowed=true/],
  ];
  for (const [over, id, re] of cases) {
    const p = provePolicy(pol(over));
    assert.equal(p.status, 'unsound', JSON.stringify(over));
    assert.deepEqual(p.opaqueDials, []);
    const ob = byId(p);
    assert.equal(ob[id].status, 'unsound', `${JSON.stringify(over)} → ${id}`);
    assert.match(ob[id].detail, re);
    for (const other of OBLIGATION_IDS) {
      if (other !== id) assert.equal(ob[other].status, 'sound', `${JSON.stringify(over)} 的 ${other} 应保持 sound`);
    }
  }
});

test('proof：baseline 缺口被跨命名空间 / 互联网放行遮蔽时判 sound 并在 detail 标注', () => {
  // baseline.ingress/egress 偏离 + isolation.crossNamespace=allowed：两条基线义务被遮蔽
  {
    const p = provePolicy(pol({ baseline: { ingress: 'partial', egress: 'partial' }, isolation: { crossNamespace: 'allowed' } }));
    const ob = byId(p);
    assert.equal(p.status, 'unsound'); // 只有 P-CROSS-NS-DENIED 是 unsound
    assert.equal(ob['P-CROSS-NS-DENIED'].status, 'unsound');
    for (const id of ['P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS']) {
      assert.equal(ob[id].status, 'sound', id);
      assert.match(ob[id].detail, /缺口被遮蔽/);
      assert.match(ob[id].detail, /NP103/);
      assert.match(ob[id].detail, /isolation\.crossNamespace=allowed/);
    }
    for (const id of ['P-INTERNET-INGRESS-BLOCKED', 'P-INTERNET-EGRESS-BLOCKED', 'P-PORTS-EXACT', 'P-UDP-DENIED', 'P-HOSTNET-DENIED']) {
      assert.equal(ob[id].status, 'sound', id);
    }
  }
  // baseline 偏离 + internet.ingress=allowed：入向基线被 NP104 遮蔽，出向基线仍是 unsound
  {
    const p = provePolicy(pol({ baseline: { ingress: 'none', egress: 'none' }, internet: { ingress: 'allowed' } }));
    const ob = byId(p);
    assert.equal(p.status, 'unsound');
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /缺口被遮蔽/);
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /NP104/);
    assert.equal(ob['P-INTERNET-INGRESS-BLOCKED'].status, 'unsound');
    assert.equal(ob['P-DEFAULT-DENY-EGRESS'].status, 'unsound');
    assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /baseline\.egress=none/);
  }
  // baseline 偏离 + internet.egress=allowed：出向基线被 NP105 遮蔽
  {
    const p = provePolicy(pol({ baseline: { ingress: 'partial', egress: 'partial' }, internet: { egress: 'allowed' } }));
    const ob = byId(p);
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'unsound');
    assert.equal(ob['P-DEFAULT-DENY-EGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /缺口被遮蔽/);
    assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /NP105/);
    assert.equal(ob['P-INTERNET-EGRESS-BLOCKED'].status, 'unsound');
  }
  // baseline 偏离 + internet.ingress/egress 都 allowed：入向被 NP104 遮蔽（先判 crossNamespace，再判 internet.ingress）
  {
    const p = provePolicy(pol({ baseline: { ingress: 'partial', egress: 'partial' }, internet: { ingress: 'allowed', egress: 'allowed' } }));
    const ob = byId(p);
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /NP104/);
    assert.equal(ob['P-DEFAULT-DENY-EGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /NP105/);
  }
  // crossNamespace=allowed 优先于 internet.ingress=allowed 作为入向基线的遮蔽原因
  {
    const p = provePolicy(pol({ baseline: { ingress: 'partial' }, isolation: { crossNamespace: 'allowed' }, internet: { ingress: 'allowed' } }));
    const ob = byId(p);
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /NP103/);
    assert.doesNotMatch(ob['P-DEFAULT-DENY-INGRESS'].detail, /NP104/);
  }
  // 严格 baseline 不受遮蔽逻辑影响
  {
    const p = provePolicy(pol({ isolation: { crossNamespace: 'allowed' } }));
    const ob = byId(p);
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'sound');
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /baseline\.ingress=cluster/);
    assert.doesNotMatch(ob['P-DEFAULT-DENY-INGRESS'].detail, /遮蔽/);
  }
});

test('proof：单个 opaque dial 产生 OPAQUE-* 义务在最前并阻塞相关义务', () => {
  const cases = [
    ['baseline.ingress', { baseline: { ingress: 'opaque' } }, ['P-DEFAULT-DENY-INGRESS']],
    ['baseline.egress', { baseline: { egress: 'opaque' } }, ['P-DEFAULT-DENY-EGRESS']],
    ['isolation.crossNamespace', { isolation: { crossNamespace: 'opaque' } }, ['P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED']],
    ['internet.ingress', { internet: { ingress: 'opaque' } }, ['P-DEFAULT-DENY-INGRESS', 'P-INTERNET-INGRESS-BLOCKED']],
    ['internet.egress', { internet: { egress: 'opaque' } }, ['P-DEFAULT-DENY-EGRESS', 'P-INTERNET-EGRESS-BLOCKED']],
    ['ports.mode', { ports: { mode: 'opaque' } }, ['P-PORTS-EXACT']],
    ['protocols.allowed', { protocols: { allowed: 'opaque' } }, ['P-UDP-DENIED']],
    ['hostNetwork.allowed', { hostNetwork: { allowed: 'opaque' } }, ['P-HOSTNET-DENIED']],
  ];
  for (const [dial, over, blockedIds] of cases) {
    const p = provePolicy(pol(over));
    assert.equal(p.status, 'unproven', dial);
    assert.deepEqual(p.opaqueDials, [dial]);
    assert.equal(p.obligations.length, 9, dial);
    assert.equal(p.obligations[0].id, `OPAQUE-${dial}`);
    assert.equal(p.obligations[0].status, 'unproven');
    assert.equal(p.obligations[0].claim, `${dial} 的行为已声明`);
    assert.equal(p.obligations[0].detail, `${dial} 标为 opaque：该处行为未声明，无法证明`);
    const ob = byId(p);
    for (const id of OBLIGATION_IDS) {
      if (blockedIds.includes(id)) {
        assert.equal(ob[id].status, 'unproven', `${dial} 应阻塞 ${id}`);
        assert.match(ob[id].detail, new RegExp(`${dial.replace('.', '\\.')} 标为 opaque：该义务无法证明`));
      } else {
        assert.equal(ob[id].status, 'sound', `${dial} 不应影响 ${id}`);
      }
    }
  }
});

test('proof：多 opaque 的顺序与阻塞范围（opaque 义务按 dial 登记顺序排在最前）', () => {
  // ports.mode + protocols.allowed + hostNetwork.allowed
  {
    const p = provePolicy(pol({ ports: { mode: 'opaque' }, protocols: { allowed: 'opaque' }, hostNetwork: { allowed: 'opaque' } }));
    assert.equal(p.status, 'unproven');
    assert.deepEqual(p.opaqueDials, ['ports.mode', 'protocols.allowed', 'hostNetwork.allowed']);
    assert.deepEqual(p.obligations.map((o) => o.id), [
      'OPAQUE-ports.mode', 'OPAQUE-protocols.allowed', 'OPAQUE-hostNetwork.allowed',
      'P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED', 'P-INTERNET-INGRESS-BLOCKED', 'P-INTERNET-EGRESS-BLOCKED',
      'P-PORTS-EXACT', 'P-UDP-DENIED', 'P-HOSTNET-DENIED',
    ]);
    const ob = byId(p);
    assert.equal(ob['P-PORTS-EXACT'].status, 'unproven');
    assert.equal(ob['P-UDP-DENIED'].status, 'unproven');
    assert.equal(ob['P-HOSTNET-DENIED'].status, 'unproven');
    for (const id of ['P-DEFAULT-DENY-INGRESS', 'P-DEFAULT-DENY-EGRESS', 'P-CROSS-NS-DENIED', 'P-INTERNET-INGRESS-BLOCKED', 'P-INTERNET-EGRESS-BLOCKED']) {
      assert.equal(ob[id].status, 'sound', id);
    }
  }
  // 全 8 dial 都 opaque：8 条 OPAQUE-* + 8 条义务 unproven，顺序严格按 DIAL_NAMES
  {
    const p = provePolicy(pol({
      baseline: { ingress: 'opaque', egress: 'opaque' },
      isolation: { crossNamespace: 'opaque' },
      internet: { ingress: 'opaque', egress: 'opaque' },
      ports: { mode: 'opaque' },
      protocols: { allowed: 'opaque' },
      hostNetwork: { allowed: 'opaque' },
    }));
    assert.equal(p.status, 'unproven');
    assert.equal(p.opaqueDials.length, 8);
    assert.deepEqual(p.obligations.slice(0, 8).map((o) => o.id), p.opaqueDials.map((d) => `OPAQUE-${d}`));
    assert.deepEqual(p.obligations.slice(8).map((o) => o.status), OBLIGATION_IDS.map(() => 'unproven'));
    assert.equal(p.obligations.length, 16);
    // 被多个 opaque 阻塞的义务，detail 列出全部阻塞它的 dial
    const ob = byId(p);
    assert.match(ob['P-DEFAULT-DENY-INGRESS'].detail, /baseline\.ingress、isolation\.crossNamespace、internet\.ingress 标为 opaque/);
    assert.match(ob['P-DEFAULT-DENY-EGRESS'].detail, /baseline\.egress、isolation\.crossNamespace、internet\.egress 标为 opaque/);
    assert.match(ob['P-CROSS-NS-DENIED'].detail, /isolation\.crossNamespace 标为 opaque/);
  }
  // opaque 与 unsound 并存：status 仍为 unsound（unsound > unproven），但 opaque 义务仍在最前
  {
    const p = provePolicy(pol({ internet: { ingress: 'opaque', egress: 'allowed' }, hostNetwork: { allowed: true } }));
    assert.equal(p.status, 'unsound');
    assert.deepEqual(p.opaqueDials, ['internet.ingress']);
    assert.equal(p.obligations[0].id, 'OPAQUE-internet.ingress');
    const ob = byId(p);
    assert.equal(ob['P-DEFAULT-DENY-INGRESS'].status, 'unproven');
    assert.equal(ob['P-INTERNET-INGRESS-BLOCKED'].status, 'unproven');
    assert.equal(ob['P-INTERNET-EGRESS-BLOCKED'].status, 'unsound');
    assert.equal(ob['P-HOSTNET-DENIED'].status, 'unsound');
    assert.equal(ob['P-CROSS-NS-DENIED'].status, 'sound');
  }
});

test('proof：provePolicy 不改输入、可重入、返回结构键序固定', () => {
  const raw = {
    schema: 'netpolproof.policy.v1',
    name: 'immutable',
    baseline: { ingress: 'partial', egress: 'partial' },
    isolation: { crossNamespace: 'allowed' },
    internet: { ingress: 'allowed' },
    ports: { mode: 'any' },
    protocols: { allowed: ['TCP', 'UDP'] },
    hostNetwork: { allowed: true },
  };
  const p = validatePolicy(raw);
  const snapshot = JSON.stringify(p);
  const a = provePolicy(p);
  const b = provePolicy(p);
  assert.equal(JSON.stringify(p), snapshot);
  assert.deepEqual(a, b);
  assert.deepEqual(Object.keys(a), ['status', 'obligations', 'opaqueDials']);
  for (const o of a.obligations) assert.deepEqual(Object.keys(o), ['id', 'claim', 'status', 'detail']);
  // 直接传未归一化的 {} 也按默认严格策略处理
  const empty = provePolicy({});
  assert.equal(empty.status, 'sound');
  assert.deepEqual(empty.opaqueDials, []);
  assert.equal(empty.obligations.length, 8);
  // 缺 dial 的节按默认值解释
  const partial = provePolicy({ baseline: { ingress: 'none' } });
  assert.equal(partial.status, 'unsound');
  assert.equal(byId(partial)['P-DEFAULT-DENY-INGRESS'].status, 'unsound');
  assert.equal(byId(partial)['P-DEFAULT-DENY-EGRESS'].status, 'sound');
});
