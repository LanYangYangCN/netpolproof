// L3：审计编排 —— 把「结构证明」与「见证搜索」两层独立证据合成一份发现清单。
//
// ── 两层证据为什么必须独立 ────────────────────────────────────
//   结构证明（proof.mjs）只看 dial 之间的结构性关系，不构造流查询；
//   见证搜索（witness.mjs）构造具体流查询、真的跑参考渲染器 + 规范拓扑 + 确定性求值器（engine.mjs）。
//   两者同向 → 结论可信；两者矛盾 → NP112 弃权（unproven），绝不冒充 sound。
//
// 发现来源只有三处：① 见证（覆盖对应规则码，带可复现流查询与逐侧求值观测）；② opaque dial → NP111；
// ③ 交叉核对矛盾 → NP112。没有对应见证的规则码不出发现（铁律 24/83）。
import { provePolicy } from './proof.mjs';
import { collectWitnesses } from './witness.mjs';
import { finding, RULES_BY_CODE, RULE_ORDER } from './rules.mjs';
import { verdictFromFindings, VERDICTS } from './verdict.mjs';
import { opaqueDials } from './policy.mjs';

// 见证规则码 → 结构证明里对应的义务（交叉核对④用）。
export const OBLIGATION_CODES = {
  'P-DEFAULT-DENY-INGRESS': ['NP101'],
  'P-DEFAULT-DENY-EGRESS': ['NP102'],
  'P-CROSS-NS-DENIED': ['NP103'],
  'P-INTERNET-INGRESS-BLOCKED': ['NP104'],
  'P-INTERNET-EGRESS-BLOCKED': ['NP105'],
  'P-PORTS-EXACT': ['NP106'],
  'P-UDP-DENIED': ['NP107'],
  'P-HOSTNET-DENIED': ['NP108'],
};

export const CODE_TO_OBLIGATION = Object.fromEntries(
  Object.entries(OBLIGATION_CODES).flatMap(([obligation, codes]) => codes.map((code) => [code, obligation])),
);

export function auditPolicy(policy) {
  const proof = provePolicy(policy);
  const witnesses = collectWitnesses(policy);
  const byCode = new Map();

  for (const w of witnesses) {
    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness));
  }

  const contradiction = crossCheck(proof, witnesses, [...byCode.values()]);
  if (contradiction) byCode.set('NP112', finding('NP112', 'crosscheck', contradiction));

  const opaque = opaqueDials(policy);
  if (opaque.length > 0) {
    byCode.set('NP111', finding('NP111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));
  }

  const findings = [...byCode.values()];
  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));

  return {
    policy: policy.name,
    proof: { status: proof.status, obligations: proof.obligations },
    witnesses,
    findings,
    opaqueDials: opaque,
    verdict: verdictFromFindings(findings),
  };
}

// 两层证据的矛盾检测。返回矛盾说明字符串，或 null。
export function crossCheck(proof, witnesses, findings = []) {
  const witnessCodes = new Set(witnesses.map((w) => w.code));

  // ① 结构证明判定某条义务 unsound（存在结构性缺口），但对应规则码一条见证也没造出来 → 证明过宽（或探针缺失）。
  for (const [obligation, allowed] of Object.entries(OBLIGATION_CODES)) {
    const o = proof.obligations.find((x) => x.id === obligation);
    if (!o) continue;
    if (o.status === 'unsound' && !allowed.some((c) => witnessCodes.has(c))) {
      return `结构证明判定 ${obligation} 不成立（应发 ${allowed.join(' / ')} 之一），但见证搜索未构造出任何复现：两层证据矛盾`;
    }
  }

  // ② 见证搜索复现了「流可达却越界」的场景，但结构证明判定 sound → 证明漏了。
  if (witnesses.length > 0 && proof.status === 'sound') {
    return `见证搜索复现了违规（${[...witnessCodes].join('、')}），但结构证明判定 sound：两层证据矛盾`;
  }

  // ③ 每条带 witnessKind 的规则码发现，必须存在一条该形态的见证。
  const codes = new Set(findings.map((f) => f.code));
  for (const code of codes) {
    const rule = RULES_BY_CODE.get(code);
    if (!rule?.witnessKind) continue;
    const ws = witnesses.filter((w) => w.code === code);
    if (ws.length === 0) {
      return `${code} 被判为缺陷（${rule.title}），但见证搜索未构造出任何复现`;
    }
    if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {
      const got = [...new Set(ws.map((w) => w.witness?.kind))].join('、');
      return `${code}（${rule.title}）要求 ${rule.witnessKind} 形态的见证，实际只有 ${got}：两层证据形态不一致`;
    }
  }

  // ④ 见证复现了某规则码，但对应义务不是 unsound（结构证明与见证不同向）。
  for (const code of witnessCodes) {
    const obligationId = CODE_TO_OBLIGATION[code];
    const o = proof.obligations.find((x) => x.id === obligationId);
    if (!o) continue;
    if (o.status !== 'unsound') {
      return `见证搜索复现了 ${code}，但结构证明对应义务 ${obligationId} 判定 ${o.status}：两层证据矛盾`;
    }
  }

  return null;
}

export { VERDICTS };
