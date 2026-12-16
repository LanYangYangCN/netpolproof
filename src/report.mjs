// L4：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组，unproven 单独成组并说明「不冒充 sound」；
//   · 每条见证都打印具体流查询、逐侧求值观测（选中策略 / 放行规则）、受控或遮蔽归因。
import { LAYER_LABELS } from './rules.mjs';
import { VERDICTS, EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

export function layerShort(layer) {
  const label = LAYER_LABELS[layer];
  return label ? label.split(' —— ')[0] : `${layer}`;
}

// 流查询一行描述。
export function queryLabel(w) {
  const q = w.query;
  return `${q.from} → ${q.to}:${q.port}/${q.protocol}`;
}

// 单侧（出向 / 入向）观测一行描述。
export function sideLabel(label, side) {
  if (side.exempt === true) return `${label}：hostNetwork 豁免，不参与策略`;
  if (!side.applicable) return `${label}：外部端点，不参与策略`;
  if (!side.selected) return `${label}：未被任何策略选中 → 默认放行`;
  const sel = side.selectedBy.length > 0 ? side.selectedBy.join(', ') : '无';
  const allow = side.allowedBy.length > 0 ? side.allowedBy.join(', ') : '无';
  return `${label}：选中=[${sel}] 允许于=[${allow}]${side.allowed ? '' : '（无规则命中 → 拒绝）'}`;
}

// 求值观测：流是否可达 + 出向 / 入向各自被哪些策略选中、被哪条规则放行。
export function observationLabel(w) {
  const reach = w.reachable ? '可达' : '不可达';
  const exempt = w.exempt === null || w.exempt === undefined ? '无' : w.exempt;
  return `流 ${queryLabel(w)} ${reach}（exempt=${exempt}）｜${sideLabel('出向', w.egress)}；${sideLabel('入向', w.ingress)}`;
}

// 归因一行描述：受控（只把 own 改回默认值，该流不再可达）或遮蔽（改回 own 仍可达，隔离其它偏离 dial 后独立复现）。
export function necessityLabel(w) {
  if (w.necessity === 'masked') {
    return `只把 ${w.rootDial} 改回默认值后该流仍可达（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 ${w.rootDial} 偏离）后仍能独立复现，再改回 ${w.rootDial} 后不再可达（遮蔽）`;
  }
  return `只把 ${w.rootDial} 改回默认值，该流不再可达（受控）`;
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);
  out.push(`      ${f.message}`);
  const w = f.witness;
  if (w) {
    out.push(`      流查询：${queryLabel(w)}`);
    out.push(`      观测：${observationLabel(w)}`);
    out.push(`      归因：${necessityLabel(w)}`);
    if (verbose) {
      out.push(`      见证类型：${w.kind}`);
      out.push(`      根因 dial：${w.rootDial}`);
      out.push(`      渲染策略数：${w.renderedPolicies}`);
    }
  }
  return out;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const vm = VERDICT_MARK[result.verdict] ?? '?';
  const exit = exitCodeForVerdict(result.verdict);

  L.push(`策略：${result.policy}`);
  L.push(`结论：${vm} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被放行、却越过默认拒绝 / 跨命名空间隔离 / 互联网边界 / 端口 / 协议 / hostNetwork 闸」的流。');
  } else {
    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    const unproven = result.findings.filter((f) => f.severity === 'unproven');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (unproven.length > 0) {
      L.push(`── 模型外行为与弃权（${unproven.length}）${'─'.repeat(28)}`);
      for (const f of unproven) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  if (result.opaqueDials.length > 0) {
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  if (verbose) {
    L.push(`── 结构证明义务（${result.proof.obligations.length}）${'─'.repeat(24)}`);
    for (const o of result.proof.obligations) {
      const m = o.status === 'sound' ? '✔' : o.status === 'unsound' ? '✘' : '？';
      L.push(`  ${m} ${o.id} [${o.status}] ${o.detail}`);
    }
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'netpolproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings.map((f) => ({
      code: f.code,
      layer: f.layer,
      severity: f.severity,
      title: f.title,
      subject: f.subject,
      message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# Kubernetes NetworkPolicy 隔离策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.claim} | ${o.status} | ${o.detail} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 可复现流见证');
    L.push('');
    for (const w of result.witnesses) {
      L.push(`- \`${w.code}\` — 流 ${queryLabel(w.witness)} ${w.witness.reachable ? '可达' : '不可达'}；${w.message}`);
      L.push(`  - 观测：${observationLabel(w.witness)}`);
      L.push(`  - 根因 dial：\`${w.witness.rootDial}\`（${w.witness.necessity}）`);
      L.push('');
    }
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag, VERDICTS, EXIT_CODES };
