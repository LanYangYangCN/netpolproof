// L4：报告渲染 —— 屏幕文本三态折叠 / JSON schema / Markdown / 逐侧求值观测。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  render, renderText, renderJson, renderMarkdown, queryLabel, sideLabel, observationLabel, necessityLabel,
  layerShort, VERDICT_MARK, severityTag, VERDICTS, EXIT_CODES,
} from '../src/report.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { LAYER_LABELS } from '../src/rules.mjs';

const FIX = fileURLToPath(new URL('../examples/fixtures/', import.meta.url));
const fixture = (name) => validatePolicy(JSON.parse(readFileSync(`${FIX}${name}.json`, 'utf8')));
const sound = auditPolicy(fixture('sound-strict'));
const unsafe = auditPolicy(fixture('np103-cross-namespace-allowed'));
const opaque = auditPolicy(fixture('np111-opaque-multi'));
const multi = auditPolicy(fixture('multi-unsafe'));
const hostnet = auditPolicy(fixture('np108-host-network-bypass'));

test('report：VERDICT_MARK / severityTag / layerShort / 再导出常量', () => {
  assert.deepEqual(VERDICT_MARK, { sound: '✔', bypassable: '✘', unproven: '？' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('other'), 'other');
  assert.equal(layerShort('baseline'), '基线层');
  assert.equal(layerShort('isolation'), '隔离层');
  assert.equal(layerShort('internet'), '边界层');
  assert.equal(layerShort('ports'), '端口层');
  assert.equal(layerShort('protocol'), '协议层');
  assert.equal(layerShort('hostnet'), '宿主网络层');
  assert.equal(layerShort('meta'), '元层');
  for (const layer of Object.keys(LAYER_LABELS)) assert.equal(layerShort(layer), LAYER_LABELS[layer].split(' —— ')[0], layer);
  assert.equal(layerShort('nope'), 'nope');
  assert.equal(VERDICTS.BYPASSABLE, 'bypassable');
  assert.equal(VERDICTS.UNPROVEN, 'unproven');
  assert.equal(EXIT_CODES.UNPROVEN, 3);
});

test('report：queryLabel / sideLabel / observationLabel / necessityLabel', () => {
  assert.equal(queryLabel({ query: { from: 'attacker', to: 'frontend/web', port: 8080, protocol: 'TCP' } }), 'attacker → frontend/web:8080/TCP');
  assert.equal(queryLabel({ query: { from: 'backend/api', to: 'data/dns', port: 53, protocol: 'UDP' } }), 'backend/api → data/dns:53/UDP');

  // sideLabel 分支优先级：exempt → 不适用 → 未选中 → 选中（允许 / 拒绝）
  const side = (over = {}) => ({ applicable: true, selected: true, allowed: true, selectedBy: [], allowedBy: [], ...over });
  assert.equal(sideLabel('入向', side({ exempt: true, applicable: false, selected: false })), '入向：hostNetwork 豁免，不参与策略');
  assert.equal(sideLabel('出向', side({ applicable: false, selected: false })), '出向：外部端点，不参与策略');
  assert.equal(sideLabel('入向', side({ selected: false })), '入向：未被任何策略选中 → 默认放行');
  assert.equal(sideLabel('入向', side({ selectedBy: ['a'], allowedBy: ['b[0]'] })), '入向：选中=[a] 允许于=[b[0]]');
  assert.equal(sideLabel('出向', side({ selectedBy: ['a', 'b'], allowedBy: ['c[0]', 'd[1]'] })), '出向：选中=[a, b] 允许于=[c[0], d[1]]');
  assert.equal(sideLabel('入向', side({ allowed: false, selectedBy: ['a'], allowedBy: [] })), '入向：选中=[a] 允许于=[无]（无规则命中 → 拒绝）');
  assert.equal(sideLabel('入向', side({ selectedBy: [], allowedBy: [] })), '入向：选中=[无] 允许于=[无]');
  // 拒绝分支：allowedBy 非空也会追加拒绝说明
  assert.equal(sideLabel('入向', side({ allowed: false, selectedBy: ['a'], allowedBy: ['x'] })), '入向：选中=[a] 允许于=[x]（无规则命中 → 拒绝）');

  // observationLabel
  const w = unsafe.witnesses[0].witness;
  assert.equal(
    observationLabel(w),
    '流 frontend/web → data/db:5432/TCP 可达（exempt=无）｜出向：选中=[frontend/default-deny-egress, frontend/allow-web-to-api-egress, frontend/allow-cross-ns-egress] 允许于=[frontend/allow-cross-ns-egress[0]]；入向：选中=[data/default-deny-ingress, data/allow-api-to-db-ingress, data/allow-cross-ns-ingress] 允许于=[data/allow-cross-ns-ingress[0]]',
  );
  const hw = hostnet.witnesses[0].witness;
  assert.equal(
    observationLabel(hw),
    '流 monitoring/agent → data/db:5432/TCP 可达（exempt=host-network）｜出向：hostNetwork 豁免，不参与策略；入向：hostNetwork 豁免，不参与策略',
  );
  assert.equal(
    observationLabel({ query: { from: 'a', to: 'b', port: 1, protocol: 'TCP' }, reachable: false, exempt: null, egress: side({ applicable: false, selected: false }), ingress: side({ selected: false }) }),
    '流 a → b:1/TCP 不可达（exempt=无）｜出向：外部端点，不参与策略；入向：未被任何策略选中 → 默认放行',
  );

  // necessityLabel
  assert.equal(necessityLabel({ rootDial: 'ports.mode', necessity: 'controlled' }), '只把 ports.mode 改回默认值，该流不再可达（受控）');
  assert.equal(
    necessityLabel({ rootDial: 'ports.mode', necessity: 'masked' }),
    '只把 ports.mode 改回默认值后该流仍可达（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 ports.mode 偏离）后仍能独立复现，再改回 ports.mode 后不再可达（遮蔽）',
  );
  // 未标注 necessity 时按受控文案（默认分支）
  assert.equal(necessityLabel({ rootDial: 'x' }), '只把 x 改回默认值，该流不再可达（受控）');
});

test('report：renderText sound —— 结论行、无发现文案、退出码末行', () => {
  const t = renderText(sound);
  const L = t.split('\n');
  assert.equal(L[0], '策略：sound-strict');
  assert.equal(L[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(L[2], '');
  assert.ok(t.includes('未发现任何会改变结论的发现。'));
  assert.ok(t.includes('结构证明的每条义务都成立，见证搜索也未构造出「被放行、却越过默认拒绝 / 跨命名空间隔离 / 互联网边界 / 端口 / 协议 / hostNetwork 闸」的流。'));
  assert.equal(t.includes('── 会改变结论的发现'), false);
  assert.equal(t.includes('结构证明义务（'), false);
  assert.equal(L.at(-1), '退出码：0');
  assert.equal(L.filter((x) => x.startsWith('退出码：')).length, 1);
});

test('report：renderText bypassable —— 分组、见证三行、退出码末行', () => {
  const t = renderText(unsafe);
  const L = t.split('\n');
  assert.equal(L[0], '策略：np103-cross-namespace-allowed');
  assert.equal(L[1], '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）');
  assert.ok(t.includes('── 会改变结论的发现（1）──────────────────────────────'));
  assert.ok(t.includes('  [严重] NP103 cross-namespace-allowed（隔离层）'));
  assert.ok(t.includes('      流查询：frontend/web → data/db:5432/TCP'));
  assert.ok(t.includes('      观测：流 frontend/web → data/db:5432/TCP 可达（exempt=无）｜出向：选中=[frontend/default-deny-egress, frontend/allow-web-to-api-egress, frontend/allow-cross-ns-egress] 允许于=[frontend/allow-cross-ns-egress[0]]；入向：选中=[data/default-deny-ingress, data/allow-api-to-db-ingress, data/allow-cross-ns-ingress] 允许于=[data/allow-cross-ns-ingress[0]]'));
  assert.ok(t.includes('      归因：只把 isolation.crossNamespace 改回默认值，该流不再可达（受控）'));
  // 非 verbose 不打印见证类型 / 根因 dial / 渲染策略数 / 义务清单
  assert.equal(t.includes('见证类型：'), false);
  assert.equal(t.includes('根因 dial：'), false);
  assert.equal(t.includes('渲染策略数：'), false);
  assert.equal(t.includes('结构证明义务'), false);
  assert.equal(L.at(-1), '退出码：1');
  assert.equal(L.filter((x) => x.startsWith('退出码：')).length, 1);

  // 严重度标签逐档
  const multiText = renderText(multi);
  assert.ok(multiText.includes('  [严重] NP103 cross-namespace-allowed（隔离层）'));
  assert.ok(multiText.includes('  [严重] NP104 internet-ingress-allowed（边界层）'));
  assert.ok(multiText.includes('  [错误] NP105 internet-egress-allowed（边界层）'));
  assert.ok(multiText.includes('  [错误] NP106 all-ports-on-app-path（端口层）'));
  assert.ok(multiText.includes('  [错误] NP107 udp-protocol-allowed（协议层）'));
  assert.ok(multiText.includes('  [严重] NP108 host-network-bypass（宿主网络层）'));
  assert.ok(multiText.includes('── 会改变结论的发现（6）'));
  assert.ok(multiText.includes('（遮蔽）'));
  assert.ok(multiText.includes('（受控）'));
});

test('report：renderText unproven —— 模型外行为与弃权分组 + opaque 说明', () => {
  const t = renderText(opaque);
  const L = t.split('\n');
  assert.equal(L[0], '策略：np111-opaque-multi');
  assert.equal(L[1], '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）');
  assert.ok(t.includes('── 模型外行为与弃权（1）────────────────────────────'));
  assert.ok(t.includes('  [未决] NP111 opaque-dial（元层）'));
  assert.ok(t.includes('      策略声明了模型外行为：ports.mode、protocols.allowed、hostNetwork.allowed'));
  assert.ok(t.includes('  声明为 opaque 的 dial：ports.mode、protocols.allowed、hostNetwork.allowed'));
  assert.ok(t.includes('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。'));
  assert.equal(t.includes('── 会改变结论的发现'), false);
  assert.equal(t.includes('── 提示'), false);
  assert.equal(L.at(-1), '退出码：3');
  assert.equal(L.filter((x) => x.startsWith('退出码：')).length, 1);
  // NP111 没有 witness，不应出现「流查询：」行
  assert.equal(t.includes('流查询：'), false);

  // opaque 与真实缺陷并存：两个分组都出现，结论行是 bypassable
  const both = renderText(auditPolicy(fixture('unsafe-plus-opaque')));
  assert.ok(both.includes('结论：✘ bypassable（结构证明 unsound｜见证 2 条｜发现 3 条）'));
  assert.ok(both.includes('── 会改变结论的发现（2）'));
  assert.ok(both.includes('── 模型外行为与弃权（1）'));
  assert.ok(both.includes('  [未决] NP111 opaque-dial（元层）'));
  assert.ok(both.includes('  声明为 opaque 的 dial：internet.ingress'));
  assert.ok(both.includes('退出码：1'));
});

test('report：renderText 分组优先级（deciding / hints / unproven）与 verbose 义务清单', () => {
  // 构造含 warning 提示的合成结果（warning 当前未使用，保留档位）
  const synth = {
    ...unsafe,
    findings: [
      ...unsafe.findings,
      { code: 'NP106', layer: 'ports', severity: 'warning', title: 'hint-only', subject: 'ports.mode', message: '仅提示，不改变结论' },
      { code: 'NP111', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy', message: '策略声明了模型外行为：ports.mode' },
    ],
    opaqueDials: ['ports.mode'],
  };
  const t = renderText(synth);
  const iDeciding = t.indexOf('── 会改变结论的发现（1）');
  const iHints = t.indexOf('── 提示（1）· 不改变结论，仅供排查 ────────────────');
  const iUnproven = t.indexOf('── 模型外行为与弃权（1）');
  assert.ok(iDeciding >= 0 && iHints > iDeciding && iUnproven > iHints, '分组顺序应为 deciding → hints → unproven');
  assert.ok(t.includes('  [提示] NP106 hint-only（端口层）'));
  assert.ok(t.includes('      仅提示，不改变结论'));
  assert.ok(t.includes('  [未决] NP111 opaque-dial（元层）'));
  assert.ok(t.includes('  声明为 opaque 的 dial：ports.mode'));
  assert.equal(t.split('\n').at(-1), '退出码：1');

  // 只有 hints + unproven 时：没有 deciding 分组，结论仍是 unproven（由原 findings 决定，渲染只按严重度分组）
  const hintOnly = {
    ...sound,
    findings: [{ code: 'NP106', layer: 'ports', severity: 'warning', title: 'hint-only', subject: 'x', message: '提示' }],
  };
  const th = renderText(hintOnly);
  assert.equal(th.includes('── 会改变结论的发现'), false);
  assert.ok(th.includes('── 提示（1）· 不改变结论，仅供排查'));
  assert.ok(th.includes('未发现任何会改变结论的发现。') === false); // 有 finding 时不打印「未发现」段
  assert.equal(th.split('\n').at(-1), '退出码：0');

  // verbose：多发现夹具打印义务清单与见证细节
  const tv = renderText(multi, { verbose: true });
  assert.ok(tv.includes('── 结构证明义务（8）────────────────────────'));
  assert.ok(tv.includes('  ✔ P-DEFAULT-DENY-INGRESS [sound] '));
  assert.ok(tv.includes('  ✘ P-CROSS-NS-DENIED [unsound] '));
  assert.equal(tv.includes('[unproven]'), false);
  assert.ok(tv.includes('      见证类型：cross-namespace-allowed'));
  assert.ok(tv.includes('      根因 dial：isolation.crossNamespace'));
  assert.ok(tv.includes('      渲染策略数：29'));
  assert.ok(tv.includes('      渲染策略数：16'));
  assert.equal(tv.split('\n').at(-1), '退出码：1');
  // verbose 的 unproven：义务清单里出现 ？ 与 [unproven]
  const tov = renderText(opaque, { verbose: true });
  assert.ok(tov.includes('  ？ OPAQUE-ports.mode [unproven] ports.mode 标为 opaque：该处行为未声明，无法证明'));
  assert.ok(tov.includes('  ？ P-PORTS-EXACT [unproven] ports.mode 标为 opaque：该义务无法证明'));
  assert.ok(tov.includes('  ✔ P-DEFAULT-DENY-INGRESS [sound] '));
  assert.equal(tov.split('\n').at(-1), '退出码：3');
});

test('report：renderJson schema / 键序 / 无 witness 不带 witness 键', () => {
  const j = JSON.parse(renderJson(unsafe));
  assert.deepEqual(Object.keys(j), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(j.schema, 'netpolproof.report.v1');
  assert.equal(j.policy, 'np103-cross-namespace-allowed');
  assert.equal(j.verdict, 'bypassable');
  assert.equal(j.exitCode, 1);
  assert.deepEqual(Object.keys(j.proof), ['status', 'obligations']);
  assert.equal(j.proof.status, 'unsound');
  assert.equal(j.proof.obligations.length, 8);
  assert.deepEqual(Object.keys(j.proof.obligations[0]), ['id', 'claim', 'status', 'detail']);
  assert.equal(j.witnessCount, 1);
  assert.deepEqual(j.opaqueDials, []);
  assert.equal(j.findings.length, 1);
  assert.deepEqual(Object.keys(j.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.deepEqual(Object.keys(j.findings[0].witness), ['kind', 'rootDial', 'necessity', 'query', 'reachable', 'exempt', 'egress', 'ingress', 'renderedPolicies', 'config']);
  assert.equal(j.findings[0].witness.rootDial, 'isolation.crossNamespace');

  // 无 witness 的发现（NP111）不带 witness 键
  const jo = JSON.parse(renderJson(opaque));
  assert.equal(jo.verdict, 'unproven');
  assert.equal(jo.exitCode, 3);
  assert.equal(jo.witnessCount, 0);
  assert.deepEqual(jo.opaqueDials, ['ports.mode', 'protocols.allowed', 'hostNetwork.allowed']);
  assert.deepEqual(Object.keys(jo.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal('witness' in jo.findings[0], false);

  // sound
  const js = JSON.parse(renderJson(sound));
  assert.equal(js.verdict, 'sound');
  assert.equal(js.exitCode, 0);
  assert.equal(js.witnessCount, 0);
  assert.deepEqual(js.findings, []);
  assert.deepEqual(js.opaqueDials, []);
  // JSON 文本可被 JSON.parse 且无尾随换行
  assert.equal(renderJson(sound).endsWith('}'), true);
  assert.equal(renderJson(sound).endsWith('\n'), false);
});

test('report：renderMarkdown —— 标题、三节、表格、可复现流见证', () => {
  const ms = renderMarkdown(sound);
  assert.ok(ms.startsWith('# Kubernetes NetworkPolicy 隔离策略审计 — sound-strict\n'));
  assert.ok(ms.includes('**结论：sound**（结构证明 sound，见证 0 条，发现 0 条）'));
  assert.ok(ms.includes('## 结构证明义务'));
  assert.ok(ms.includes('| 义务 | 主张 | 状态 | 说明 |\n|---|---|---|---|'));
  assert.ok(ms.includes('| `P-DEFAULT-DENY-INGRESS` | '));
  assert.ok(ms.includes('| sound | baseline.ingress=cluster：'));
  assert.ok(ms.includes('## 发现\n\n无。'));
  assert.equal(ms.includes('## 可复现流见证'), false);

  const mu = renderMarkdown(unsafe);
  assert.ok(mu.includes('**结论：bypassable**（结构证明 unsound，见证 1 条，发现 1 条）'));
  assert.ok(mu.includes('| `P-CROSS-NS-DENIED` | '));
  assert.ok(mu.includes('| unsound | isolation.crossNamespace=allowed：'));
  assert.ok(mu.includes('| 规则 | 严重度 | 层级 | 标题 | 说明 |\n|---|---|---|---|---|'));
  assert.ok(mu.includes('| `NP103` | critical | isolation | cross-namespace-allowed | 流 frontend/web → data/db:5432/TCP 可达：'));
  assert.ok(mu.includes('## 可复现流见证'));
  assert.ok(mu.includes('- `NP103` — 流 frontend/web → data/db:5432/TCP 可达；流 frontend/web → data/db:5432/TCP 可达：'));
  assert.ok(mu.includes('  - 观测：流 frontend/web → data/db:5432/TCP 可达（exempt=无）｜出向：选中=[frontend/default-deny-egress, frontend/allow-web-to-api-egress, frontend/allow-cross-ns-egress] 允许于=[frontend/allow-cross-ns-egress[0]]；入向：选中=[data/default-deny-ingress, data/allow-api-to-db-ingress, data/allow-cross-ns-ingress] 允许于=[data/allow-cross-ns-ingress[0]]'));
  assert.ok(mu.includes('  - 根因 dial：`isolation.crossNamespace`（controlled）'));
  assert.equal(mu.endsWith('\n'), true);

  const mo = renderMarkdown(opaque);
  assert.ok(mo.includes('**结论：unproven**（结构证明 unproven，见证 0 条，发现 1 条）'));
  assert.ok(mo.includes('| `OPAQUE-ports.mode` | ports.mode 的行为已声明 | unproven | ports.mode 标为 opaque：该处行为未声明，无法证明 |'));
  assert.ok(mo.includes('| `NP111` | unproven | meta | opaque-dial | 策略声明了模型外行为：ports.mode、protocols.allowed、hostNetwork.allowed |'));
  assert.equal(mo.includes('## 可复现流见证'), false);

  // masked 见证在 Markdown 里标注 (masked)
  const mm = renderMarkdown(multi);
  assert.ok(mm.includes('  - 根因 dial：`ports.mode`（masked）'));
  assert.ok(mm.includes('  - 根因 dial：`protocols.allowed`（masked）'));
  assert.ok(mm.includes('  - 根因 dial：`isolation.crossNamespace`（controlled）'));
  assert.equal(mm.split('## 可复现流见证')[1].split('- `').length - 1, 6);
});

test('report：render 分发（json / markdown / md / text 与默认）', () => {
  assert.equal(render(unsafe, 'json'), renderJson(unsafe));
  assert.equal(render(unsafe, 'markdown'), renderMarkdown(unsafe));
  assert.equal(render(unsafe, 'md'), renderMarkdown(unsafe));
  assert.equal(render(unsafe, 'text'), renderText(unsafe));
  assert.equal(render(unsafe, undefined), renderText(unsafe));
  assert.equal(render(unsafe, 'unknown'), renderText(unsafe));
  assert.equal(render(unsafe, 'text', { verbose: true }), renderText(unsafe, { verbose: true }));
  // 分发结果可直接解析 / 断言首行
  assert.equal(JSON.parse(render(unsafe, 'json')).schema, 'netpolproof.report.v1');
  assert.equal(render(unsafe, 'markdown').split('\n')[0], '# Kubernetes NetworkPolicy 隔离策略审计 — np103-cross-namespace-allowed');
  assert.equal(render(unsafe, 'text').split('\n')[0], '策略：np103-cross-namespace-allowed');
});

test('report：屏幕渲染契约 —— 标签不重复拼接单位、退出码行唯一在最后一行', () => {
  // hostNetwork 豁免：sideLabel 已含「hostNetwork 豁免，不参与策略」，不得再拼「豁免」
  const th = renderText(hostnet);
  assert.ok(th.includes('（exempt=host-network）｜出向：hostNetwork 豁免，不参与策略；入向：hostNetwork 豁免，不参与策略'));
  assert.doesNotMatch(th, /不参与策略[ 　]*豁免/);
  assert.doesNotMatch(th, /豁免豁免/);
  assert.ok(th.includes('  [严重] NP108 host-network-bypass（宿主网络层）'));
  // 层级标签不重复拼接：标题行「（宿主网络层）」不出现「宿主网络层层」
  assert.doesNotMatch(th, /层层/);
  // 所有夹具的文本报告：退出码行唯一且在最后一行，无 undefined / NaN / [object Object]
  const names = ['minimal', 'sound-strict', 'np103-cross-namespace-allowed', 'np111-opaque-multi', 'unsafe-plus-opaque', 'masked-udp-by-any', 'multi-unsafe', 'np108-host-network-bypass'];
  for (const name of names) {
    const r = auditPolicy(fixture(name));
    for (const verbose of [false, true]) {
      const t = renderText(r, { verbose });
      const L = t.split('\n');
      assert.equal(L.at(-1), `退出码：${r.verdict === 'sound' ? 0 : r.verdict === 'bypassable' ? 1 : 3}`, `${name}/verbose=${verbose}`);
      assert.equal(L.filter((x) => x.startsWith('退出码：')).length, 1, `${name}/verbose=${verbose}`);
      assert.equal(t.includes('undefined'), false, `${name}/verbose=${verbose}`);
      assert.equal(t.includes('NaN'), false, `${name}/verbose=${verbose}`);
      assert.equal(t.includes('[object Object]'), false, `${name}/verbose=${verbose}`);
      assert.equal(t.includes('null'), false, `${name}/verbose=${verbose}`);
      assert.ok(L[0].startsWith('策略：'), name);
      assert.ok(L[1].startsWith('结论：'), name);
    }
  }
  // observationLabel 对 exempt 缺失（undefined）也按「无」渲染，不得把 undefined 漏到屏幕上
  const obsUndef = observationLabel({
    query: { from: 'a', to: 'b', port: 2, protocol: 'UDP' },
    reachable: false,
    egress: { applicable: false, selected: false, allowed: false, selectedBy: [], allowedBy: [] },
    ingress: { applicable: true, selected: false, allowed: true, selectedBy: [], allowedBy: [] },
  });
  assert.ok(obsUndef.includes('（exempt=无）'));
  assert.equal(obsUndef.includes('undefined'), false);
  // 报告标题里的层短名：severityTag + layerShort 组合不得重复拼接
  const tv = renderText(multi, { verbose: true });
  assert.doesNotMatch(tv, /（基线层层）|（宿主网络层层）/);
});
