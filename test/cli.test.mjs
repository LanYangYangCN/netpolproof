// L5–L6：CLI —— 参数解析、策略载入、三态退出码、--quiet / --verbose / --format、rules / explain、bin 入口。
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { parseArgs, loadPolicy, run, renderRules, renderExplain, USAGE } from '../src/cli.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import { RULES, RULES_BY_CODE } from '../src/rules.mjs';
import { VERSION } from '../src/version.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { render } from '../src/report.mjs';
import * as api from '../src/index.mjs';

const FIX = fileURLToPath(new URL('../examples/fixtures/', import.meta.url));
const BIN = fileURLToPath(new URL('../bin/netpolproof.mjs', import.meta.url));
const fixture = (name) => `${FIX}${name}.json`;

test('cli：parseArgs 默认值与所有选项形式', () => {
  assert.deepEqual(parseArgs([]), { command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false });
  const a = parseArgs(['audit', 'p.json', '--format', 'json', '--verbose', '--quiet']);
  assert.equal(a.command, 'audit');
  assert.equal(a.file, 'p.json');
  assert.equal(a.format, 'json');
  assert.equal(a.verbose, true);
  assert.equal(a.quiet, true);
  assert.equal(a.help, false);
  assert.equal(parseArgs(['--format=md', 'audit', 'x.json']).format, 'md');
  assert.equal(parseArgs(['--format=markdown']).format, 'markdown');
  assert.equal(parseArgs(['--format=text']).format, 'text');
  assert.deepEqual(parseArgs(['--format', 'json', 'rules']), { command: 'rules', file: null, format: 'json', verbose: false, quiet: false, code: null, help: false, version: false });
  assert.equal(parseArgs(['-q', 'audit', 'x']).quiet, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.equal(parseArgs(['explain', 'np103']).code, 'np103');
  assert.equal(parseArgs(['explain']).code, null);
  assert.equal(parseArgs(['audit']).file, null);
  assert.equal(parseArgs(['audit', 'a.json', 'b.json']).file, 'a.json');
  assert.equal(parseArgs(['explain', 'NP103', 'extra']).code, 'NP103');
  // 选项可以出现在命令之后（bin 入口也依赖这一点）
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'json']).format, 'json');
  assert.equal(parseArgs(['audit', 'a.json', '--verbose']).verbose, true);
});

test('cli：parseArgs 非法参数一律 UsageError', () => {
  assert.throws(() => parseArgs(['--format']), UsageError);
  assert.throws(() => parseArgs(['--format']), /--format 需要一个值/);
  assert.throws(() => parseArgs(['--format', 'xml']), /--format 不支持 "xml"/);
  assert.throws(() => parseArgs(['--format=xml']), /--format 不支持 "xml"/);
  assert.throws(() => parseArgs(['--format', '--verbose']), /--format 不支持 "--verbose"/);
  assert.throws(() => parseArgs(['--bogus']), UsageError);
  assert.throws(() => parseArgs(['-x']), /不认识的选项：-x/);
  assert.throws(() => parseArgs(['--format=json', '--nope']), /不认识的选项：--nope/);
  assert.throws(() => parseArgs(['audit', 'a.json', '-z']), /不认识的选项：-z/);
});

test('cli：loadPolicy 区分读不到文件 / 坏 JSON / 结构不合法，并返回归一化策略', () => {
  assert.throws(() => loadPolicy(null), UsageError);
  assert.throws(() => loadPolicy(null), /缺少策略文件路径：netpolproof audit <policy\.json>/);
  assert.throws(() => loadPolicy(''), /缺少策略文件路径/);
  assert.throws(() => loadPolicy('/no/such/netpolproof-policy.json'), UsageError);
  assert.throws(() => loadPolicy('/no/such/netpolproof-policy.json'), /读不到策略文件 \/no\/such\/netpolproof-policy\.json：/);

  assert.throws(() => loadPolicy(fixture('invalid-json')), PolicyError);
  assert.throws(() => loadPolicy(fixture('invalid-json')), /策略文件不是合法 JSON：/);
  assert.throws(() => loadPolicy(fixture('invalid-root-array')), PolicyError);
  assert.throws(() => loadPolicy(fixture('invalid-root-array')), /策略必须是 JSON 对象/);
  assert.throws(() => loadPolicy(fixture('invalid-enum-value')), PolicyError);
  assert.throws(() => loadPolicy(fixture('invalid-enum-value')), /baseline\.ingress 必须是 cluster \/ partial \/ none 或 "opaque"（收到 "all"）/);
  assert.throws(() => loadPolicy(fixture('invalid-list-empty')), /protocols\.allowed 不能是空数组/);

  const p = loadPolicy(fixture('minimal'));
  assert.equal(p.name, 'minimal');
  assert.equal(p.schema, 'netpolproof.policy.v1');
  assert.equal(p.baseline.ingress, 'cluster');
  assert.deepEqual(p.protocols.allowed, ['TCP']);
  assert.equal(p.hostNetwork.allowed, false);
  // 读的是文件内容而不是缓存：同一路径两次结果相等但对象独立
  const p2 = loadPolicy(fixture('minimal'));
  assert.deepEqual(p, p2);
  assert.notEqual(p, p2);
  assert.notEqual(p.protocols.allowed, p2.protocols.allowed);
});

test('cli：run --version / --help / 无命令 / 未知子命令', () => {
  assert.deepEqual(run(['--version']), { stdout: `netpolproof ${VERSION}`, exitCode: 0 });
  assert.equal(run(['--version']).stdout, 'netpolproof 0.1.0');
  const help = run(['--help']);
  assert.equal(help.exitCode, 0);
  assert.equal(help.stdout, USAGE);
  assert.equal(run(['-h']).stdout, USAGE);
  // 无命令 → 打印 USAGE，退出码 2（用法错误）
  const none = run([]);
  assert.equal(none.exitCode, 2);
  assert.equal(none.stdout, USAGE);
  // --version 优先于 --help 与命令
  assert.equal(run(['--help', '--version']).stdout, `netpolproof ${VERSION}`);
  assert.equal(run(['audit', 'x.json', '--version']).stdout, `netpolproof ${VERSION}`);
  // 未知子命令
  assert.throws(() => run(['frobnicate']), UsageError);
  assert.throws(() => run(['frobnicate']), /不认识的子命令：frobnicate/);
});

test('cli：run audit 三态退出码与末行、--quiet 两行、--format json/markdown/md、--verbose', () => {
  // sound → 0
  {
    const r = run(['audit', fixture('sound-strict')]);
    assert.equal(r.exitCode, 0);
    const expected = render(auditPolicy(loadPolicy(fixture('sound-strict'))), 'text', { verbose: false });
    assert.equal(r.stdout, expected);
    assert.equal(r.stdout.split('\n').at(-1), '退出码：0');
  }
  // bypassable → 1
  {
    const r = run(['audit', fixture('np103-cross-namespace-allowed')]);
    assert.equal(r.exitCode, 1);
    assert.equal(r.stdout.split('\n').at(-1), '退出码：1');
    assert.ok(r.stdout.includes('结论：✘ bypassable'));
  }
  // unproven → 3
  {
    const r = run(['audit', fixture('np111-opaque-multi')]);
    assert.equal(r.exitCode, 3);
    assert.equal(r.stdout.split('\n').at(-1), '退出码：3');
    assert.ok(r.stdout.includes('结论：？ unproven'));
  }
  // --quiet：只折叠发现列表，退出码行仍在（铁律 128 / 165）
  {
    const r = run(['audit', fixture('multi-unsafe'), '--quiet']);
    assert.equal(r.exitCode, 1);
    assert.equal(r.stdout, '结论：bypassable\n退出码：1');
    assert.equal(r.stdout.split('\n').length, 2);
    const r2 = run(['--quiet', 'audit', fixture('sound-strict')]);
    assert.equal(r2.stdout, '结论：sound\n退出码：0');
    const r3 = run(['-q', 'audit', fixture('np111-opaque-multi')]);
    assert.equal(r3.stdout, '结论：unproven\n退出码：3');
    assert.equal(r3.exitCode, 3);
    // --quiet 与 --format json 同用仍折叠为两行
    const r4 = run(['audit', fixture('np103-cross-namespace-allowed'), '--quiet', '--format', 'json']);
    assert.equal(r4.stdout, '结论：bypassable\n退出码：1');
  }
  // --format json
  {
    const r = run(['audit', fixture('multi-unsafe'), '--format', 'json']);
    assert.equal(r.exitCode, 1);
    const j = JSON.parse(r.stdout);
    assert.equal(j.schema, 'netpolproof.report.v1');
    assert.equal(j.verdict, 'bypassable');
    assert.equal(j.exitCode, 1);
    assert.equal(j.witnessCount, 6);
    assert.equal(j.findings.length, 6);
  }
  // --format markdown / md
  {
    const r = run(['audit', fixture('np103-cross-namespace-allowed'), '--format', 'markdown']);
    assert.equal(r.exitCode, 1);
    assert.ok(r.stdout.startsWith('# Kubernetes NetworkPolicy 隔离策略审计 — np103-cross-namespace-allowed\n'));
    assert.ok(r.stdout.includes('## 可复现流见证'));
    const r2 = run(['audit', fixture('np103-cross-namespace-allowed'), '--format=md']);
    assert.equal(r2.stdout, r.stdout);
    assert.equal(r2.exitCode, 1);
  }
  // --verbose
  {
    const r = run(['audit', fixture('multi-unsafe'), '--verbose']);
    assert.equal(r.exitCode, 1);
    assert.ok(r.stdout.includes('── 结构证明义务（8）'));
    assert.ok(r.stdout.includes('  ✘ P-CROSS-NS-DENIED [unsound] '));
    assert.ok(r.stdout.includes('      见证类型：cross-namespace-allowed'));
    assert.equal(r.stdout.split('\n').at(-1), '退出码：1');
  }
  // 参数 / 策略错误直接抛出，不返回退出码
  assert.throws(() => run(['audit']), UsageError);
  assert.throws(() => run(['audit', fixture('invalid-json')]), PolicyError);
  assert.throws(() => run(['audit', fixture('invalid-root-array')]), PolicyError);
});

test('cli：run rules 三格式与 renderRules 文本布局', () => {
  const r = run(['rules']);
  assert.equal(r.exitCode, 0);
  assert.ok(r.stdout.startsWith('规则码总表（按层级）\n\n'));
  assert.ok(r.stdout.endsWith('共 10 条规则码。'));
  assert.ok(r.stdout.includes('── baseline ──\n  NP101 [critical] missing-default-deny-ingress\n      基线拒绝没有覆盖每个命名空间'));
  assert.ok(r.stdout.includes('  NP102 [error] missing-default-deny-egress'));
  assert.ok(r.stdout.includes('── isolation ──\n  NP103 [critical] cross-namespace-allowed'));
  assert.ok(r.stdout.includes('── internet ──\n  NP104 [critical] internet-ingress-allowed'));
  assert.ok(r.stdout.includes('  NP105 [error] internet-egress-allowed'));
  assert.ok(r.stdout.includes('── ports ──\n  NP106 [error] all-ports-on-app-path'));
  assert.ok(r.stdout.includes('── protocol ──\n  NP107 [error] udp-protocol-allowed'));
  assert.ok(r.stdout.includes('── hostnet ──\n  NP108 [critical] host-network-bypass'));
  assert.ok(r.stdout.includes('── meta ──\n  NP111 [unproven] opaque-dial'));
  assert.ok(r.stdout.includes('  NP112 [unproven] proof-witness-contradiction'));
  // 层级出现顺序与 LAYERS 一致
  const order = ['baseline', 'isolation', 'internet', 'ports', 'protocol', 'hostnet', 'meta'].map((l) => r.stdout.indexOf(`── ${l} ──`));
  assert.deepEqual(order, [...order].sort((a, b) => a - b));

  // json 格式（markdown / md 也走 JSON）
  for (const fmt of ['json', 'markdown', 'md']) {
    const rj = run(['rules', '--format', fmt]);
    assert.equal(rj.exitCode, 0, fmt);
    const arr = JSON.parse(rj.stdout);
    assert.equal(arr.length, RULES.length, fmt);
    assert.deepEqual(Object.keys(arr[0]), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind'], fmt);
    assert.equal(arr[0].code, 'NP101', fmt);
    assert.equal(arr[8].code, 'NP111', fmt);
    assert.equal(arr[8].witnessKind, null, fmt);
    assert.equal(arr[9].witnessKind, null, fmt);
    assert.equal(arr[9].breach, false, fmt);
  }
  // renderRules 直接调用：空规则数组的文本边界
  assert.equal(renderRules([], 'text'), '规则码总表（按层级）\n\n共 0 条规则码。');
});

test('cli：run explain 大小写归一 / 未知码 / 缺码，renderExplain 两分支', () => {
  const r = run(['explain', 'NP103']);
  assert.equal(r.exitCode, 0);
  assert.ok(r.stdout.startsWith('NP103 — cross-namespace-allowed\n\n层级：isolation\n严重度：critical\n是否说明「存在被放行却越过隔离闸的流」：是\n'));
  assert.ok(r.stdout.includes('含义：\n  跨命名空间流量被整体放行'));
  assert.ok(r.stdout.includes('判据：\n  必须构造出 cross-namespace-allowed 形态的见证'));
  // 大小写归一
  assert.equal(run(['explain', 'np103']).stdout, r.stdout);
  assert.equal(run(['explain', 'Np101']).stdout, run(['explain', 'NP101']).stdout);
  // 带 witnessKind 的 8 条都走「必须构造出 <kind> 形态的见证」分支
  for (const rule of RULES) {
    const out = run(['explain', rule.code]).stdout;
    assert.ok(out.startsWith(`${rule.code} — ${rule.title}\n`), rule.code);
    assert.ok(out.includes(`层级：${rule.layer}\n`), rule.code);
    assert.ok(out.includes(`严重度：${rule.severity}\n`), rule.code);
    if (rule.witnessKind) {
      assert.ok(out.includes('是否说明「存在被放行却越过隔离闸的流」：是'), rule.code);
      assert.ok(out.includes(`必须构造出 ${rule.witnessKind} 形态的见证`), rule.code);
      assert.equal(out.includes('不需要单独的流见证'), false, rule.code);
    } else {
      assert.ok(out.includes('是否说明「存在被放行却越过隔离闸的流」：否'), rule.code);
      assert.ok(out.includes('不需要单独的流见证'), rule.code);
      assert.equal(out.includes('必须构造出'), false, rule.code);
    }
  }
  // 缺码 / 未知码
  assert.throws(() => run(['explain']), UsageError);
  assert.throws(() => run(['explain']), /缺少规则码：netpolproof explain NP103/);
  assert.throws(() => run(['explain', 'NP999']), UsageError);
  assert.throws(() => run(['explain', 'NP999']), /未登记的规则码：NP999（可用 netpolproof rules 查看全部）/);
  assert.throws(() => run(['explain', 'np112x']), /未登记的规则码：np112x/);
  // renderExplain 直接调用：warning 档位会追加提示说明（当前规则表未使用，构造一条验证分支）
  const warningRule = { code: 'NP901', title: 'hint', layer: 'meta', severity: 'warning', breach: false, summary: '仅提示', witnessKind: null };
  const w = renderExplain(warningRule);
  assert.ok(w.includes('严重度：warning（提示，不改变结论）'));
  assert.ok(w.includes('是否说明「存在被放行却越过隔离闸的流」：否'));
  assert.ok(w.includes('不需要单独的流见证'));
  // 直接传规则对象与 RULES_BY_CODE 条目一致
  assert.equal(renderExplain(RULES_BY_CODE.get('NP108')), run(['explain', 'NP108']).stdout);
});

test('cli：USAGE 含用法 / 退出码 / schema', () => {
  assert.ok(USAGE.startsWith('netpolproof — 审一份「Kubernetes NetworkPolicy 隔离策略」'));
  assert.ok(USAGE.includes('用法：'));
  assert.ok(USAGE.includes('netpolproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]'));
  assert.ok(USAGE.includes('netpolproof explain <规则码>'));
  assert.ok(USAGE.includes('netpolproof rules [--format text|json|markdown]'));
  assert.ok(USAGE.includes('netpolproof --version | --help'));
  assert.ok(USAGE.includes('退出码：'));
  for (const code of ['0  健全（sound）', '1  可绕过（bypassable）', '3  未决（unproven）', '2  用法错误']) assert.ok(USAGE.includes(code), code);
  assert.ok(USAGE.includes('策略 schema（netpolproof.policy.v1）：'));
  assert.ok(USAGE.includes('"schema": "netpolproof.policy.v1"'));
  assert.ok(USAGE.includes('任一 dial 都可写成 "opaque"'));
  assert.ok(USAGE.includes('hostNetwork.allowed=false'));
});

test('cli：bin 入口 spawn —— stdout/stderr 与退出码', () => {
  const spawn = (args, opts = {}) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', cwd: tmpdir(), ...opts });
  // --version
  {
    const r = spawn(['--version']);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, 'netpolproof 0.1.0\n');
    assert.equal(r.stderr, '');
  }
  // --help
  {
    const r = spawn(['--help']);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, `${USAGE}\n`);
    assert.equal(r.stderr, '');
  }
  // sound
  {
    const r = spawn(['audit', fixture('sound-strict')]);
    assert.equal(r.status, 0);
    assert.ok(r.stdout.startsWith('策略：sound-strict\n结论：✔ sound'));
    assert.ok(r.stdout.endsWith('退出码：0\n'));
    assert.equal(r.stderr, '');
  }
  // bypassable → 1
  {
    const r = spawn(['audit', fixture('np103-cross-namespace-allowed')]);
    assert.equal(r.status, 1);
    assert.ok(r.stdout.endsWith('退出码：1\n'));
    assert.equal(r.stderr, '');
  }
  // unproven → 3
  {
    const r = spawn(['audit', fixture('np111-opaque-multi')]);
    assert.equal(r.status, 3);
    assert.ok(r.stdout.endsWith('退出码：3\n'));
    assert.equal(r.stderr, '');
  }
  // --quiet
  {
    const r = spawn(['audit', fixture('multi-unsafe'), '--quiet']);
    assert.equal(r.status, 1);
    assert.equal(r.stdout, '结论：bypassable\n退出码：1\n');
    assert.equal(r.stderr, '');
  }
  // --format json 到 stdout 可解析
  {
    const r = spawn(['audit', fixture('np104-internet-ingress-allowed'), '--format', 'json']);
    assert.equal(r.status, 1);
    const j = JSON.parse(r.stdout);
    assert.equal(j.schema, 'netpolproof.report.v1');
    assert.equal(j.findings[0].code, 'NP104');
    assert.equal(r.stderr, '');
  }
  // rules / explain
  {
    const r = spawn(['rules']);
    assert.equal(r.status, 0);
    assert.ok(r.stdout.endsWith('共 10 条规则码。\n'));
    assert.equal(r.stderr, '');
    const e = spawn(['explain', 'np107']);
    assert.equal(e.status, 0);
    assert.ok(e.stdout.startsWith('NP107 — udp-protocol-allowed\n'));
    assert.equal(e.stderr, '');
  }
  // 无命令 → USAGE 到 stdout，退出码 2，stderr 空
  {
    const r = spawn([]);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, `${USAGE}\n`);
    assert.equal(r.stderr, '');
  }
  // 错误走 stderr，带「错误：」与「退出码：2」两行，stdout 空
  {
    const r = spawn(['audit', fixture('invalid-json')]);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /^错误：策略文件不是合法 JSON：/);
    assert.ok(r.stderr.endsWith('\n退出码：2\n'));
    assert.equal(r.stderr.split('\n').filter((x) => x.startsWith('退出码：')).length, 1);
  }
  {
    const r = spawn(['audit', fixture('invalid-enum-value')]);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '错误：baseline.ingress 必须是 cluster / partial / none 或 "opaque"（收到 "all"）\n退出码：2\n');
  }
  {
    const r = spawn(['audit', fixture('invalid-root-array')]);
    assert.equal(r.status, 2);
    assert.equal(r.stderr, '错误：策略必须是 JSON 对象\n退出码：2\n');
  }
  {
    const r = spawn(['audit']);
    assert.equal(r.status, 2);
    assert.equal(r.stderr, '错误：缺少策略文件路径：netpolproof audit <policy.json>\n退出码：2\n');
  }
  {
    const r = spawn(['explain']);
    assert.equal(r.status, 2);
    assert.equal(r.stderr, '错误：缺少规则码：netpolproof explain NP103\n退出码：2\n');
  }
  {
    const r = spawn(['explain', 'nope']);
    assert.equal(r.status, 2);
    assert.equal(r.stderr, '错误：未登记的规则码：nope（可用 netpolproof rules 查看全部）\n退出码：2\n');
  }
  {
    const r = spawn(['frobnicate']);
    assert.equal(r.status, 2);
    assert.equal(r.stderr, '错误：不认识的子命令：frobnicate\n退出码：2\n');
  }
  // 不依赖 cwd：在 /tmp 下用绝对路径跑，结果与仓库根目录一致
  {
    const a = spawn(['audit', fixture('np107-udp-only')], { cwd: tmpdir() });
    const b = spawn(['audit', fixture('np107-udp-only')], { cwd: fileURLToPath(new URL('..', import.meta.url)) });
    assert.equal(a.status, 1);
    assert.equal(a.status, b.status);
    assert.equal(a.stdout, b.stdout);
    assert.equal(a.stderr, b.stderr);
  }
});

test('cli：api 汇总导出齐全（index.mjs）', () => {
  const expected = [
    'VERSION',
    'UsageError', 'PolicyError', 'ManifestError', 'ScenarioError', 'ERR_USAGE', 'ERR_POLICY', 'ERR_MANIFEST', 'ERR_SCENARIO',
    'VERDICTS', 'EXIT_CODES', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
    'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES', 'WITNESS_KINDS', 'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'finding',
    'PROTOCOLS', 'DIAL_PROTOCOLS', 'KNOWN_PORTS', 'POLICY_TYPES', 'parseIPv4', 'parseCidr', 'inCidr', 'ipBlockMatches', 'selectorMatches', 'defaultPolicyTypes', 'portEntryMatches',
    'SCHEMA', 'SECTIONS', 'OPAQUE', 'DIAL_SPECS', 'DEFAULTS', 'DIAL_NAMES', 'LIST_DIAL_NAMES', 'ENUM_DIAL_NAMES', 'BOOL_DIAL_NAMES', 'validatePolicy', 'opaqueDials', 'getDial', 'setDial', 'clonePolicy',
    'CLUSTER_CIDR', 'INTERNET_CIDR', 'NODE_IP', 'ATTACKER_IP', 'NAMESPACE_NAMES', 'NAMESPACES', 'BASE_PODS', 'HOST_NETWORK_POD', 'EXTERNALS', 'APP_PATHS', 'podSpec', 'topologyFor', 'validateTopology', 'resolveEndpoint', 'namespaceLabels',
    'DENY_COVERAGE', 'renderPolicies',
    'normalizeQuery', 'validatePolicies', 'peerMatches', 'evaluateDirection', 'evaluateReachability',
    'provePolicy',
    'KIND_OF_CODE', 'ALL_DIALS', 'PROBE_QUERIES', 'isDeviant', 'resetDial', 'isolateDial', 'effectiveConfig', 'collectWitnesses',
    'OBLIGATION_CODES', 'CODE_TO_OBLIGATION', 'auditPolicy', 'crossCheck',
    'render', 'renderText', 'renderJson', 'renderMarkdown', 'queryLabel', 'sideLabel', 'observationLabel', 'necessityLabel', 'layerShort', 'VERDICT_MARK', 'severityTag',
    'USAGE', 'parseArgs', 'loadPolicy', 'run', 'renderRules', 'renderExplain',
  ];
  assert.equal(expected.length, 102);
  assert.equal(new Set(expected).size, expected.length);
  assert.deepEqual(Object.keys(api).sort(), [...expected].sort());
  for (const name of expected) assert.notEqual(api[name], undefined, name);
  // 抽查类型
  assert.equal(typeof api.auditPolicy, 'function');
  assert.equal(typeof api.default, 'undefined');
  assert.equal(api.SCHEMA, 'netpolproof.policy.v1');
  assert.equal(api.VERSION, VERSION);
  assert.equal(api.RULES, RULES);
  // 端到端：api 组合与 CLI 结论一致
  const policy = api.validatePolicy(JSON.parse(JSON.stringify({ schema: api.SCHEMA, name: 'e2e', ports: { mode: 'any' } })));
  const result = api.auditPolicy(policy);
  assert.equal(result.verdict, 'bypassable');
  assert.equal(api.exitCodeForVerdict(result.verdict), 1);
  assert.deepEqual(result.findings.map((f) => f.code), ['NP106']);
  assert.equal(api.render(result, 'text').split('\n').at(-1), '退出码：1');
});
