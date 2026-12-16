// 演示：一条命令看完 netpolproof 能回答的二十二个问题。node examples/demo.mjs
//   1. minimal.json                                  —— 默认严格口径（入向/出向默认拒绝覆盖全部命名空间 · 跨命名空间拒绝 ·
//                                                       互联网进出阻断 · 路径端口精确 · 协议仅 TCP · 不放行 hostNetwork）→ sound
//   2. sound-strict.json                             —— 显式写全的严格口径 → sound
//   3. np101-missing-default-deny-ingress-none.json  —— baseline.ingress=none：入向默认拒绝一条都没有 → bypassable（NP101）
//   4. np101-missing-default-deny-ingress-partial.json —— baseline.ingress=partial：frontend/backend 漏了 → bypassable（NP101）
//   5. np102-missing-default-deny-egress-none.json   —— baseline.egress=none：出向默认拒绝一条都没有 → bypassable（NP102）
//   6. np102-missing-default-deny-egress-partial.json —— baseline.egress=partial：data 漏了 → bypassable（NP102）
//   7. np103-cross-namespace-allowed.json            —— isolation.crossNamespace=allowed → bypassable（NP103）
//   8. np104-internet-ingress-allowed.json           —— internet.ingress=allowed → bypassable（NP104）
//   9. np105-internet-egress-allowed.json            —— internet.egress=allowed → bypassable（NP105）
//  10. np106-all-ports-on-app-path.json              —— ports.mode=any：路径规则省略 ports → bypassable（NP106）
//  11. np107-udp-protocol-allowed.json               —— protocols.allowed=[TCP, UDP] → bypassable（NP107）
//  12. np107-udp-only.json                           —— protocols.allowed=[UDP]（TCP 都不放了，UDP 仍放行）→ bypassable（NP107）
//  13. np108-host-network-bypass.json                —— hostNetwork.allowed=true → bypassable（NP108）
//  14. masked-baseline-by-crossns.json               —— baseline.ingress/egress=none + crossNamespace=allowed：
//                                                       基线缺口被跨命名空间放行遮蔽（P-DEFAULT-DENY-* 休眠 sound）→ bypassable（NP103）
//  15. masked-baseline-by-internet.json              —— baseline.ingress/egress=none + 互联网进出放行：
//                                                       基线缺口被互联网放行遮蔽，两条互联网见证被彼此遮蔽（masked）→ bypassable（NP104 + NP105）
//  16. masked-ports-by-crossns.json                  —— ports.mode=any + crossNamespace=allowed：
//                                                       NP106 的流被跨命名空间规则遮蔽（masked）→ bypassable（NP103 + NP106）
//  17. masked-udp-by-any.json                        —— protocols 含 UDP + ports.mode=any：
//                                                       NP107 的流被 NP106 的规则遮蔽（masked）→ bypassable（NP106 + NP107）
//  18. multi-unsafe.json                             —— 除 baseline 外的六处偏离叠加 → bypassable（NP103..NP108）
//  19. np111-opaque-baseline.json                    —— baseline.ingress=opaque：入向基线义务无法证明 → unproven（NP111）
//  20. np111-opaque-crossns.json                     —— isolation.crossNamespace=opaque → unproven（NP111）
//  21. np111-opaque-multi.json                       —— ports.mode / protocols.allowed / hostNetwork.allowed 三个 opaque → unproven（NP111）
//  22. unsafe-plus-opaque.json                       —— bypassable 与 opaque 并存：已证实的违规优先 → bypassable（NP105 + NP108 + NP111）
//
// 每个场景都断言「结论 + 退出码 + 规则码数组」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SOUND = EXIT_CODES.SOUND;
const BYP = EXIT_CODES.BYPASSABLE;
const UNP = EXIT_CODES.UNPROVEN;

const SCENARIOS = [
  { file: 'minimal.json', verdict: 'sound', exit: SOUND, codes: [], note: '默认严格口径（八项安全默认值）' },
  { file: 'sound-strict.json', verdict: 'sound', exit: SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'np101-missing-default-deny-ingress-none.json', verdict: 'bypassable', exit: BYP, codes: ['NP101'], note: 'baseline.ingress=none：入向默认拒绝一条都没有' },
  { file: 'np101-missing-default-deny-ingress-partial.json', verdict: 'bypassable', exit: BYP, codes: ['NP101'], note: 'baseline.ingress=partial：frontend/backend 漏了' },
  { file: 'np102-missing-default-deny-egress-none.json', verdict: 'bypassable', exit: BYP, codes: ['NP102'], note: 'baseline.egress=none：出向默认拒绝一条都没有' },
  { file: 'np102-missing-default-deny-egress-partial.json', verdict: 'bypassable', exit: BYP, codes: ['NP102'], note: 'baseline.egress=partial：data 漏了' },
  { file: 'np103-cross-namespace-allowed.json', verdict: 'bypassable', exit: BYP, codes: ['NP103'], note: 'isolation.crossNamespace=allowed' },
  { file: 'np104-internet-ingress-allowed.json', verdict: 'bypassable', exit: BYP, codes: ['NP104'], note: 'internet.ingress=allowed' },
  { file: 'np105-internet-egress-allowed.json', verdict: 'bypassable', exit: BYP, codes: ['NP105'], note: 'internet.egress=allowed' },
  { file: 'np106-all-ports-on-app-path.json', verdict: 'bypassable', exit: BYP, codes: ['NP106'], note: 'ports.mode=any：路径规则省略 ports' },
  { file: 'np107-udp-protocol-allowed.json', verdict: 'bypassable', exit: BYP, codes: ['NP107'], note: 'protocols.allowed=[TCP, UDP]' },
  { file: 'np107-udp-only.json', verdict: 'bypassable', exit: BYP, codes: ['NP107'], note: 'protocols.allowed=[UDP]' },
  { file: 'np108-host-network-bypass.json', verdict: 'bypassable', exit: BYP, codes: ['NP108'], note: 'hostNetwork.allowed=true' },
  { file: 'masked-baseline-by-crossns.json', verdict: 'bypassable', exit: BYP, codes: ['NP103'], note: '基线缺口被跨命名空间放行遮蔽（NP103）' },
  { file: 'masked-baseline-by-internet.json', verdict: 'bypassable', exit: BYP, codes: ['NP104', 'NP105'], note: '基线缺口被互联网放行遮蔽，两条见证互相遮蔽（masked）' },
  { file: 'masked-ports-by-crossns.json', verdict: 'bypassable', exit: BYP, codes: ['NP103', 'NP106'], note: 'NP106 的流被跨命名空间规则遮蔽（masked）' },
  { file: 'masked-udp-by-any.json', verdict: 'bypassable', exit: BYP, codes: ['NP106', 'NP107'], note: 'NP107 的流被 NP106 的规则遮蔽（masked）' },
  { file: 'multi-unsafe.json', verdict: 'bypassable', exit: BYP, codes: ['NP103', 'NP104', 'NP105', 'NP106', 'NP107', 'NP108'], note: '六处偏离叠加' },
  { file: 'np111-opaque-baseline.json', verdict: 'unproven', exit: UNP, codes: ['NP111'], note: 'baseline.ingress=opaque：弃权' },
  { file: 'np111-opaque-crossns.json', verdict: 'unproven', exit: UNP, codes: ['NP111'], note: 'isolation.crossNamespace=opaque：弃权' },
  { file: 'np111-opaque-multi.json', verdict: 'unproven', exit: UNP, codes: ['NP111'], note: '三个 dial 为 opaque：多处弃权' },
  { file: 'unsafe-plus-opaque.json', verdict: 'bypassable', exit: BYP, codes: ['NP105', 'NP108', 'NP111'], note: 'bypassable 与 opaque 并存：已证实的违规优先' },
];

// 详细报告只打印 4 个代表场景（sound / 单缺陷 / masked 遮蔽归因 / opaque），其余在总结里一行带过。
const DETAILED = new Set([
  'sound-strict.json',
  'np103-cross-namespace-allowed.json',
  'masked-baseline-by-internet.json',
  'np111-opaque-multi.json',
]);

const detail = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({
    file: sc.file, verdict: result.verdict, exit: code, codes,
    expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note,
  });
  if (DETAILED.has(sc.file)) detail.push(render(result, 'text'));
}

const lines = [];
lines.push('netpolproof 演示：二十二份 Kubernetes NetworkPolicy 隔离策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(detail.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(50)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
