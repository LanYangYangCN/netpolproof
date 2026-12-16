// L0：三值结论 ↔ 退出码。零内部依赖。
//
// 结论优先级：bypassable（已证实存在被放行、却越过所声称隔离闸的流）> unproven（有 opaque dial 或两层证据矛盾）> sound。
// 「不知道」永远不折叠成 sound。
export const VERDICTS = {
  SOUND: 'sound',
  BYPASSABLE: 'bypassable',
  UNPROVEN: 'unproven',
};

export const EXIT_CODES = {
  SOUND: 0,
  BYPASSABLE: 1,
  USAGE: 2,
  UNPROVEN: 3,
};

// 会改变结论的严重度：critical / error → bypassable；unproven → unproven；warning 只是提示。
export function effectOfSeverity(severity) {
  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;
  if (severity === 'unproven') return VERDICTS.UNPROVEN;
  return null;
}

export function verdictFromFindings(findings) {
  let verdict = VERDICTS.SOUND;
  for (const f of findings) {
    const effect = effectOfSeverity(f.severity);
    if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;
    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.UNPROVEN;
  }
  return verdict;
}

export function exitCodeForVerdict(verdict) {
  if (verdict === VERDICTS.SOUND) return EXIT_CODES.SOUND;
  if (verdict === VERDICTS.BYPASSABLE) return EXIT_CODES.BYPASSABLE;
  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;
  return EXIT_CODES.USAGE;
}

export function combineProofStatuses(statuses) {
  if (statuses.includes('unsound')) return 'unsound';
  if (statuses.includes('unproven')) return 'unproven';
  return 'sound';
}
