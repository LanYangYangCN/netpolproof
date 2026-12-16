// L6：公共 API 汇总（纯 re-export）。
export { VERSION } from './version.mjs';
export { UsageError, PolicyError, ManifestError, ScenarioError, ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO } from './errors.mjs';
export {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from './verdict.mjs';
export {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from './rules.mjs';
export {
  PROTOCOLS, DIAL_PROTOCOLS, KNOWN_PORTS, POLICY_TYPES, parseIPv4, parseCidr, inCidr, ipBlockMatches,
  selectorMatches, defaultPolicyTypes, portEntryMatches,
} from './netpol.mjs';
export {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, LIST_DIAL_NAMES, ENUM_DIAL_NAMES, BOOL_DIAL_NAMES,
  validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from './policy.mjs';
export {
  CLUSTER_CIDR, INTERNET_CIDR, NODE_IP, ATTACKER_IP, NAMESPACE_NAMES, NAMESPACES, BASE_PODS, HOST_NETWORK_POD, EXTERNALS,
  APP_PATHS, podSpec, topologyFor, validateTopology, resolveEndpoint, namespaceLabels,
} from './topology.mjs';
export { DENY_COVERAGE, renderPolicies } from './render.mjs';
export {
  normalizeQuery, validatePolicies, peerMatches, evaluateDirection, evaluateReachability,
} from './engine.mjs';
export { provePolicy } from './proof.mjs';
export {
  KIND_OF_CODE, ALL_DIALS, PROBE_QUERIES, isDeviant, resetDial, isolateDial, effectiveConfig, collectWitnesses,
} from './witness.mjs';
export { OBLIGATION_CODES, CODE_TO_OBLIGATION, auditPolicy, crossCheck } from './audit.mjs';
export {
  render, renderText, renderJson, renderMarkdown, queryLabel, sideLabel, observationLabel, necessityLabel, layerShort,
  VERDICT_MARK, severityTag,
} from './report.mjs';
export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';
