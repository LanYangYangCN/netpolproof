// L1：策略校验与归一 —— 把「一份被声明的网络隔离策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
//
// 被审对象是一份「集群网络隔离策略」声明：6 个 section、8 个 dial：
//   baseline.ingress         每个命名空间的 Ingress 默认拒绝覆盖（cluster / partial / none）
//   baseline.egress          每个命名空间的 Egress 默认拒绝覆盖（cluster / partial / none）
//   isolation.crossNamespace 跨命名空间流量（denied / allowed）
//   internet.ingress         互联网入向（blocked / allowed）
//   internet.egress          互联网出向（blocked / allowed）
//   ports.mode               应用路径允许规则是否限定端口（exact / any）
//   protocols.allowed        应用路径允许规则覆盖的协议集合（[TCP, UDP] 的子集）
//   hostNetwork.allowed      是否放行 hostNetwork 工作负载（bool）
// 任何 dial 都可以写成字符串 "opaque" —— 表示该处行为不在模型内（弃权，不冒充 sound）。
import { PolicyError } from './errors.mjs';
import { DIAL_PROTOCOLS } from './netpol.mjs';

export const SCHEMA = 'netpolproof.policy.v1';

export const SECTIONS = ['baseline', 'isolation', 'internet', 'ports', 'protocols', 'hostNetwork'];

export const OPAQUE = 'opaque';

// 全部 dial 的登记表（顺序固定：按 section 分组；列表 → 枚举 → 布尔）。
// 默认值是一份严格策略：每个命名空间都有 Ingress / Egress 默认拒绝；跨命名空间 denied；互联网进出 blocked；
// 应用路径规则限定端口（exact）；协议只允许 TCP；不放行 hostNetwork 工作负载。
export const DIAL_SPECS = [
  { name: 'baseline.ingress', section: 'baseline', key: 'ingress', type: 'enum', values: ['cluster', 'partial', 'none'], default: 'cluster' },
  { name: 'baseline.egress', section: 'baseline', key: 'egress', type: 'enum', values: ['cluster', 'partial', 'none'], default: 'cluster' },
  { name: 'isolation.crossNamespace', section: 'isolation', key: 'crossNamespace', type: 'enum', values: ['denied', 'allowed'], default: 'denied' },
  { name: 'internet.ingress', section: 'internet', key: 'ingress', type: 'enum', values: ['blocked', 'allowed'], default: 'blocked' },
  { name: 'internet.egress', section: 'internet', key: 'egress', type: 'enum', values: ['blocked', 'allowed'], default: 'blocked' },
  { name: 'ports.mode', section: 'ports', key: 'mode', type: 'enum', values: ['exact', 'any'], default: 'exact' },
  { name: 'protocols.allowed', section: 'protocols', key: 'allowed', type: 'list', values: DIAL_PROTOCOLS, default: ['TCP'] },
  { name: 'hostNetwork.allowed', section: 'hostNetwork', key: 'allowed', type: 'bool', default: false },
];

export const DEFAULTS = Object.fromEntries(DIAL_SPECS.map((d) => [d.name, Array.isArray(d.default) ? [...d.default] : d.default]));
export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name);
export const LIST_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'list').map((d) => d.name);
export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);
export const BOOL_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'bool').map((d) => d.name);

const TOP_KEYS = ['schema', 'name', ...SECTIONS];

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function pickList(value, name, spec) {
  if (value === undefined) return [...spec.default];
  if (value === OPAQUE) return OPAQUE;
  if (!Array.isArray(value)) {
    throw new PolicyError(`${name} 必须是取值数组或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  if (value.length === 0) {
    throw new PolicyError(`${name} 不能是空数组（至少列出一个协议：${spec.values.join(' / ')}）`);
  }
  const seen = new Set();
  for (const v of value) {
    if (typeof v !== 'string' || !spec.values.includes(v)) {
      throw new PolicyError(`${name} 含不认识的取值 ${JSON.stringify(v)}（可用：${spec.values.join(' / ')}）`);
    }
    if (seen.has(v)) throw new PolicyError(`${name} 里 ${v} 出现了不止一次`);
    seen.add(v);
  }
  return [...value];
}

function pickEnum(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'string' || !spec.values.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${spec.values.join(' / ')} 或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickBool(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'boolean') {
    throw new PolicyError(`${name} 必须是 true / false 或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

const PICKERS = { list: pickList, enum: pickEnum, bool: pickBool };

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);
  }
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  const sections = {};
  for (const section of SECTIONS) {
    const rawSection = raw[section];
    if (rawSection === undefined) {
      sections[section] = {};
    } else if (!isPlainObject(rawSection)) {
      throw new PolicyError(`${section} 必须是 JSON 对象`);
    } else {
      sections[section] = { ...rawSection };
    }
  }

  for (const section of SECTIONS) {
    const allowed = DIAL_SPECS.filter((s) => s.section === section).map((s) => s.key);
    for (const k of Object.keys(sections[section])) {
      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);
    }
  }

  for (const spec of DIAL_SPECS) {
    const rawValue = sections[spec.section][spec.key];
    sections[spec.section][spec.key] = PICKERS[spec.type](rawValue, spec.name, spec);
  }

  return {
    schema: SCHEMA,
    name,
    baseline: { ingress: sections.baseline.ingress, egress: sections.baseline.egress },
    isolation: { crossNamespace: sections.isolation.crossNamespace },
    internet: { ingress: sections.internet.ingress, egress: sections.internet.egress },
    ports: { mode: sections.ports.mode },
    protocols: { allowed: sections.protocols.allowed },
    hostNetwork: { allowed: sections.hostNetwork.allowed },
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定（按 DIAL_SPECS 登记顺序），供 NP111 与结构证明的义务使用。
export function opaqueDials(policy) {
  const out = [];
  for (const spec of DIAL_SPECS) {
    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);
  }
  return out;
}

export function getDial(policy, name) {
  const [section, key] = name.split('.');
  return policy?.[section]?.[key];
}

export function setDial(policy, name, value) {
  const [section, key] = name.split('.');
  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  return {
    ...policy,
    [section]: { ...policy[section], [key]: Array.isArray(value) ? [...value] : value },
  };
}

export function clonePolicy(policy) {
  return {
    ...policy,
    baseline: { ...policy.baseline },
    isolation: { ...policy.isolation },
    internet: { ...policy.internet },
    ports: { ...policy.ports },
    protocols: { ...policy.protocols, allowed: Array.isArray(policy.protocols.allowed) ? [...policy.protocols.allowed] : policy.protocols.allowed },
    hostNetwork: { ...policy.hostNetwork },
  };
}
