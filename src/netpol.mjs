// L0：网络原语 —— 协议 / 端口 / IPv4 CIDR / 标签选择器 / NetworkPolicy 默认化规则。零内部依赖。
//
// 只实现模型用得到的那一部分 Kubernetes NetworkPolicy 语义：
//   · 协议：TCP / UDP / SCTP（端口条目的 protocol 缺省为 TCP）；
//   · 端口：条目不给 port 表示该协议的全部端口；给了 port 则必须同时匹配端口号与协议；
//   · 选择器：matchLabels 全部相等 + matchExpressions（In / NotIn / Exists / DoesNotExist），空对象匹配全部；
//   · ipBlock：cidr 命中且不落在任何 except 里；
//   · policyTypes 缺省：未声明时至少含 Ingress；含 egress 规则时再并上 Egress（K8s 的默认化规则）。
export const PROTOCOLS = ['TCP', 'UDP', 'SCTP'];

// 策略 dial protocols.allowed 只接受这两个取值（模型里没有以 SCTP 暴露端口的 Pod，收 SCTP 只会造出无法见证的悬空取值）。
export const DIAL_PROTOCOLS = ['TCP', 'UDP'];

// 端口 dial（ports.allowed 之外，拓扑里的 Pod 端口）：规范拓扑出现过的全部端口号。
export const KNOWN_PORTS = [53, 443, 5432, 6379, 8080, 9090, 9100];

export const POLICY_TYPES = ['Ingress', 'Egress'];

export function parseIPv4(text) {
  if (typeof text !== 'string') return null;
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

export function parseCidr(cidr) {
  if (typeof cidr !== 'string') return null;
  const m = cidr.match(/^([^/]+)\/(\d{1,2})$/);
  if (!m) return null;
  const ip = parseIPv4(m[1]);
  if (ip === null) return null;
  const prefix = Number(m[2]);
  if (prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  return { base: (ip & mask) >>> 0, mask };
}

export function inCidr(ip, cidr) {
  const addr = typeof ip === 'string' ? parseIPv4(ip) : ip;
  const block = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
  if (addr === null || addr === undefined || block === null) return false;
  return ((addr & block.mask) >>> 0) === block.base;
}

// peer.ipBlock 命中：cidr 命中且不落在任何 except 网段里。
export function ipBlockMatches(ip, block) {
  if (block === null || typeof block !== 'object' || typeof block.cidr !== 'string') return false;
  if (!inCidr(ip, block.cidr)) return false;
  const except = Array.isArray(block.except) ? block.except : [];
  for (const ex of except) {
    if (inCidr(ip, ex)) return false;
  }
  return true;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// 标签选择器：{} 匹配全部；matchLabels 全等；matchExpressions 逐条满足（AND）。
export function selectorMatches(selector, labels) {
  if (selector === undefined || selector === null) return true;
  if (!isPlainObject(selector)) return false;
  const have = isPlainObject(labels) ? labels : {};
  const matchLabels = selector.matchLabels;
  if (matchLabels !== undefined) {
    if (!isPlainObject(matchLabels)) return false;
    for (const [k, v] of Object.entries(matchLabels)) {
      if (have[k] !== v) return false;
    }
  }
  const exprs = selector.matchExpressions;
  if (exprs !== undefined) {
    if (!Array.isArray(exprs)) return false;
    for (const e of exprs) {
      if (!isPlainObject(e) || typeof e.key !== 'string' || typeof e.operator !== 'string') return false;
      const values = Array.isArray(e.values) ? e.values : [];
      const has = Object.hasOwn(have, e.key);
      if (e.operator === 'In') {
        if (!has || !values.includes(have[e.key])) return false;
      } else if (e.operator === 'NotIn') {
        if (has && values.includes(have[e.key])) return false;
      } else if (e.operator === 'Exists') {
        if (!has) return false;
      } else if (e.operator === 'DoesNotExist') {
        if (has) return false;
      } else {
        return false;
      }
    }
  }
  return true;
}

// policyTypes 的 K8s 默认化：显式声明就照用；未声明时至少含 Ingress，含 egress 规则再加 Egress。
export function defaultPolicyTypes(policy) {
  const declared = Array.isArray(policy?.policyTypes) ? policy.policyTypes : [];
  if (declared.length > 0) return [...declared];
  const hasEgress = Array.isArray(policy?.egress) && policy.egress.length > 0;
  return hasEgress ? ['Ingress', 'Egress'] : ['Ingress'];
}

// 端口条目匹配：protocol 缺省 TCP；port 缺省表示该协议的全部端口。
export function portEntryMatches(entry, port, protocol) {
  if (!isPlainObject(entry)) return false;
  const proto = entry.protocol === undefined ? 'TCP' : entry.protocol;
  if (proto !== protocol) return false;
  if (entry.port === undefined || entry.port === null) return true;
  return entry.port === port;
}
