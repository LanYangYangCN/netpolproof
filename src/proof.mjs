// L2：结构证明 —— 只读策略 dial，不构造流查询、不 import 求值器（engine）与见证搜索（witness）。
//
// 它只从 dial 之间的结构性关系推导：这份「默认拒绝基线 + 跨命名空间隔离 + 互联网边界 + 端口限定 +
// 协议白名单 + hostNetwork」策略有没有结构性缺口。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[], opaqueDials[] }。
// 义务状态有四种：
//   sound     该缺口在结构上被封死（或不可达 / 被别的策略遮蔽）；
//   unsound   结构性缺口：必有可复现的「流查询 + 求值观测」见证（见证层应能构造出来）；
//   warning   提示级偏离：不改变结论（当前未使用，保留档位）；
//   unproven  相关 dial 被声明为 opaque，该义务无法证明。
//
// ── 每条义务都做成「精确判据」──────────────────────────────────
//   P-DEFAULT-DENY-INGRESS    baseline.ingress≠cluster ⇒ 必有反例：公网地址直连未被任何 Ingress 策略选中的 Pod。
//                             遮蔽：isolation.crossNamespace=allowed 时每个命名空间都渲染 allow-cross-ns-ingress
//                             （podSelector: {}），internet.ingress=allowed 时每个命名空间都渲染
//                             allow-internet-ingress（podSelector: {}）—— 两者都让所有 Pod 被 Ingress 策略选中，
//                             不存在「未选中而默认放行」的 Pod，缺口休眠判 sound（放行本身分别由 NP103 / NP104 报告）。
//   P-DEFAULT-DENY-EGRESS     baseline.egress≠cluster ⇒ 必有反例：未被任何 Egress 策略选中的 Pod 直连公网。
//                             遮蔽：isolation.crossNamespace=allowed（allow-cross-ns-egress，podSelector: {}）
//                             或 internet.egress=allowed（allow-internet-egress，podSelector: {}）时休眠判 sound。
//   P-CROSS-NS-DENIED         isolation.crossNamespace=allowed ⇒ 必有反例：未声明的跨命名空间流被放行。
//   P-INTERNET-INGRESS-BLOCKED internet.ingress=allowed ⇒ 必有反例：公网地址直达集群内 Pod。
//   P-INTERNET-EGRESS-BLOCKED  internet.egress=allowed ⇒ 必有反例：集群内 Pod 直连公网。
//   P-PORTS-EXACT             ports.mode=any ⇒ 必有反例：应用路径的允许规则放行目标 Pod 的非路径端口。
//   P-UDP-DENIED              protocols.allowed 含 UDP ⇒ 必有反例：应用路径的 53 端口多开 UDP。
//   P-HOSTNET-DENIED          hostNetwork.allowed=true ⇒ 必有反例：hostNetwork Pod 的流不受策略约束（双向豁免）。
// 不可达 / 被遮蔽的缺口判 sound（休眠），而不是 unsound —— 否则见证层造不出反例，会被误报成两层矛盾（NP112）。
import { opaqueDials, getDial, DEFAULTS } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';

const eff = (policy, name) => {
  const v = getDial(policy, name);
  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;
};

export function provePolicy(policy) {
  const opaque = opaqueDials(policy);
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });

  for (const name of opaque) {
    add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);
  }

  const blocked = (id, claim, names) => {
    const list = names.filter((n) => getDial(policy, n) === 'opaque');
    if (list.length === 0) return false;
    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);
    return true;
  };

  // ── P-DEFAULT-DENY-INGRESS → NP101：每个命名空间都有 Ingress 默认拒绝 ──
  {
    const id = 'P-DEFAULT-DENY-INGRESS';
    const claim = '每个命名空间都有 Ingress 默认拒绝（baseline.ingress=cluster）：未被应用路径规则放行的入向流量一律拒绝，公网地址无法直连集群内 Pod';
    if (!blocked(id, claim, ['baseline.ingress', 'isolation.crossNamespace', 'internet.ingress'])) {
      const v = eff(policy, 'baseline.ingress');
      if (v === 'cluster') {
        add(id, claim, 'sound', 'baseline.ingress=cluster：4 个命名空间各有一条 default-deny-ingress（podSelector: {}）');
      } else if (eff(policy, 'isolation.crossNamespace') === 'allowed') {
        add(id, claim, 'sound', `baseline.ingress=${v}，但 isolation.crossNamespace=allowed 让每个命名空间都渲染 allow-cross-ns-ingress（podSelector: {}）：所有 Pod 仍被 Ingress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；跨命名空间放行本身见 NP103）`);
      } else if (eff(policy, 'internet.ingress') === 'allowed') {
        add(id, claim, 'sound', `baseline.ingress=${v}，但 internet.ingress=allowed 让每个命名空间都渲染 allow-internet-ingress（podSelector: {}）：所有 Pod 仍被 Ingress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；互联网入向放行本身见 NP104）`);
      } else {
        add(id, claim, 'unsound', `baseline.ingress=${v}：至少一个命名空间没有 default-deny-ingress，且没有任何 Ingress 策略以 podSelector: {} 选中该命名空间的 Pod —— 这些 Pod 保持默认放行，任意来源（含公网地址）的流量都能进`);
      }
    }
  }

  // ── P-DEFAULT-DENY-EGRESS → NP102：每个命名空间都有 Egress 默认拒绝 ────
  {
    const id = 'P-DEFAULT-DENY-EGRESS';
    const claim = '每个命名空间都有 Egress 默认拒绝（baseline.egress=cluster）：未被应用路径规则放行的出向流量一律拒绝，集群内 Pod 无法直连公网';
    if (!blocked(id, claim, ['baseline.egress', 'isolation.crossNamespace', 'internet.egress'])) {
      const v = eff(policy, 'baseline.egress');
      if (v === 'cluster') {
        add(id, claim, 'sound', 'baseline.egress=cluster：4 个命名空间各有一条 default-deny-egress（podSelector: {}）');
      } else if (eff(policy, 'isolation.crossNamespace') === 'allowed') {
        add(id, claim, 'sound', `baseline.egress=${v}，但 isolation.crossNamespace=allowed 让每个命名空间都渲染 allow-cross-ns-egress（podSelector: {}）：所有 Pod 仍被 Egress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；跨命名空间放行本身见 NP103）`);
      } else if (eff(policy, 'internet.egress') === 'allowed') {
        add(id, claim, 'sound', `baseline.egress=${v}，但 internet.egress=allowed 让每个命名空间都渲染 allow-internet-egress（podSelector: {}）：所有 Pod 仍被 Egress 策略选中，不存在「未选中而默认放行」的 Pod（缺口被遮蔽；互联网出向放行本身见 NP105）`);
      } else {
        add(id, claim, 'unsound', `baseline.egress=${v}：至少一个命名空间没有 default-deny-egress，且没有任何 Egress 策略以 podSelector: {} 选中该命名空间的 Pod —— 这些 Pod 保持默认放行，可直连公网地址`);
      }
    }
  }

  // ── P-CROSS-NS-DENIED → NP103：跨命名空间流量默认拒绝 ────────────
  {
    const id = 'P-CROSS-NS-DENIED';
    const claim = '跨命名空间流量默认拒绝（isolation.crossNamespace=denied）：只有声明的应用路径能跨命名空间，其余跨命名空间流一律拒绝';
    if (!blocked(id, claim, ['isolation.crossNamespace'])) {
      if (eff(policy, 'isolation.crossNamespace') === 'denied') {
        add(id, claim, 'sound', 'isolation.crossNamespace=denied：没有 allow-cross-ns-egress / allow-cross-ns-ingress 规则，未声明的跨命名空间流没有放行依据');
      } else {
        add(id, claim, 'unsound', 'isolation.crossNamespace=allowed：每个命名空间渲染 allow-cross-ns-egress / allow-cross-ns-ingress（namespaceSelector: {}，不限定端口与协议），未声明的跨命名空间流也被放行');
      }
    }
  }

  // ── P-INTERNET-INGRESS-BLOCKED → NP104：互联网入向阻断 ───────────
  {
    const id = 'P-INTERNET-INGRESS-BLOCKED';
    const claim = '互联网入向阻断（internet.ingress=blocked）：公网地址不能直接访问集群内 Pod';
    if (!blocked(id, claim, ['internet.ingress'])) {
      if (eff(policy, 'internet.ingress') === 'blocked') {
        add(id, claim, 'sound', 'internet.ingress=blocked：没有 allow-internet-ingress 规则，ipBlock 0.0.0.0/0 的入向放行不存在');
      } else {
        add(id, claim, 'unsound', 'internet.ingress=allowed：每个命名空间渲染 allow-internet-ingress（ipBlock 0.0.0.0/0，except 集群 Pod CIDR），公网地址可直连集群内任意 Pod 的任意端口');
      }
    }
  }

  // ── P-INTERNET-EGRESS-BLOCKED → NP105：互联网出向阻断 ────────────
  {
    const id = 'P-INTERNET-EGRESS-BLOCKED';
    const claim = '互联网出向阻断（internet.egress=blocked）：集群内 Pod 不能直连公网';
    if (!blocked(id, claim, ['internet.egress'])) {
      if (eff(policy, 'internet.egress') === 'blocked') {
        add(id, claim, 'sound', 'internet.egress=blocked：没有 allow-internet-egress 规则，ipBlock 0.0.0.0/0 的出向放行不存在');
      } else {
        add(id, claim, 'unsound', 'internet.egress=allowed：每个命名空间渲染 allow-internet-egress（ipBlock 0.0.0.0/0，except 集群 Pod CIDR），集群内 Pod 可把数据外带到公网地址');
      }
    }
  }

  // ── P-PORTS-EXACT → NP106：应用路径允许规则限定端口 ──────────────
  {
    const id = 'P-PORTS-EXACT';
    const claim = '应用路径的允许规则限定到路径端口（ports.mode=exact）：路径之外的服务端口不被顺带放行';
    if (!blocked(id, claim, ['ports.mode'])) {
      if (eff(policy, 'ports.mode') === 'exact') {
        add(id, claim, 'sound', 'ports.mode=exact：应用路径的允许规则用 ports 字段限定到路径端口 × protocols.allowed');
      } else {
        add(id, claim, 'unsound', 'ports.mode=any：应用路径的允许规则省略 ports 字段，等于放行目标 Pod 的全部端口与协议，路径之外的服务端口（如 backend/api 的 9090）也被打开');
      }
    }
  }

  // ── P-UDP-DENIED → NP107：协议白名单不含 UDP ────────────────────
  {
    const id = 'P-UDP-DENIED';
    const claim = '应用路径的允许规则只覆盖 TCP（protocols.allowed 不含 UDP）：路径端口的 UDP 不被顺带放行';
    if (!blocked(id, claim, ['protocols.allowed'])) {
      const allow = eff(policy, 'protocols.allowed');
      if (!allow.includes('UDP')) {
        add(id, claim, 'sound', `protocols.allowed=[${allow.join(', ')}]：不含 UDP，应用路径规则没有 UDP 条目`);
      } else {
        add(id, claim, 'unsound', `protocols.allowed=[${allow.join(', ')}] 含 UDP：应用路径规则按同一端口号同时渲染 TCP 与 UDP 条目，路径端口的 UDP（如 data/dns 的 53/UDP）被一并放行`);
      }
    }
  }

  // ── P-HOSTNET-DENIED → NP108：不放行 hostNetwork 工作负载 ────────
  {
    const id = 'P-HOSTNET-DENIED';
    const claim = '不放行 hostNetwork 工作负载（hostNetwork.allowed=false）：hostNetwork Pod 不在拓扑内，其流量不受策略约束的路径不存在';
    if (!blocked(id, claim, ['hostNetwork.allowed'])) {
      if (eff(policy, 'hostNetwork.allowed') !== true) {
        add(id, claim, 'sound', 'hostNetwork.allowed=false：不放行 hostNetwork 工作负载，规范拓扑里不含 hostNetwork Pod');
      } else {
        add(id, claim, 'unsound', 'hostNetwork.allowed=true：hostNetwork Pod 被放进拓扑，其流量双向豁免于 NetworkPolicy（exempt=host-network），可直达任意 Pod 的任意端口');
      }
    }
  }

  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
