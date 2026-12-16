// L0：错误类型 —— 用法错误、策略结构不合法、拓扑 / 清单不合法、查询不合法，一律映射到 CLI 退出码 2。
export const ERR_USAGE = 'ERR_USAGE';
export const ERR_POLICY = 'ERR_POLICY';
export const ERR_MANIFEST = 'ERR_MANIFEST';
export const ERR_SCENARIO = 'ERR_SCENARIO';

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = ERR_USAGE;
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = ERR_POLICY;
  }
}

export class ManifestError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ManifestError';
    this.code = ERR_MANIFEST;
  }
}

export class ScenarioError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScenarioError';
    this.code = ERR_SCENARIO;
  }
}
