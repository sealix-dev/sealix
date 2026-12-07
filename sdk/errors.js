export class SealixError extends Error {
  constructor(message, { code = "error", status = 0, checks } = {}) { super(message); this.name = "SealixError"; this.code = code; this.status = status; if (checks) this.checks = checks; }
}

// Checks with ok === false block a run. ok === null are shown, not decided here (for example Intel's DCAP signature).
export const failed = (checks) => checks.filter((c) => c.ok === false);
