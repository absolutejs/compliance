import { createHash } from "node:crypto";
import {
  categories,
  criteria,
  catalogVersion,
  isCriterion,
  type Category,
  type Criterion,
} from "./soc2Catalog";
import type { EvidenceSource } from "./index";
export * from "./soc2Catalog";

export const dayMs = 86_400_000;
export const dayStart = (at: number) => Math.floor(at / dayMs) * dayMs;
export type Scope = { system: string; environment: string };
export type Review = {
  by: string;
  at: number;
  decision: "accepted" | "rejected";
  reason?: string;
};
export type Submission = Scope & {
  id: string;
  criterion: Criterion;
  reference: string;
  submittedBy: string;
  submittedAt: number;
  start: number;
  end: number;
  review?: Review;
  artifactSha256?: string;
};
export type DailyCheck = {
  id: string;
  criterion: Criterion;
  title: string;
  guidance: string;
};
export type Observation = Scope & {
  id: string;
  at: number;
  outcome: "ok" | "exception" | "unavailable";
  population: number;
  exceptions: number;
};
export type Collector = DailyCheck & {
  run: (
    signal: AbortSignal,
  ) => Promise<{ population: number; exceptions: number }>;
};
export type AssessmentInput = Scope & {
  asOf: number;
  days: number;
  categories: readonly Category[];
  checks: readonly DailyCheck[];
  observations: readonly Observation[];
  submissions: readonly Submission[];
};
export type Readiness =
  | "exception"
  | "unavailable"
  | "pending"
  | "missing"
  | "stale"
  | "partial"
  | "documented";
const priority: Readiness[] = [
  "exception",
  "unavailable",
  "pending",
  "missing",
  "stale",
  "partial",
  "documented",
];
const identifier = (s: unknown): s is string =>
  typeof s === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(s);
const validTime = (n: number) =>
  Number.isSafeInteger(n) && n >= 0 && n <= 8.64e15;
function requireValid(ok: unknown, field: string): asserts ok {
  if (!ok) throw new TypeError("Invalid SOC 2 " + field);
}
function validateScope(s: Scope, expected: Scope = s) {
  requireValid(
    identifier(s.system) &&
      identifier(s.environment) &&
      s.system === expected.system &&
      s.environment === expected.environment,
    "scope",
  );
}
export function validateSubmission(s: Submission, scope: Scope, now: number) {
  validateScope(s, scope);
  requireValid(
    validTime(now) &&
      identifier(s.id) &&
      identifier(s.submittedBy) &&
      isCriterion(s.criterion) &&
      identifier(s.reference),
    "submission",
  );
  requireValid(
    validTime(s.start) &&
      validTime(s.end) &&
      dayStart(s.start) === s.start &&
      dayStart(s.end) === s.end &&
      s.start <= s.end &&
      s.end <= s.submittedAt &&
      validTime(s.submittedAt) &&
      s.submittedAt <= now,
    "coverage dates",
  );
  requireValid(
    s.artifactSha256 === undefined ||
      (typeof s.artifactSha256 === "string" &&
        /^[0-9a-f]{64}$/.test(s.artifactSha256)),
    "artifact digest",
  );
  const r = s.review;
  if (r !== undefined) {
    requireValid(
      r &&
        identifier(r.by) &&
        r.by !== s.submittedBy &&
        validTime(r.at) &&
        r.at >= s.submittedAt &&
        r.at <= now,
      "independent review",
    );
    requireValid(
      (r.decision === "accepted" || r.decision === "rejected") &&
        (r.reason === undefined || identifier(r.reason)) &&
        (r.decision !== "rejected" || identifier(r.reason)),
      "review decision",
    );
  }
}
function validateCheck(c: DailyCheck) {
  requireValid(
    identifier(c.id) &&
      isCriterion(c.criterion) &&
      [c.title, c.guidance].every(
        (v) => typeof v === "string" && v.trim().length > 0 && v.length <= 500,
      ),
    "daily check",
  );
}
function validCounts(c: { population: number; exceptions: number }) {
  return (
    Number.isSafeInteger(c.population) &&
    c.population >= 0 &&
    Number.isSafeInteger(c.exceptions) &&
    c.exceptions >= 0 &&
    c.exceptions <= c.population
  );
}
function validateObservation(o: Observation, scope: Scope, now: number) {
  validateScope(o, scope);
  requireValid(
    validTime(o.at) &&
      o.at <= now &&
      validCounts(o) &&
      o.outcome ===
        (o.population === 0
          ? "unavailable"
          : o.exceptions
            ? "exception"
            : "ok"),
    "observation",
  );
}
export async function collectDaily(
  scope: Scope,
  checks: readonly Collector[],
  options: { now?: () => number; timeoutMs?: number } = {},
): Promise<Observation[]> {
  validateScope(scope);
  const timeout = options.timeoutMs ?? 10000;
  requireValid(
    Number.isSafeInteger(timeout) && timeout > 0 && timeout <= 300000,
    "timeout",
  );
  const seen = new Set<string>();
  for (const c of checks) {
    validateCheck(c);
    requireValid(!seen.has(c.id) && typeof c.run === "function", "collector");
    seen.add(c.id);
  }
  const rows: Observation[] = [];
  for (const c of checks) {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let population = 0,
      exceptions = 0;
    try {
      const counts = await Promise.race([
        Promise.resolve().then(() => c.run(controller.signal)),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            reject(new Error("Timed out"));
            controller.abort();
          }, timeout);
        }),
      ]);
      if (validCounts(counts)) ({ population, exceptions } = counts);
    } catch {
      /* Fail closed. Raw exception text may contain sensitive data. */
    } finally {
      clearTimeout(timer);
    }
    const at = (options.now ?? Date.now)();
    requireValid(validTime(at), "collection time");
    rows.push({
      system: scope.system,
      environment: scope.environment,
      id: c.id,
      at,
      population,
      exceptions,
      outcome:
        population === 0 ? "unavailable" : exceptions ? "exception" : "ok",
    });
  }
  return rows;
}
const worst = (states: Readiness[]): Readiness =>
  priority.find((state) => states.includes(state)) ?? "missing";
const ascending = (a: Submission, b: Submission) =>
  a.submittedAt - b.submittedAt || a.id.localeCompare(b.id, "en");
export function assessSoc2(input: AssessmentInput) {
  validateScope(input);
  const { asOf, days } = input;
  const end = dayStart(asOf),
    start = end - (days - 1) * dayMs;
  requireValid(
    validTime(asOf) &&
      validTime(start) &&
      Number.isSafeInteger(days) &&
      days >= 1 &&
      days <= 3660,
    "review window",
  );
  requireValid(
    input.categories.includes("Security") &&
      input.categories.every((c) => categories.includes(c)) &&
      new Set(input.categories).size === input.categories.length,
    "categories",
  );
  const selected = categories.filter((c) => input.categories.includes(c));
  const checks = new Map<string, DailyCheck>();
  for (const c of input.checks) {
    validateCheck(c);
    requireValid(!checks.has(c.id), "duplicate daily check");
    checks.set(c.id, {
      id: c.id,
      criterion: c.criterion,
      title: c.title,
      guidance: c.guidance,
    });
  }
  const ids = new Set<string>();
  const submissions = input.submissions
    .map((s) => {
      validateSubmission(s, input, asOf);
      requireValid(!ids.has(s.id), "duplicate submission");
      ids.add(s.id);
      const {
        system,
        environment,
        id,
        criterion,
        reference,
        submittedAt,
        submittedBy,
        start,
        end,
        review,
        artifactSha256,
      } = s;
      return {
        system,
        environment,
        id,
        criterion,
        reference,
        submittedAt,
        submittedBy,
        start,
        end,
        ...(artifactSha256 ? { artifactSha256 } : {}),
        ...(review
          ? {
              review: {
                by: review.by,
                decision: review.decision,
                at: review.at,
                ...(review.reason ? { reason: review.reason } : {}),
              },
            }
          : {}),
      };
    })
    .sort(ascending);
  const observations = input.observations
    .map((o) => {
      validateObservation(o, input, asOf);
      requireValid(checks.has(o.id), "unknown daily check");
      const { system, environment, id, at, outcome, population, exceptions } =
        o;
      return { system, environment, id, at, outcome, population, exceptions };
    })
    .sort((a, b) => a.at - b.at || a.id.localeCompare(b.id, "en"));
  const controls = criteria
    .filter((c) => selected.includes(c.category))
    .map((c) => {
      const history = submissions.filter((s) => s.criterion === c.id);
      const records = history.filter((s) => s.end >= start);
      const covered = new Set<number>();
      for (const record of records)
        if (record.review?.decision === "accepted") {
          for (
            let d = Math.max(start, record.start);
            d <= record.end;
            d += dayMs
          )
            covered.add(d);
        }
      const pending = records.filter((r) => !r.review).length;
      const manual: Readiness = pending
        ? "pending"
        : covered.size === days
          ? "documented"
          : covered.size
            ? "partial"
            : records.length
              ? "exception"
              : history.length
                ? "stale"
                : "missing";
      const signals = [...checks.values()]
        .filter((check) => check.criterion === c.id)
        .map((check) => {
          const history = observations.filter((o) => o.id === check.id);
          const rows = history.filter((o) => o.at >= start);
          const observedDays = new Set(rows.map((o) => dayStart(o.at))).size;
          const exceptionDays = new Set(
            rows
              .filter((o) => o.outcome === "exception")
              .map((o) => dayStart(o.at)),
          ).size;
          const unavailableDays = new Set(
            rows
              .filter((o) => o.outcome === "unavailable")
              .map((o) => dayStart(o.at)),
          ).size;
          const latest = history.at(-1);
          const state: Readiness = exceptionDays
            ? "exception"
            : unavailableDays
              ? "unavailable"
              : !latest
                ? "missing"
                : latest.at < end
                  ? "stale"
                  : observedDays < days
                    ? "partial"
                    : "documented";
          return {
            ...check,
            state,
            observedDays,
            exceptionDays,
            unavailableDays,
            latest: latest ?? null,
            observations: rows,
          };
        });
      const state = worst([manual, ...signals.map((s) => s.state)]);
      return {
        ...c,
        state,
        manual,
        coveredDays: covered.size,
        pending,
        signals,
        records,
      };
    });
  const counts = Object.fromEntries(
    priority.map((state) => [
      state,
      controls.filter((c) => c.state === state).length,
    ]),
  ) as Record<Readiness, number>;
  return {
    format: "absolutejs.soc2.readiness.v1",
    catalogVersion,
    notice:
      "Internal evidence review only. No assurance opinion or certification.",
    system: input.system,
    environment: input.environment,
    asOf,
    days,
    start,
    end,
    categories: selected,
    excluded: categories.filter((c) => !selected.includes(c)),
    counts,
    controls,
  };
}
export type Assessment = ReturnType<typeof assessSoc2>;
export function soc2EvidenceSource(report: Assessment): EvidenceSource {
  return {
    name: "soc2",
    collect(period) {
      requireValid(
        period.start === report.start && period.end === report.asOf,
        "evidence period",
      );
      return report;
    },
  };
}
// Hash the exact UTF-8 bytes. Store the digest independently, or sign it
// with the host's trusted signing service before transferring the file.
export function exportSoc2(input: AssessmentInput) {
  const report = assessSoc2(input);
  const json = JSON.stringify(report, null, 2) + "\n";
  return { json, sha256: createHash("sha256").update(json).digest("hex") };
}
export function verifySoc2Digest(json: string, expected: string) {
  return (
    /^[0-9a-f]{64}$/.test(expected) &&
    createHash("sha256").update(json).digest("hex") === expected
  );
}

// A roster is the population, not just the set of records returned by a secondary
// system. Missing training, approvals, terminations etc. count as exceptions.
export function reconcilePopulation(
  expected: readonly string[],
  completed: readonly string[],
) {
  const ids = new Set(expected),
    done = new Set(completed);
  requireValid(
    expected.every(identifier) &&
      completed.every(identifier) &&
      ids.size === expected.length &&
      done.size === completed.length,
    "population identifiers",
  );
  requireValid(
    completed.every((id) => ids.has(id)),
    "unexpected completion",
  );
  return { population: ids.size, exceptions: ids.size - done.size };
}

export function reviewSubmission(
  s: Submission,
  scope: Scope,
  review: Review,
  asOf: number,
): Submission {
  validateSubmission(s, scope, asOf);
  requireValid(!s.review && !!review, "review transition");
  const result = { ...s, review: { ...review } };
  validateSubmission(result, scope, asOf);
  return result;
}

/** Suggested checks for integrations. Hosts supply complete, scoped populations.
 * Opaque roster identifiers never leave this collector. */
export const populationCriteria = Object.freeze({
  adminMfa: "CC6.1",
  accessReview: "CC6.3",
  onboarding: "CC6.2",
  offboarding: "CC6.2",
  policyAcknowledgment: "CC1.1",
  securityTraining: "CC1.4",
  vendorReview: "CC9.2",
  incidentTriage: "CC7.3",
  incidentResponse: "CC7.4",
  deploymentApproval: "CC8.1",
  backupCompletion: "A1.2",
  restoreExercise: "A1.3",
  confidentialDisposal: "C1.2",
  processingReconciliation: "PI1.3",
  consent: "P2.1",
  personalDataRemoval: "P4.3",
} as const satisfies Record<string, Criterion>);

export function populationCollector(
  kind: keyof typeof populationCriteria,
  check: Omit<DailyCheck, "criterion">,
  read: (
    signal: AbortSignal,
  ) => Promise<{ expected: readonly string[]; completed: readonly string[] }>,
): Collector {
  requireValid(Object.hasOwn(populationCriteria, kind), "population kind");
  const descriptor = { ...check, criterion: populationCriteria[kind] };
  validateCheck(descriptor);
  return {
    ...descriptor,
    run: async (signal) => {
      const { expected, completed } = await read(signal);
      return reconcilePopulation(expected, completed);
    },
  };
}

export * from "./soc2Trace";

export * from "./soc2Vault";

export * from "./soc2Workflows";

export * from "./soc2Workspace";

import {
  restoreEvidence,
  type EvidenceSnapshot,
  type ArchiveTrust,
} from "./soc2Vault";
/** Recompute the report against independently trusted scope and archive head.
 * Return only aggregate results suitable for diagnostics. */
export function reviewSoc2Evidence(input: {
  assessment: AssessmentInput;
  trust: ArchiveTrust;
  snapshot: EvidenceSnapshot;
  recordId: string;
  now: number;
  maxAgeMs: number;
}) {
  const { assessment, trust, snapshot, recordId, now, maxAgeMs } = input;
  requireValid(
    validTime(now) && Number.isSafeInteger(maxAgeMs) && maxAgeMs > 0,
    "freshness policy",
  );
  requireValid(
    trust.head &&
      assessment.system === trust.scope.system &&
      assessment.environment === trust.scope.environment,
    "archive scope",
  );
  const stored = restoreEvidence(snapshot, trust, recordId);
  const report = assessSoc2(assessment);
  requireValid(
    stored.cutoff === report.asOf &&
      report.asOf <= now &&
      Buffer.from(stored.bytes).equals(
        Buffer.from(JSON.stringify(report, null, 2) + "\n"),
      ),
    "archive report",
  );
  const ageMs = now - report.asOf;
  const state =
    ageMs > maxAgeMs
      ? "stale"
      : report.controls.length > 0 &&
          report.counts.documented === report.controls.length
        ? "documented"
        : "gaps";
  return { state, ageMs, counts: report.counts } as const;
}
