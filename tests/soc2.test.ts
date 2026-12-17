import { expect, test } from "bun:test";
import { collectEvidence, createCompliancePolicy } from "../src/index";
import {
  categories,
  criteria,
  assessSoc2,
  collectDaily,
  dayMs,
  dayStart,
  exportSoc2,
  verifySoc2Digest,
  soc2EvidenceSource,
  reviewSubmission,
  reconcilePopulation,
  type AssessmentInput,
  type Submission,
  type Observation,
} from "../src/soc2";
const asOf = Date.UTC(2026, 11, 15, 12),
  end = dayStart(asOf),
  start = end - dayMs;
const scope = { system: "demo", environment: "prod" };
const check = {
  criterion: "CC6.1",
  id: "mfa",
  title: "MFA",
  guidance: "Review enrollments",
} as const;
const record: Submission = {
  ...scope,
  id: "entry",
  submittedBy: "alice",
  submittedAt: asOf - 10,
  reference: "TASK-88",
  criterion: "CC6.1",
  start,
  end,
};
const reviewed = reviewSubmission(
  record,
  scope,
  { at: asOf, by: "bob", decision: "accepted" },
  asOf,
);
const sample: Observation = {
  ...scope,
  id: "mfa",
  outcome: "ok",
  at: asOf,
  population: 10,
  exceptions: 0,
};
const input: AssessmentInput = {
  ...scope,
  asOf,
  days: 2,
  categories,
  checks: [check],
  submissions: [reviewed],
  observations: [sample, { ...sample, at: start }],
};
const access = (patch: Partial<AssessmentInput> = {}) =>
  assessSoc2({ ...input, ...patch }).controls.find((c) => c.id === "CC6.1")!;
test("all categories map to distinct actionable criteria and Security is required", () => {
  expect(
    categories.map((g) => criteria.filter((c) => c.category === g).length),
  ).toEqual([33, 3, 2, 5, 18]);
  expect(new Set(criteria.map((c) => c.id)).size).toBe(61);
  expect(assessSoc2(input).counts.missing).toBe(60);
  expect(
    assessSoc2({ ...input, categories: ["Security"] }).excluded,
  ).toHaveLength(4);
  expect(() => access({ categories: ["Privacy"] })).toThrow();
  expect(() => access({ categories: ["Security", "Security"] })).toThrow();
  expect(() => access({ days: 0 })).toThrow();
});
test("a snapshot cannot fill a period, overwrite an exception, or substitute for review", () => {
  expect(access().state).toBe("documented");
  expect(access({ submissions: [] }).state).toBe("missing");
  expect(access({ submissions: [record] }).state).toBe("pending");
  expect(access({ submissions: [{ ...reviewed, end: start }] }).state).toBe(
    "partial",
  );
  expect(
    access({
      submissions: [{ ...reviewed, start: start - dayMs, end: start - dayMs }],
    }).state,
  ).toBe("stale");
  expect(access({ observations: [sample, sample] }).state).toBe("partial");
  expect(access({ observations: [{ ...sample, at: start }] }).state).toBe(
    "stale",
  );
  expect(
    access({
      observations: [
        ...input.observations,
        { ...sample, exceptions: 1, outcome: "exception" },
      ],
    }).state,
  ).toBe("exception");
  expect(
    access({
      observations: [{ ...sample, population: 0, outcome: "unavailable" }],
    }).state,
  ).toBe("unavailable");
  expect(
    access({
      submissions: [
        { ...reviewed, end: start },
        { ...reviewed, id: "entry2", start: end },
      ],
    }).state,
  ).toBe("documented");
});
test("reject cross-scope, forged, conflicting and future evidence", () => {
  for (const patch of [
    { environment: "dev" },
    { system: "other" },
    { criterion: "unknown" },
    { end: end + dayMs },
    { start: end + 1 },
    { reference: "https://private/?key=secret" },
    { submittedAt: asOf + 1 },
    { artifactSha256: "not-a-digest" },
  ])
    expect(() =>
      access({ submissions: [{ ...reviewed, ...patch } as Submission] }),
    ).toThrow();
  for (const patch of [
    { environment: "dev" },
    { exceptions: 1 },
    { population: -1 },
    { id: "unregistered" },
    { at: asOf + 1 },
  ]) {
    expect(() => access({ observations: [{ ...sample, ...patch }] })).toThrow();
  }
  expect(() => access({ checks: [check, check] })).toThrow();
  expect(() => access({ submissions: [reviewed, reviewed] })).toThrow();
});
test("a second actor decides once, and rejected records cannot confer coverage", () => {
  const decline = {
    at: asOf,
    by: "bob",
    decision: "rejected",
    reason: "wrong-period",
  } as const;
  for (const change of [
    { by: "alice" },
    { at: asOf + 1 },
    { at: asOf - 20 },
    { reason: undefined },
  ])
    expect(() =>
      reviewSubmission(record, scope, { ...decline, ...change }, asOf),
    ).toThrow();
  expect(() => reviewSubmission(reviewed, scope, decline, asOf)).toThrow();
  expect(
    access({ submissions: [reviewSubmission(record, scope, decline, asOf)] })
      .state,
  ).toBe("exception");
});
test("collectors isolate failures and abort on timeout without disclosing raw errors", async () => {
  let aborted = false;
  const rows = await collectDaily(
    scope,
    [
      {
        ...check,
        run: async () => {
          throw new Error("private");
        },
      },
      {
        ...check,
        id: "empty",
        run: async () => ({ population: 0, exceptions: 0 }),
      },
      {
        ...check,
        id: "invalid",
        run: async () => ({ population: 1, exceptions: 2 }),
      },
      {
        ...check,
        id: "slow",
        run: (signal) =>
          new Promise(() =>
            signal.addEventListener("abort", () => {
              aborted = true;
            }),
          ),
      },
      {
        ...check,
        id: "training",
        run: async () => reconcilePopulation(["a", "b"], ["b"]),
      },
      {
        ...check,
        id: "backup",
        run: async () => ({ population: 1, exceptions: 0 }),
      },
    ],
    { now: () => asOf, timeoutMs: 20 },
  );
  expect(aborted).toBeTrue();
  expect(rows.map((r) => r.outcome)).toEqual([
    "unavailable",
    "unavailable",
    "unavailable",
    "unavailable",
    "exception",
    "ok",
  ]);
  expect(JSON.stringify(rows)).not.toContain("private");
  expect(() => reconcilePopulation(["a", "a"], [])).toThrow();
  expect(() => reconcilePopulation(["a"], ["b"])).toThrow();
});
test("reproducible allowlisted exports and strict evidence period binding", async () => {
  const raw = { ...reviewed, secret: "private" };
  const bundle = exportSoc2({ ...input, submissions: [raw] });
  expect(bundle.json).not.toContain("private");
  expect(verifySoc2Digest(bundle.json, bundle.sha256)).toBeTrue();
  expect(verifySoc2Digest(bundle.json + " ", bundle.sha256)).toBeFalse();
  expect(
    exportSoc2({ ...input, observations: [...input.observations].reverse() }),
  ).toEqual(bundle);
  const source = soc2EvidenceSource(assessSoc2(input));
  const policy = createCompliancePolicy({ classifications: {} });
  expect(() => source.collect({ start, end }, policy)).toThrow();
  const collected = await collectEvidence({
    policy,
    period: { start, end: asOf },
    sources: [source],
  });
  expect(collected.errors).toHaveLength(0);
  expect(collected.bySource.soc2).toEqual(JSON.parse(bundle.json));
});
test("population collectors bind checks to criteria without exporting person IDs", async () => {
  const { populationCollector } = await import("../src/soc2");
  const collector = populationCollector(
    "offboarding",
    {
      id: "departures",
      title: "Revocations",
      guidance: "Review overdue departures",
    },
    async () => ({ expected: ["staff-1", "staff-2"], completed: ["staff-1"] }),
  );
  const rows = await collectDaily(scope, [collector]);
  expect(collector.criterion).toBe("CC6.2");
  expect(rows[0]).toMatchObject({
    population: 2,
    exceptions: 1,
    outcome: "exception",
  });
  expect(JSON.stringify(rows)).not.toContain("staff");
});
