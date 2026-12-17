import { expect, test } from "bun:test";
import { reviewSource, incidentStages, type SourceEvidence } from "../src/soc2";
const scope = { system: "test", organization: "demo", environment: "isolated" };
const base = {
  ...scope,
  complete: true,
  asOf: 100,
  sourceRef: "snapshot",
  rosterRef: "roster",
};
const plan = { id: "case", ref: "expected" };
const row = { id: "case", ref: "receipt", at: 10 };
const review = (data: SourceEvidence) => reviewSource(scope, data);
test("scope, incomplete feed, empty roster, duplicate plan, replay and future records", () => {
  const empty = {
    ...base,
    kind: "processing",
    expected: [],
    observed: [],
  } as const;
  expect(review(empty).status).toBe("verified-empty");
  expect(review({ ...empty, complete: false }).status).toBe("unavailable");
  for (const field of ["organization", "system", "environment"])
    expect(() => review({ ...empty, [field]: "other" })).toThrow();
  const order = { ...plan, amount: 5 };
  const event = { ...row, status: "applied", amount: 5 } as const;
  expect(() => review({ ...empty, expected: [order, order] })).toThrow();
  expect(() => review({ ...empty, observed: [event, event] })).toThrow();
  expect(() =>
    review({ ...empty, observed: [{ ...event, at: 101 }] }),
  ).toThrow();
  expect(review({ ...empty, observed: [event] }).unexpected).toBe(1);
});
test("quarterly review, departure and excess grant across inventories", () => {
  for (const permission of ["app", "github", "infra", "service"]) {
    const grant = { ...plan, permission, subject: "staff" };
    const receipt = { ...grant, ...row, reviewer: "manager", reviewedAt: 80 };
    const inventory = {
      ...base,
      kind: "access",
      reviewStart: 50,
      reviewDue: 90,
      people: [{ id: "staff" }, { id: "manager" }],
      expected: [grant],
      observed: [receipt],
    } as const;
    expect(review(inventory).status).toBe("clear");
    const stale = review({
      ...inventory,
      people: [{ id: "staff", removalDue: 99 }, { id: "manager" }],
      observed: [
        { ...receipt, reviewer: "staff" },
        { ...receipt, id: "extra", ref: "extra", subject: "unknown" },
      ],
    });
    expect(stale.samples[0]?.issues).toEqual([
      "removal-overdue",
      "review-overdue",
    ]);
    expect(stale.samples[1]?.issues).toEqual([
      "orphan",
      "unexpected",
      "unlisted-grant",
    ]);
    expect(
      review({ ...inventory, observed: [{ ...receipt, reviewedAt: 49 }] })
        .exceptions,
    ).toBe(1);
  }
});
test("independent schedule and restore objectives", () => {
  const digest = "a".repeat(64);
  const restore = {
    started: 30,
    finished: 50,
    snapshotAt: 5,
    isolated: true,
    restoredDigest: digest,
  };
  const job = { ...row, successful: true };
  const backup = {
    ...base,
    kind: "recovery",
    expected: [{ ...plan, digest, due: 10, rtoMs: 20, rpoMs: 25 }],
    observed: [{ ...job, restore }],
  } as const;
  expect(review(backup).status).toBe("clear");
  for (const [observed, reason] of [
    [[], "missing"],
    [[job], "missing-restore"],
    [[{ ...job, successful: false }], "backup-failed"],
  ] as const)
    expect(review({ ...backup, observed }).samples[0]?.issues).toContain(
      reason,
    );
  expect(
    review({
      ...backup,
      observed: [
        {
          ...job,
          at: 11,
          restore: {
            ...restore,
            isolated: false,
            finished: 51,
            snapshotAt: 4,
            restoredDigest: "bad",
          },
        },
      ],
    }).samples[0]?.issues,
  ).toEqual(["integrity", "late-backup", "rpo", "rto", "unsafe-restore"]);
});
test("failed delivery survives a subsequent successful retry", () => {
  const observed = incidentStages.map((stage, i) => ({
    ...row,
    ref: stage,
    stage,
    at: 10 + i,
    successful: true,
  }));
  const flow = {
    ...base,
    kind: "incident",
    expected: [{ ...plan, escalate: true }],
    observed,
  } as const;
  expect(review(flow).status).toBe("clear");
  expect(
    review({
      ...flow,
      observed: [...observed, { ...row, stage: "delivery", successful: false }],
    }).samples[0]?.issues,
  ).toEqual(["failed-delivery"]);
  expect(
    review({
      ...flow,
      observed: observed.filter((e) => e.stage !== "delivery"),
    }).samples[0]?.issues,
  ).toContain("missing-delivery");
  expect(
    review({
      ...flow,
      observed: observed.map((e) =>
        e.stage === "alert" ? { ...e, at: 90 } : e,
      ),
    }).status,
  ).toBe("review");
});
test("failed retry, correction chain, duplicate and omitted results", () => {
  const applied = { ...row, status: "applied", amount: 1 } as const;
  const correction = {
    ...row,
    at: 20,
    ref: "fix",
    status: "corrected",
    amount: 2,
    replaces: row.ref,
  } as const;
  const flow = {
    ...base,
    kind: "processing",
    expected: [{ ...plan, amount: 2 }],
    observed: [
      correction,
      applied,
      { ...row, ref: "first", amount: 0, status: "failed", at: 1 },
    ],
  } as const;
  expect(review(flow).status).toBe("clear");
  expect(review({ ...flow, observed: [] }).exceptions).toBe(1);
  expect(
    review({ ...flow, observed: [correction] }).samples[0]?.issues,
  ).toContain("invalid-correction");
  expect(
    review({ ...flow, observed: [applied, { ...applied, ref: "copy" }] })
      .samples[0]?.issues,
  ).toEqual(["amount", "duplicate"]);
});
test("consent, retention and incomplete downstream deletion", () => {
  const records = [
    { ...row, stage: "consent", value: "v2" },
    { ...row, stage: "deleted", value: "local", ref: "local", at: 30 },
  ] as const;
  const flow = {
    ...base,
    kind: "privacy",
    expected: [
      { ...plan, consentVersion: "v2", deleteBy: 50, destinations: ["vendor"] },
    ],
    observed: records,
  } as const;
  expect(review(flow).samples[0]?.issues).toEqual([
    "downstream-incomplete",
    "overdue",
  ]);
  expect(
    review({
      ...flow,
      observed: [
        ...records,
        { ...row, ref: "confirm", at: 40, stage: "confirmed", value: "vendor" },
      ],
    }).status,
  ).toBe("clear");
  expect(
    review({
      ...flow,
      observed: [
        { ...records[0], value: "v1" },
        { ...records[1], at: 95 },
      ],
    }).samples[0]?.issues,
  ).toContain("consent");
});
test("workforce denominator, policy changes and expired vendor acceptance", () => {
  const flow = {
    ...base,
    kind: "governance",
    expected: (["vendor", "onboarding", "training", "policy"] as const).map(
      (requirement) => ({
        id: requirement,
        ref: requirement,
        version: "v2",
        requirement,
      }),
    ),
    observed: [
      {
        ...row,
        id: "vendor",
        version: "v2",
        expires: 80,
        acceptance: { by: "owner", until: 99, ref: "risk" },
      },
      { ...row, id: "policy", ref: "policy-old", version: "v1", expires: 200 },
    ],
  } as const;
  const report = review(flow);
  expect(report.population).toBe(4);
  expect(report.exceptions).toBe(4);
  expect(report.samples.map((r) => r.issues)).toEqual([
    ["missing"],
    ["version"],
    ["missing"],
    ["acceptance-expired", "expired"],
  ]);
  expect(
    JSON.stringify(
      review({
        ...flow,
        observed: flow.observed.map((r) => ({ ...r, privateData: "secret" })),
      }),
    ),
  ).not.toContain("secret");
});
