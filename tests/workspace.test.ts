import { test, expect } from "bun:test";
import {
  categories,
  freezeSample,
  verifySample,
  reviewHistory,
  dayMs,
  type ReviewerEvent,
  type AssessmentInput,
} from "../src/soc2";
const scope = {
  system: "demo",
  organization: "org",
  environment: "test",
  id: "case",
  reviewer: "auditor",
};
const at = Date.UTC(2026, 11, 2);
const hash = "b".repeat(64);
const criterion = "CC6.1";
const input: AssessmentInput = {
  ...scope,
  asOf: at,
  days: 90,
  categories,
  checks: [{ criterion, id: "secret", title: "private", guidance: "private" }],
  observations: [
    {
      ...scope,
      id: "secret",
      at,
      outcome: "exception",
      population: 3,
      exceptions: 1,
    },
  ],
  submissions: [
    {
      ...scope,
      id: "private",
      criterion,
      start: at,
      end: at,
      submittedBy: "alice",
      submittedAt: at,
      reference: "private",
      artifactSha256: hash,
      review: { by: "bob", at, decision: "accepted" },
    },
  ],
};
const selection = {
  ...scope,
  criterion,
  version: 1,
  previous: null,
  days: 7,
  open: 2,
  overdue: 1,
  hashes: [hash],
};
const sample = freezeSample(scope, input, selection);
const freeze = {
  ...sample,
  actor: "alice",
  at,
  kind: "freeze",
  reviewer: scope.reviewer,
  expires: at + dayMs,
} as const;
const approve = {
  actor: "bob",
  at,
  kind: "approve",
  sha256: sample.sha256,
} as const;
const view = { ...approve, kind: "view", actor: "auditor" } as const;
const trace = (...events: ReviewerEvent[]) => reviewHistory(scope, events, at);
test("strict projection, accepted hashes only, scoped counts and exact download", () => {
  expect(sample.json).not.toMatch(/alice|bob|auditor|"private"|secret|CC6.2/);
  expect(JSON.parse(sample.json)).toMatchObject({
    hashes: [hash],
    checks: [
      {
        missingDays: 6,
        observations: [
          { day: at, exceptions: 1, population: 3, outcome: "exception" },
        ],
      },
    ],
  });
  expect(verifySample(sample.json + " ", sample.sha256)).toBeFalse();
  expect(
    freezeSample(scope, input, { ...selection, hashes: [] }).json,
  ).not.toContain(hash);
  for (const patch of [
    { criterion: "CC6.2" },
    { hashes: ["f".repeat(64)] },
    { days: 91 },
    { overdue: 3 },
  ])
    expect(() =>
      freezeSample(scope, input, { ...selection, ...patch }),
    ).toThrow();
  expect(() =>
    freezeSample(
      scope,
      {
        ...input,
        submissions: input.submissions.map((s) => ({
          ...s,
          review: undefined,
        })),
      },
      selection,
    ),
  ).toThrow();
});
test("distinct approver, intended recipient, exact version, expiry and permanent revocation", () => {
  expect(trace(freeze, approve, view).active).toBeTrue();
  expect(() =>
    reviewHistory({ ...scope, reviewer: "another" }, [freeze, approve], at),
  ).toThrow();
  for (const actor of ["alice", "auditor"])
    expect(() => trace(freeze, { ...approve, actor })).toThrow();
  expect(() => trace(freeze, view)).toThrow();
  expect(() => trace(freeze, approve, { ...view, actor: "other" })).toThrow();
  expect(() =>
    trace(freeze, approve, { ...view, sha256: "a".repeat(64) }),
  ).toThrow();
  expect(() => trace({ ...freeze, expires: at + 8 * dayMs })).toThrow();
  expect(() => trace({ ...freeze, json: freeze.json + " " })).toThrow();
  expect(() =>
    reviewHistory({ ...scope, id: "other" }, [freeze], at),
  ).toThrow();
  expect(() =>
    reviewHistory(
      scope,
      [freeze, approve, { ...view, at: freeze.expires }],
      freeze.expires,
    ),
  ).toThrow();
  expect(
    reviewHistory(scope, [freeze, approve], freeze.expires).active,
  ).toBeFalse();
  const revoke = { ...approve, kind: "revoke" } as const;
  expect(trace(freeze, approve, revoke).active).toBeFalse();
  expect(() => trace(freeze, approve, revoke, view)).toThrow();
});
test("amendment preserves previous bytes, requests and independent reapproval", () => {
  const request = { ...view, kind: "request", topic: "coverage" } as const;
  const respond = {
    ...approve,
    actor: "alice",
    kind: "respond",
    answer: "amending",
  } as const;
  const second = freezeSample(scope, input, {
    ...selection,
    version: 2,
    previous: sample.sha256,
    days: 14,
  });
  const next = { ...freeze, ...second };
  expect(() => trace(freeze, approve, request, next)).toThrow();
  const history = [freeze, approve, request, respond, next];
  expect(trace(...history).active).toBeFalse();
  expect(() => trace(...history, approve)).toThrow();
  expect(
    trace(...history, { ...approve, sha256: second.sha256 }).active,
  ).toBeTrue();
  expect(verifySample(freeze.json, sample.sha256)).toBeTrue();
});
