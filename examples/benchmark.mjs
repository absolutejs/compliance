// Offline regression and timing harness. No GitHub, credentials or customer records.
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { readFileSync } from "node:fs";
import {
  dayMs,
  reconcileCollections,
  reviewHistory,
  traceRelease,
  verifySoc2Digest,
} from "@absolutejs/compliance/soc2";
import { firstSample } from "./starter.mjs";

const scope = {
  organization: "demo",
  environment: "isolated",
  system: "catalog",
};
const now = Date.UTC(2026, 11, 17, 12);
const commit = "a".repeat(40),
  head = "b".repeat(40);
const release = {
  ...scope,
  repository: "demo/catalog",
  commit,
  activatedAt: now,
  rangeComplete: true,
  rangeTip: commit,
  changes: [{ pull: 1, head, mergedCommit: commit, authorIds: [1] }],
  binarySha256: null,
  build: null,
  policy: { id: "pilot", effectiveAt: now - dayMs, reviewerIds: [1, 2] },
};
const approval = {
  id: 11,
  actorId: 2,
  at: now - 20,
  human: true,
  state: "APPROVED",
  commit: head,
};
const scenarios = [
  ["valid", "prior-approval", {}],
  ["self", "needs-review", { actorId: 1 }],
  ["bot", "needs-review", { human: false }],
  ["wrong-head", "needs-review", { commit }],
  ["late", "needs-review", { at: now - 1 }],
  ["unauthorized", "needs-review", { actorId: 3 }],
  ["revoked", "needs-review", { state: "DISMISSED" }],
  ["offline", "source-unavailable", {}],
  ["partial", "incomplete-range", {}],
  ["unmapped", "no-pull-request", {}],
];
const outcomes = [];
for (const [id, expected, change] of scenarios) {
  const { record, json, sha256 } = await traceRelease(
    {
      ...release,
      id,
      rangeComplete: id !== "partial",
      changes: id === "unmapped" ? [] : release.changes,
    },
    async () => {
      if (id === "offline") throw Error("PRIVATE-CANARY");
      return {
        pull: 1,
        authorId: 1,
        head,
        mergedCommit: commit,
        mergedAt: now - 10,
        reviews: [{ ...approval, ...change }],
      };
    },
    now,
  );
  assert.equal(record.id, id);
  assert.equal(record.authorization, expected, id);
  assert.equal(record.artifact, "missing-binary-digest");
  assert.ok(verifySoc2Digest(json, sha256));
  assert.ok(!json.includes("PRIVATE-CANARY"));
  outcomes.push(record.authorization);
}
assert.equal(new Set(scenarios.map(([id]) => id)).size, outcomes.length);

// Expected windows come from an independent schedule, even when the source stops.
const windows = [0, 1, 2].map((index) => ({
  ...scope,
  id: "day-" + index,
  source: "catalog",
  cadence: "periodic",
  configured: true,
  start: now + (index - 1) * dayMs,
  end: now + index * dayMs,
  due: now + index * dayMs + 1000,
}));
const received = [
  {
    ...scope,
    id: "receipt",
    source: "catalog",
    window: "day-0",
    watermark: now,
    received: now,
    complete: true,
    expected: 10,
    observed: 10,
  },
];
const states = reconcileCollections(
  scope,
  windows,
  received,
  now + 2 * dayMs,
).map((row) => row.state);
assert.deepEqual(states, ["collected", "missed", "scheduled"]);
const { events, grant, file, asOf, denied } = await firstSample();
assert.throws(() =>
  reviewHistory(
    grant,
    [events[0], { ...events[1], actor: events[0].actor }],
    asOf + 2,
  ),
);
assert.equal(
  reviewHistory(
    grant,
    [...events, { ...events[1], kind: "revoke", at: asOf + 3 }],
    asOf + 3,
  ).active,
  false,
);
assert.equal(
  file.sha256,
  "64b93b7653f9b0abb381bc62a2704c3a74abd3b18e5af33b2c75055208622c72",
);
const rounds = 2,
  iterations = 100;
const medians = [];
for (let round = 0; round < rounds; round++) {
  const times = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    const next = await firstSample();
    times.push(performance.now() - start);
    assert.equal(next.file.sha256, file.sha256);
  }
  times.sort((a, b) => a - b);
  medians.push(
    Number(
      ((times[iterations / 2 - 1] + times[iterations / 2]) / 2).toFixed(4),
    ),
  );
}
console.log(
  JSON.stringify(
    {
      fixture: "soc2-pilot-v1",
      runtime: process.versions.bun
        ? "bun-" + process.versions.bun
        : "node-" + process.versions.node,
      version: JSON.parse(
        readFileSync(
          new URL(
            "../package.json",
            import.meta.resolve("@absolutejs/compliance/soc2"),
          ),
        ),
      ).version,
      seededReleases: scenarios.length,
      accounted: outcomes.length,
      priorApprovals: outcomes.filter((x) => x === "prior-approval").length,
      falseApprovals: outcomes.filter(
        (outcome, i) =>
          outcome === "prior-approval" && scenarios[i][1] !== outcome,
      ).length,
      independentSchedule: states,
      verifiedSample: file.sha256,
      scopeSubstitutionsDenied: denied,
      seededLeaks: Number(file.json.includes("PRIVATE-CANARY")),
      iterationsPerRound: iterations,
      medianMs: medians,
      manualBaselineMs: null,
    },
    null,
    2,
  ),
);
