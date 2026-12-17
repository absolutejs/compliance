// Run with Node or Bun. This example only handles synthetic data in memory.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import {
  categories,
  collectDaily,
  dayMs,
  dayStart,
  freezeSample,
  reviewHistory,
  reviewSubmission,
  verifySample,
} from "@absolutejs/compliance/soc2";

export async function firstSample() {
  const scope = {
    organization: "demo",
    environment: "isolated",
    system: "catalog",
  };
  const asOf = Date.UTC(2026, 11, 17, 12);
  const criterion = "PI1.3";
  const checks = [
    {
      criterion,
      id: "internal-control",
      title: "Catalog records",
      guidance: "Check missing receipts",
      run: async () => ({ population: 10, exceptions: 1 }),
    },
  ];
  const observations = await collectDaily(scope, checks, { now: () => asOf });
  const hash = "a".repeat(64); // synthetic file digest
  const submission = reviewSubmission(
    {
      ...scope,
      id: "record-1",
      criterion,
      reference: "PRIVATE-CANARY",
      artifactSha256: hash,
      submittedBy: "preparer",
      submittedAt: asOf - 2,
      start: dayStart(asOf),
      end: dayStart(asOf),
    },
    scope,
    { by: "evidence-admin", decision: "accepted", at: asOf - 1 },
    asOf,
  );
  const input = {
    ...scope,
    categories,
    asOf,
    days: 1,
    checks,
    observations,
    submissions: [submission],
  };
  const selection = {
    id: "sample-1",
    version: 1,
    previous: null,
    criterion,
    days: 1,
    open: 1,
    overdue: 0,
    hashes: [hash],
  };
  const file = freezeSample(scope, input, selection);
  const grant = { ...scope, id: selection.id, reviewer: "assigned-reviewer" };
  const events = [
    {
      kind: "freeze",
      ...file,
      actor: "sample-owner",
      reviewer: grant.reviewer,
      at: asOf,
      expires: asOf + dayMs,
    },
    { kind: "approve", actor: "approver", at: asOf + 1, sha256: file.sha256 },
    {
      kind: "download",
      actor: grant.reviewer,
      at: asOf + 2,
      sha256: file.sha256,
    },
  ];
  const state = reviewHistory(grant, events, asOf + 2);
  assert.equal(state.active, true);
  assert.equal(verifySample(state.json, file.sha256), true);
  assert.equal(verifySample(state.json + " ", file.sha256), false);
  const payload = JSON.parse(state.json);
  assert.equal(payload.criterion, criterion);
  assert.equal(payload.checks[0].observations[0].exceptions, 1);
  assert.deepEqual(payload.hashes, [hash]);
  assert.doesNotMatch(
    state.json,
    /PRIVATE-CANARY|preparer|evidence-admin|sample-owner|approver|assigned-reviewer|internal-control|CC6\.1/,
  );
  assert.equal(reviewHistory(grant, events, asOf + dayMs).active, false);
  const keys = ["organization", "environment", "system", "id", "reviewer"];
  for (const key of keys) {
    assert.throws(() =>
      reviewHistory({ ...grant, [key]: "other" }, events, asOf + 2),
    );
  }
  return { file, grant, events, asOf, denied: keys.length };
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const { file } = await firstSample();
  console.log(
    JSON.stringify(
      {
        synthetic: true,
        verified: true,
        sha256: file.sha256,
        reviewerCopy: JSON.parse(file.json),
      },
      null,
      2,
    ),
  );
}
