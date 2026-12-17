// Run after bun run build. All records are synthetic. No network or token.
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import {
  githubReviewSource,
  traceRelease,
  verifySoc2Digest,
} from "@absolutejs/compliance/soc2";

const scope = {
  organization: "example",
  system: "catalog",
  environment: "production",
  repository: "example/catalog",
};
const start = Date.parse("2026-01-01T00:00:00Z");
const commit = "a".repeat(40);
const head = "b".repeat(40);
const binarySha256 = createHash("sha256")
  .update("example binary")
  .digest("hex");
const sample = {
  ...scope,
  id: "deploy-1",
  activatedAt: start + 90000,
  commit,
  binarySha256,
  build: {
    ...scope,
    id: "receipt-1",
    source: "signed-local",
    commit,
    binarySha256,
    verifiedAt: start + 80000,
    verification: "verified",
  },
  rangeTip: commit,
  rangeComplete: true,
  changes: [{ pull: 1, head, mergedCommit: commit, authorIds: [10] }],
  policy: { id: "review-v1", effectiveAt: start, reviewerIds: [20] },
};
for (const [scenario, expected] of [
  ["current", "prior-approval"],
  ["changed revision", "needs-review"],
  ["source offline", "source-unavailable"],
]) {
  const read = githubReviewSource(scope.repository, async (url, init) => {
    assert.equal(init.method, "GET");
    if (scenario === "source offline")
      return new Response(null, { status: 503 });
    if (url.endsWith("/pulls/1"))
      return Response.json({
        number: 1,
        merged: true,
        merged_at: "2026-01-01T00:01:00Z",
        user: { id: 10 },
        base: { repo: { full_name: scope.repository } },
        head: { sha: head },
        merge_commit_sha: commit,
      });
    assert.ok(url.endsWith("/pulls/1/reviews?per_page=100&page=1"));
    return Response.json([
      {
        id: 33,
        user: { id: 20, type: "User" },
        submitted_at: "2026-01-01T00:00:10Z",
        state: "APPROVED",
        commit_id: scenario === "current" ? head : "c".repeat(40),
      },
    ]);
  });
  const { record, json, sha256 } = await traceRelease(
    sample,
    read,
    start + 100000,
  );
  assert.equal(record.authorization, expected);
  assert.equal(record.artifact, "matched");
  assert.equal(verifySoc2Digest(json, sha256), true);
  assert.equal(verifySoc2Digest(json + " ", sha256), false);
  console.log(
    scenario,
    record.authorization,
    record.changes[0].status,
    record.artifact,
  );
}
