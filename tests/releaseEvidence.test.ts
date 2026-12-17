import { describe, expect, test } from "bun:test";
import {
  githubReviewSource,
  traceRelease,
  verifySoc2Digest,
  type ReleaseInput,
  type PullSnapshot,
} from "../src/soc2";
const scope = {
  organization: "Demo",
  system: "store",
  environment: "production",
  repository: "demo/store",
};
const head = "a".repeat(40),
  commit = "b".repeat(40),
  binarySha256 = "c".repeat(64);
const start = Date.parse("2026-01-01T00:00:00Z");
const mergedAt = start + 60000;
const activatedAt = mergedAt + 60000;
const change = { pull: 42, head, mergedCommit: commit, authorIds: [1, 3] };
const build = {
  ...scope,
  id: "receipt-1",
  commit,
  binarySha256,
  source: "signed-local",
  verification: "verified",
  verifiedAt: mergedAt + 1000,
} as const;
const input: ReleaseInput = {
  ...scope,
  id: "boot-1",
  commit,
  activatedAt,
  binarySha256,
  changes: [change],
  rangeComplete: true,
  rangeTip: commit,
  policy: { id: "v1", effectiveAt: start, reviewerIds: [1, 2, 3] },
  build,
};
const review = {
  id: 7,
  actorId: 2,
  human: true,
  commit: head,
  state: "APPROVED",
  at: start + 1000,
} as const;
const snapshot: PullSnapshot = {
  pull: 42,
  head,
  mergedCommit: commit,
  mergedAt,
  authorId: 1,
  reviews: [review],
};
const trace = (
  overrides: Partial<ReleaseInput> = {},
  response: Partial<PullSnapshot> = {},
) =>
  traceRelease(
    { ...input, ...overrides },
    async () => ({ ...snapshot, ...response }),
    activatedAt + 1000,
  );
describe("release evidence", () => {
  test("separates prior authorization from artifact verification and produces a minimal verifiable export", async () => {
    const result = await trace();
    expect(result.record.authorization).toBe("prior-approval");
    expect(result.record.artifact).toBe("matched");
    expect(result.json).toEqual((await trace()).json);
    expect(verifySoc2Digest(result.json, result.sha256)).toBeTrue();
    expect(verifySoc2Digest(result.json + " ", result.sha256)).toBeFalse();
    expect(
      (await trace({ build: { ...build, source: "ci" } })).record.artifact,
    ).toBe("matched");
    for (const invalid of [
      null,
      { ...build, environment: "dev" },
      { ...build, commit: head },
      { ...build, verification: "invalid" as const },
      { ...build, binarySha256: "d".repeat(64) },
      { ...build, verifiedAt: activatedAt + 1 },
    ]) {
      const result = await trace({ build: invalid });
      expect(result.record.authorization).toBe("prior-approval");
      expect(result.record.artifact).not.toBe("matched");
    }
    expect((await trace({ binarySha256: null })).record.artifact).toBe(
      "missing-binary-digest",
    );
  });
  test("excludes self, co-author, bot, unknown, stale, withdrawn, ambiguous and late reviews", async () => {
    for (const changes of [
      { actorId: 1 },
      { actorId: 3 },
      { actorId: 99 },
      { human: false },
      { commit },
      { state: "DISMISSED" as const },
      { at: mergedAt },
      { at: activatedAt },
    ]) {
      expect(
        (await trace({}, { reviews: [{ ...review, ...changes }] })).record
          .authorization,
      ).toBe("needs-review");
    }
    for (const at of [review.at, review.at + 1]) {
      expect(
        (
          await trace(
            {},
            {
              reviews: [
                { ...review, id: 8, at, state: "CHANGES_REQUESTED" },
                review,
              ],
            },
          )
        ).record.authorization,
      ).toBe("needs-review");
    }
    for (const mismatch of [
      { head: commit },
      { mergedCommit: head },
      { authorId: 77 },
      { mergedAt: activatedAt + 1 },
    ])
      expect((await trace({}, mismatch)).record.authorization).toBe(
        "needs-review",
      );
  });
  test("disabled and pre-activation policies never fetch old PRs", async () => {
    let calls = 0;
    for (const policy of [
      null,
      { id: "later", reviewerIds: [2], effectiveAt: activatedAt + 1 },
    ]) {
      const result = await traceRelease({ ...input, policy }, async () => {
        calls++;
        return snapshot;
      });
      expect(result.record.authorization).toBe(
        policy ? "before-policy" : "disabled",
      );
    }
    expect(calls).toBe(0);
  });
  test("one mapped change cannot approve the whole range", async () => {
    expect((await trace({ changes: [] })).record.authorization).toBe(
      "no-pull-request",
    );
    expect((await trace({ rangeComplete: false })).record.authorization).toBe(
      "incomplete-range",
    );
    expect(
      (await trace({ changes: [change, { ...change, pull: 43 }] })).record
        .authorization,
    ).toBe("needs-review");
    await expect(trace({ changes: [change, change] })).rejects.toThrow();
  });
});
const pr = {
  number: 42,
  merged: true,
  base: { repo: { full_name: scope.repository } },
  head: { sha: head },
  merge_commit_sha: commit,
  merged_at: "2026-01-01T00:01:00Z",
  user: { id: 1 },
};
const row = {
  id: 7,
  state: "APPROVED",
  submitted_at: "2026-01-01T00:00:01Z",
  commit_id: head,
  user: { type: "User", id: 2 },
  body: "PRIVATE-SENTINEL",
};
const link =
  '<https://api.github.com/repos/demo/store/pulls/42/reviews?page=2&per_page=100>; rel="next"';
test("GitHub reads only allowlisted GET paths, follows all pages and drops sensitive fields", async () => {
  let calls = 0;
  const source = githubReviewSource(scope.repository, async (url, init) => {
    calls++;
    expect(init.method).toBe("GET");
    expect(init.redirect).toBe("error");
    if (url.endsWith("/42")) return Response.json(pr);
    if (url.endsWith("page=1"))
      return Response.json([{ state: "COMMENTED" }], { headers: { link } });
    return Response.json([row]);
  });
  const result = await traceRelease(input, source);
  expect(result.record.authorization).toBe("prior-approval");
  expect(result.json).not.toContain("PRIVATE-SENTINEL");
  await expect(source("another/store", 42)).rejects.toThrow();
  expect(calls).toBe(3);
});
test("incomplete or conflicting pagination cannot turn a partial result into approval", async () => {
  for (const mode of [
    "timeout",
    "denied",
    "duplicate",
    "malformed",
    "external",
  ]) {
    const source = githubReviewSource(scope.repository, async (url) => {
      if (url.endsWith("/42")) return Response.json(pr);
      if (url.endsWith("page=1"))
        return Response.json([row], {
          headers: {
            link:
              mode === "external"
                ? link.replace("api.github.com", "other.test")
                : link,
          },
        });
      if (mode === "timeout") throw new Error("PRIVATE-SENTINEL");
      if (mode === "denied") return new Response("", { status: 403 });
      return Response.json(mode === "duplicate" ? [row] : {});
    });
    const result = await traceRelease(input, source);
    expect(result.record.authorization).toBe("source-unavailable");
    expect(result.json).not.toContain("PRIVATE-SENTINEL");
  }
});

test("a complete inventory for another revision cannot authorize this release", async () => {
  const result = await trace({ rangeTip: head });
  expect(result.record.authorization).toBe("incomplete-range");
  expect(result.record.changes).toHaveLength(0);
});

test("canonical numeric GitHub links still fetch only the configured repository", async () => {
  const paths: string[] = [];
  const source = githubReviewSource(scope.repository, async (url) => {
    paths.push(url);
    if (url.endsWith("/42")) return Response.json(pr);
    if (url.endsWith("page=1"))
      return Response.json([row], {
        headers: { link: link.replace("repos/demo/store", "repositories/123") },
      });
    return Response.json([
      {
        ...row,
        id: 8,
        state: "CHANGES_REQUESTED",
        submitted_at: "2026-01-01T00:00:02Z",
      },
    ]);
  });
  const result = await traceRelease(input, source);
  expect(result.record.authorization).toBe("needs-review");
  expect(paths[2]).toBe(
    "https://api.github.com/repos/demo/store/pulls/42/reviews?per_page=100&page=2",
  );
});
