import { createHash } from "node:crypto";

/** Trusted host inputs. The host resolves the complete deployed change range,
 * maps human identities and verifies the build receipt before calling us. */
export type ReleaseScope = {
  organization: string;
  system: string;
  environment: string;
  repository: string;
};
export type ReleaseChange = {
  pull: number;
  head: string;
  mergedCommit: string;
  authorIds: readonly number[];
};
export type ReleaseInput = ReleaseScope & {
  id: string;
  commit: string;
  activatedAt: number;
  binarySha256: string | null;
  rangeComplete: boolean;
  rangeTip: string;
  changes: readonly ReleaseChange[];
  policy: null | {
    id: string;
    effectiveAt: number;
    reviewerIds: readonly number[];
  };
  build:
    | null
    | (ReleaseScope & {
        id: string;
        source: "signed-local" | "ci";
        commit: string;
        binarySha256: string;
        verifiedAt: number;
        verification: "verified" | "invalid" | "source-unavailable";
      });
};
export type ReviewEvent = {
  id: number;
  actorId: number;
  human: boolean;
  commit: string;
  at: number;
  state: "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED";
};
export type PullSnapshot = {
  pull: number;
  head: string;
  mergedCommit: string;
  mergedAt: number;
  authorId: number;
  reviews: readonly ReviewEvent[];
};
export type ReviewSource = (
  repository: string,
  pull: number,
) => Promise<PullSnapshot>;
const sha = /^[0-9a-f]{40}$/;
const digest = /^[0-9a-f]{64}$/;
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const positive = (value: number) => Number.isSafeInteger(value) && value > 0;
const validRepo = (name: string) =>
  typeof name === "string" &&
  /^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/.test(name);
function assert(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid release evidence");
}
function buildStatus(input: ReleaseInput) {
  const b = input.build;
  if (!input.binarySha256) return "missing-binary-digest";
  if (!b) return "missing-receipt";
  if (
    input.organization !== b.organization ||
    input.system !== b.system ||
    input.environment !== b.environment ||
    input.repository !== b.repository ||
    input.commit !== b.commit ||
    input.binarySha256 !== b.binarySha256
  )
    return "mismatch";
  if (
    !positive(b.verifiedAt) ||
    b.verifiedAt > input.activatedAt ||
    b.verification !== "verified" ||
    !["signed-local", "ci"].includes(b.source)
  )
    return "unverified";
  return "matched";
}

async function evaluateChange(
  input: ReleaseInput,
  change: ReleaseChange,
  source: ReviewSource,
  reviewers: Set<number>,
) {
  const { pull, head, mergedCommit } = change;
  const base = { pull, head, mergedCommit };
  try {
    const snapshot = await source(input.repository, pull);
    if (
      snapshot.pull !== pull ||
      snapshot.head !== head ||
      snapshot.mergedCommit !== mergedCommit ||
      !positive(snapshot.mergedAt) ||
      snapshot.mergedAt > input.activatedAt
    )
      return { ...base, status: "unmapped" } as const;
    if (
      !change.authorIds.includes(snapshot.authorId) ||
      !positive(snapshot.authorId)
    )
      return { ...base, status: "unknown-author" } as const;
    const latest = new Map<number, ReviewEvent>();
    const ids = new Set<number>();
    for (const event of snapshot.reviews) {
      assert(
        positive(event.id) &&
          positive(event.actorId) &&
          positive(event.at) &&
          sha.test(event.commit) &&
          typeof event.human === "boolean" &&
          ["DISMISSED", "APPROVED", "CHANGES_REQUESTED"].includes(
            event.state,
          ) &&
          !ids.has(event.id),
      );
      ids.add(event.id);
      if (
        !event.human ||
        !reviewers.has(event.actorId) ||
        change.authorIds.includes(event.actorId)
      )
        continue;
      // Same-second ordering cannot prove approval preceded merge.
      if (event.at >= snapshot.mergedAt) continue;
      const prior = latest.get(event.actorId);
      if (prior?.at === event.at)
        return { ...base, status: "ambiguous" } as const;
      if (!prior || event.at > prior.at) latest.set(event.actorId, event);
    }
    const ordered = [...latest.values()].sort((a, b) => a.id - b.id);
    const approved = ordered.find(
      (event) => event.state === "APPROVED" && event.commit === head,
    );
    if (ordered.some((event) => event.state === "CHANGES_REQUESTED"))
      return { ...base, status: "changes-requested" } as const;
    if (!approved)
      return {
        ...base,
        status: ordered.some((event) => event.state === "APPROVED")
          ? "stale-approval"
          : "missing-approval",
      } as const;
    return {
      ...base,
      status: "prior-approval",
      reviewId: approved.id,
      reviewerId: approved.actorId,
      reviewedAt: approved.at,
      mergedAt: snapshot.mergedAt,
    } as const;
  } catch {
    return { ...base, status: "source-unavailable" } as const;
  }
}

/** This reports matches against supplied evidence. It neither signs nor
 * verifies receipts, and is never a deployment authorization mechanism. */
export async function traceRelease(
  input: ReleaseInput,
  source: ReviewSource,
  asOf = Date.now(),
) {
  const {
    id,
    organization,
    system,
    environment,
    repository,
    commit,
    activatedAt,
    policy,
    changes,
    binarySha256,
    build,
  } = input;
  assert(
    [id, organization, system, environment].every(
      (key) => typeof key === "string" && identifier.test(key),
    ) &&
      validRepo(repository) &&
      typeof commit === "string" &&
      sha.test(commit) &&
      typeof input.rangeTip === "string" &&
      sha.test(input.rangeTip) &&
      positive(activatedAt) &&
      positive(asOf) &&
      activatedAt <= asOf,
  );
  assert(
    binarySha256 === null ||
      (typeof binarySha256 === "string" && digest.test(binarySha256)),
  );
  assert(
    build === null ||
      (typeof build.id === "string" &&
        identifier.test(build.id) &&
        ["signed-local", "ci"].includes(build.source)),
  );
  assert(
    policy === null ||
      (positive(policy.effectiveAt) &&
        typeof policy.id === "string" &&
        identifier.test(policy.id) &&
        policy.reviewerIds.every(positive)),
  );
  assert(new Set(changes.map((item) => item.pull)).size === changes.length);
  for (const change of changes)
    assert(
      positive(change.pull) &&
        typeof change.head === "string" &&
        sha.test(change.head) &&
        typeof change.mergedCommit === "string" &&
        sha.test(change.mergedCommit) &&
        change.authorIds.length > 0 &&
        change.authorIds.every(positive),
    );
  const active = policy !== null && activatedAt >= policy.effectiveAt;
  const mapped = input.rangeComplete === true && input.rangeTip === commit;
  const results = [];
  if (active && mapped) {
    const reviewers = new Set(policy.reviewerIds);
    for (const change of changes)
      results.push(await evaluateChange(input, change, source, reviewers));
  }
  const authorization = !policy
    ? "disabled"
    : !active
      ? "before-policy"
      : !mapped
        ? "incomplete-range"
        : !changes.length
          ? "no-pull-request"
          : results.some((result) => result.status === "source-unavailable")
            ? "source-unavailable"
            : results.every((result) => result.status === "prior-approval")
              ? "prior-approval"
              : "needs-review";
  const record = {
    schema: "absolutejs.release.v1",
    rangeTip: input.rangeTip,
    organization,
    system,
    environment,
    repository,
    id,
    commit,
    activatedAt,
    asOf,
    binarySha256,
    policy: policy ? { id: policy.id, effectiveAt: policy.effectiveAt } : null,
    build: build ? { id: build.id, source: build.source } : null,
    artifact: buildStatus(input),
    authorization,
    changes: results,
  };
  const json = JSON.stringify(record) + "\n";
  return {
    record,
    json,
    sha256: createHash("sha256").update(json).digest("hex"),
  };
}

function object(value: unknown) {
  assert(value !== null && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}
function numeric(value: unknown) {
  assert(typeof value === "number" && positive(value));
  return value;
}
function revision(value: unknown) {
  assert(typeof value === "string" && sha.test(value));
  return value;
}
function instant(value: unknown) {
  assert(
    typeof value === "string" &&
      /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value),
  );
  const time = numeric(Date.parse(value));
  assert(new Date(time).toISOString() === value.replace("Z", ".000Z"));
  return time;
}

/** Host provides authenticated GET transport. Construct URLs locally, never
 * follow redirects or pagination URLs supplied by the server. */
export function githubReviewSource(
  repository: string,
  request: (url: string, init: RequestInit) => Promise<Response>,
): ReviewSource {
  assert(validRepo(repository));
  return async (repo, pull) => {
    assert(repo === repository && positive(pull));
    const base =
      "https://api.github.com/repos/" + repository + "/pulls/" + pull;
    const read = async (path: string) => {
      const response = await request(base + path, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
        headers: { Accept: "application/vnd.github+json" },
      });
      assert(response.status === 200 && !response.redirected);
      return {
        data: (await response.json()) as unknown,
        links: response.headers.get("link"),
      };
    };
    const info = object((await read("")).data);
    assert(
      info.number === pull &&
        info.merged === true &&
        object(object(info.base).repo).full_name === repo,
    );
    const reviews: ReviewEvent[] = [];
    for (let page = 1; page <= 20; page++) {
      const { data, links } = await read("/reviews?per_page=100&page=" + page);
      assert(Array.isArray(data) && data.length <= 100);
      for (const raw of data) {
        const row = object(raw);
        if (row.state === "COMMENTED" || row.state === "PENDING") continue;
        const state = row.state;
        assert(
          state === "APPROVED" ||
            state === "DISMISSED" ||
            state === "CHANGES_REQUESTED",
        );
        const user = object(row.user);
        reviews.push({
          id: numeric(row.id),
          actorId: numeric(user.id),
          human: user.type === "User",
          state,
          commit: revision(row.commit_id),
          at: instant(row.submitted_at),
        });
      }
      const next = links?.match(/<([^>]+)>;\s*rel="next"/);
      if (next) {
        const url = new URL(next[1] ?? "");
        assert(
          url.origin === "https://api.github.com" &&
            (url.origin + url.pathname === base + "/reviews" ||
              (/^\/repositories\/\d+\/pulls\/\d+\/reviews$/.test(
                url.pathname,
              ) &&
                url.pathname.endsWith("/pulls/" + pull + "/reviews"))) &&
            url.searchParams.get("page") === String(page + 1) &&
            url.searchParams.get("per_page") === "100",
        );
      } else {
        assert(
          !links || (!links.includes("next") && links.includes('rel="prev"')),
        );
        if (data.length < 100 || links)
          return {
            pull,
            head: revision(object(info.head).sha),
            mergedCommit: revision(info.merge_commit_sha),
            mergedAt: instant(info.merged_at),
            authorId: numeric(object(info.user).id),
            reviews,
          };
      }
    }
    throw new Error("GitHub review pagination incomplete");
  };
}

/** Pinned deployment pair from the host inventory. Deployment IDs and the
 * independent observation of the running commit must not come from a PR. */
export type WorkflowObservation = {
  branch: string;
  workflow: string;
  environment: string;
  deploymentId: number;
  previousDeploymentId: number;
  runningCommit: string;
  steps: { reuse: string; compile: string; ship: readonly string[] };
};
type GitHubTransport = (url: string, init: RequestInit) => Promise<Response>;

/** Resolve the exact attempt through GitHub's environment status and job.
 * A successful workflow is not proof of artifact identity or approval. */
export function githubDeploymentSource(
  repository: string,
  request: GitHubTransport,
) {
  assert(validRepo(repository));
  const root = "https://api.github.com/repos/" + repository;
  const read = async (path: string) => {
    const response = await request(root + path, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: { Accept: "application/vnd.github+json" },
    });
    assert(response.status === 200 && !response.redirected);
    return {
      data: (await response.json()) as unknown,
      link: response.headers.get("link"),
    };
  };
  const detail = async (path: string) => object((await read(path)).data);
  async function pages(path: string) {
    const rows: Record<string, unknown>[] = [];
    for (let page = 1; page <= 10; page++) {
      const { data, link } = await read(path + "?per_page=100&page=" + page);
      assert(Array.isArray(data) && data.length <= 100);
      rows.push(...data.map(object));
      if (!link && data.length < 100) return rows;
      if (link && !link.includes("next") && link.includes('rel="prev"'))
        return rows;
      if (link) {
        const next = new URL(link.match(/<([^>]+)>;\s*rel="next"/)?.[1] ?? "");
        // GitHub may use the canonical numeric repository URL in Link headers.
        // Never send credentials to a URL read from a response.
        assert(
          next.origin === "https://api.github.com" &&
            next.searchParams.get("page") === String(page + 1) &&
            next.searchParams.get("per_page") === "100",
        );
      }
    }
    throw new Error("Incomplete GitHub inventory");
  }
  return async (input: WorkflowObservation) => {
    const {
      branch,
      workflow,
      environment,
      deploymentId,
      previousDeploymentId,
      runningCommit,
      steps,
    } = input;
    assert(
      positive(deploymentId) &&
        positive(previousDeploymentId) &&
        deploymentId !== previousDeploymentId &&
        sha.test(runningCommit) &&
        identifier.test(environment) &&
        typeof branch === "string" &&
        branch.length > 0 &&
        /^\.github\/workflows\/[a-zA-Z0-9._-]+\.ya?ml$/.test(workflow),
    );
    assert(
      steps.ship.length > 0 &&
        new Set([steps.reuse, steps.compile, ...steps.ship]).size ===
          steps.ship.length + 2,
    );
    const bind = async (id: number) => {
      const path = "/deployments/" + id;
      const item = await detail(path);
      assert(
        item.id === id &&
          item.repository_url === root &&
          item.environment === environment &&
          item.ref === branch,
      );
      const commit = revision(item.sha);
      const statuses = await pages(path + "/statuses");
      // Never fall through a failed or pending retry to an older success.
      const current = statuses.find((row) => row.state !== "inactive");
      assert(
        current?.state === "success" && typeof current.log_url === "string",
      );
      if (id === deploymentId) assert(statuses[0]?.state === "success");
      const prefix = "https://github.com/" + repository + "/actions/runs/";
      assert(current.log_url.startsWith(prefix));
      const pair = current.log_url
        .slice(prefix.length)
        .match(/^(\d+)\/job\/(\d+)$/);
      assert(pair);
      const runId = numeric(Number(pair[1])),
        jobId = numeric(Number(pair[2]));
      const job = await detail("/actions/jobs/" + jobId);
      const attempt = numeric(job.run_attempt);
      assert(
        job.id === jobId &&
          job.run_id === runId &&
          job.head_sha === commit &&
          job.status === "completed" &&
          job.conclusion === "success" &&
          Array.isArray(job.steps),
      );
      const run = await detail(
        "/actions/runs/" + runId + "/attempts/" + attempt,
      );
      assert(
        run.id === runId &&
          run.run_attempt === attempt &&
          run.path === workflow &&
          object(run.repository).full_name === repository &&
          run.head_branch === branch &&
          run.head_sha === commit &&
          run.status === "completed" &&
          run.conclusion === "success",
      );
      const list = job.steps.map(object);
      function status(names: readonly string[]) {
        const matches = list.filter(
          (step) => typeof step.name === "string" && names.includes(step.name),
        );
        assert(matches.length === 1);
        return matches[0]?.conclusion;
      }
      assert(status(steps.ship) === "success");
      const compile = status([steps.compile]);
      assert(
        status([steps.reuse]) === "success" &&
          (compile === "success" || compile === "skipped"),
      );
      const buildPath =
        compile === "success" ? "ci-compiled" : "compile-skipped";
      return {
        deploymentId: id,
        commit,
        jobId,
        runId,
        attempt,
        buildPath,
        completedAt: instant(current.created_at),
      };
    };
    try {
      const current = await bind(deploymentId);
      assert(current.commit === runningCommit);
      const previous = await bind(previousDeploymentId);
      assert(previous.completedAt < current.completedAt);
      const scope = {
        repository,
        environment,
        branch,
        workflow,
        previous,
        current,
      };
      if (previous.commit === current.commit)
        return { ...scope, state: "same-revision" } as const;
      const revisions: string[] = [];
      let total = 0;
      for (let page = 1; page <= 10; page++) {
        const comparison = await detail(
          "/compare/" +
            previous.commit +
            "..." +
            current.commit +
            "?per_page=100&page=" +
            page,
        );
        assert(object(comparison.base_commit).sha === previous.commit);
        if (comparison.status === "behind" || comparison.status === "diverged")
          return { ...scope, state: "non-forward" } as const;
        assert(
          comparison.status === "ahead" &&
            object(comparison.merge_base_commit).sha === previous.commit &&
            Array.isArray(comparison.commits),
        );
        if (page === 1) total = numeric(comparison.total_commits);
        assert(
          total === comparison.total_commits &&
            total === comparison.ahead_by &&
            total <= 200 &&
            comparison.commits.length > 0 &&
            comparison.commits.length <= 100,
        );
        revisions.push(
          ...comparison.commits.map((row) => revision(object(row).sha)),
        );
        if (revisions.length >= total) break;
      }
      assert(
        revisions.length === total &&
          new Set(revisions).size === total &&
          revisions.at(-1) === current.commit &&
          !revisions.includes(previous.commit),
      );
      const commits = [];
      for (const commit of revisions) {
        const pulls = await pages("/commits/" + commit + "/pulls");
        const candidates = pulls
          .filter((pull) => {
            const base = object(pull.base);
            return (
              base.ref === branch &&
              object(base.repo).full_name === repository &&
              pull.merged_at !== null &&
              instant(pull.merged_at) <= current.completedAt
            );
          })
          .map((pull) => ({
            pull: numeric(pull.number),
            head: revision(object(pull.head).sha),
            mergedCommit: revision(pull.merge_commit_sha),
          }));
        commits.push({ commit, candidates });
      }
      return { ...scope, state: "observed", commits } as const;
    } catch {
      return {
        state: "source-unavailable",
        repository,
        deploymentId,
        previousDeploymentId,
      } as const;
    }
  };
}
