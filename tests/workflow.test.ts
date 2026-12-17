import { expect, test } from "bun:test";
import { githubDeploymentSource } from "../src/soc2";
const previous = "b".repeat(40),
  current = "a".repeat(40);
const repo = "example/store",
  root = "https://api.github.com/repos/" + repo;
const input = {
  branch: "main",
  workflow: ".github/workflows/deploy.yml",
  environment: "production",
  deploymentId: 2,
  previousDeploymentId: 1,
  runningCommit: current,
  steps: { reuse: "Reuse", compile: "Compile", ship: ["Ship"] },
};
function fixture() {
  const responses = new Map<string, unknown>();
  for (const id of [1, 2]) {
    const sha = id === 1 ? previous : current;
    const run = id + 10,
      job = id + 20;
    responses.set("/deployments/" + id, {
      id,
      sha,
      environment: "production",
      ref: "main",
      repository_url: root,
    });
    responses.set("/deployments/" + id + "/statuses?per_page=100&page=1", [
      {
        state: "success",
        log_url:
          "https://github.com/" + repo + "/actions/runs/" + run + "/job/" + job,
        created_at: "2026-01-0" + id + "T00:00:00Z",
      },
    ]);
    const shared = {
      status: "completed",
      conclusion: "success",
      head_sha: sha,
      run_attempt: 2,
    };
    responses.set("/actions/jobs/" + job, {
      ...shared,
      id: job,
      run_id: run,
      steps: [
        { name: "Reuse", conclusion: "success" },
        { name: "Compile", conclusion: id === 1 ? "skipped" : "success" },
        { name: "Ship", conclusion: "success" },
      ],
    });
    responses.set("/actions/runs/" + run + "/attempts/2", {
      ...shared,
      id: run,
      repository: { full_name: repo },
      head_branch: "main",
      path: input.workflow,
    });
  }
  responses.set(
    "/compare/" + previous + "..." + current + "?per_page=100&page=1",
    {
      base_commit: { sha: previous },
      merge_base_commit: { sha: previous },
      status: "ahead",
      total_commits: 1,
      ahead_by: 1,
      commits: [{ sha: current }],
    },
  );
  responses.set("/commits/" + current + "/pulls?per_page=100&page=1", []);
  return responses;
}
const read = (data: Map<string, unknown>) =>
  githubDeploymentSource(repo, async (url, options) => {
    expect(options.method).toBe("GET");
    expect(options.redirect).toBe("error");
    const key = url.slice(root.length);
    if (!url.startsWith(root + "/") || !data.has(key)) throw Error("PRIVATE");
    return Response.json(data.get(key));
  });
test("pins job attempt, branch, workflow, environment and observed revision, without claiming reuse or approval", async () => {
  const result = await read(fixture())(input);
  expect(result).toMatchObject({
    state: "observed",
    previous: { buildPath: "compile-skipped" },
    current: { buildPath: "ci-compiled", attempt: 2 },
    commits: [{ commit: current, candidates: [] }],
  });
});
test("partial inventory, mismatches, failed retries and skipped deployments fail closed", async () => {
  for (const [path, patch] of [
    ["/deployments/2", { environment: "development" }],
    ["/actions/jobs/22", { head_sha: previous }],
    ["/actions/jobs/22", { run_attempt: 3 }],
    ["/actions/jobs/22", { steps: [{ name: "Ship", conclusion: "skipped" }] }],
    ["/actions/runs/12/attempts/2", { path: ".github/workflows/other.yml" }],
    ["/actions/runs/12/attempts/2", { conclusion: "failure" }],
    [
      "/compare/" + previous + "..." + current + "?per_page=100&page=1",
      { total_commits: 2, ahead_by: 2 },
    ],
  ] as const) {
    const data = fixture();
    data.set(path, Object.assign({}, data.get(path), patch));
    expect((await read(data)(input)).state).toBe("source-unavailable");
  }
  const data = fixture();
  data.set("/deployments/2/statuses?per_page=100&page=1", [
    { state: "failure" },
  ]);
  expect((await read(data)(input)).state).toBe("source-unavailable");
  expect(
    (await read(fixture())({ ...input, runningCommit: previous })).state,
  ).toBe("source-unavailable");
});
test("separates a rollback from an empty forward range and keeps PR metadata minimal", async () => {
  const data = fixture();
  const key = "/compare/" + previous + "..." + current + "?per_page=100&page=1";
  data.set(key, { base_commit: { sha: previous }, status: "behind" });
  expect((await read(data)(input)).state).toBe("non-forward");
  const association = fixture();
  association.set("/commits/" + current + "/pulls?per_page=100&page=1", [
    {
      base: { ref: "main", repo: { full_name: repo } },
      number: 42,
      head: { sha: previous },
      merged_at: "2026-01-01T00:01:00Z",
      merge_commit_sha: current,
      body: "PRIVATE",
    },
  ]);
  const result = await read(association)(input);
  expect(result).toMatchObject({ commits: [{ candidates: [{ pull: 42 }] }] });
  expect(JSON.stringify(result)).not.toContain("PRIVATE");
});
