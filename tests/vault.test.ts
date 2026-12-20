import { test, expect } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  appendEvidence,
  restoreEvidence,
  verifyEvidenceArchive,
  assessException,
  reconcileCollections,
  type ArchiveAction,
  type ArchiveTrust,
  type EvidenceStorage,
  type EvidenceSnapshot,
  type ExceptionEvent,
} from "../src/soc2";
const scope = {
  organization: "tenant",
  system: "service",
  environment: "test",
};
const old = generateKeyPairSync("ed25519"),
  current = generateKeyPairSync("ed25519");
const keys = [
  {
    ...scope,
    id: "old",
    publicKey: old.publicKey.export({ format: "pem", type: "spki" }).toString(),
    from: 0,
    until: 20,
  },
  {
    ...scope,
    id: "new",
    publicKey: current.publicKey
      .export({ format: "pem", type: "spki" })
      .toString(),
    from: 20,
  },
];
const capture = {
  kind: "capture",
  id: "report",
  cutoff: 8,
  body: Buffer.from('{"text":"first"}'),
  policy: { version: "v1", retainMs: 10 },
} as const;
function fixture() {
  let snapshot: EvidenceSnapshot = { events: [], files: [] };
  const trust: ArchiveTrust = { scope, keys, head: null };
  const store: EvidenceStorage = {
    read: async () => snapshot,
    commit: async (_, previous, event, mutation) => {
      if ((previous?.sequence ?? 0) !== snapshot.events.length) return false;
      const files =
        mutation && "put" in mutation
          ? [...snapshot.files, { id: mutation.put, bytes: mutation.bytes }]
          : snapshot.files.filter((item) => item.id !== mutation?.remove);
      snapshot = { events: [...snapshot.events, event], files };
      return true;
    },
  };
  const append = async (
    action: ArchiveAction,
    at = 10,
    actor = "alice",
    keyId = at < 20 ? "old" : "new",
  ) => {
    trust.head = await appendEvidence(store, trust, {
      action,
      at,
      actor,
      keyId,
      sign: async (message) =>
        sign(
          null,
          message,
          keyId === "old" ? old.privateKey : current.privateKey,
        ),
    });
  };
  return { trust, append, read: () => snapshot };
}
test("rotate keys and restore original bytes with a separate trusted checkpoint", async () => {
  const { append, read, trust } = fixture();
  await append(capture);
  const original = read();
  await append({ ...capture, id: "later" }, 22);
  const snapshot = read();
  const result = restoreEvidence(snapshot, trust, "report");
  expect(result.cutoff).toBe(8);
  expect(Buffer.from(result.bytes).toString()).toBe('{"text":"first"}');
  result.bytes.fill(0);
  expect(restoreEvidence(snapshot, trust, "report").sha256).toBe(result.sha256);
  for (const altered of [
    original,
    { ...snapshot, events: [...snapshot.events].reverse() },
    { ...snapshot, events: [snapshot.events[0]!, snapshot.events[0]!] },
    { ...snapshot, files: [] },
    { ...snapshot, files: [...snapshot.files, snapshot.files[0]!] },
    {
      ...snapshot,
      files: snapshot.files.map((f) => ({
        ...f,
        bytes: Buffer.from("changed"),
      })),
    },
    {
      ...snapshot,
      events: snapshot.events.map((e) => ({ ...e, payload: e.payload + " " })),
    },
  ]) {
    expect(() => restoreEvidence(altered, trust, "report")).toThrow();
  }
  for (const mismatch of [
    { organization: "other" },
    { system: "other" },
    { environment: "prod" },
  ]) {
    expect(() =>
      restoreEvidence(
        snapshot,
        { ...trust, scope: { ...scope, ...mismatch } },
        "report",
      ),
    ).toThrow();
  }
  expect(() =>
    restoreEvidence(snapshot, { ...trust, keys: [keys[1]!] }, "report"),
  ).toThrow();
  expect(() =>
    restoreEvidence(
      snapshot,
      { ...trust, keys: keys.map((key) => ({ ...key, revoked: true })) },
      "report",
    ),
  ).toThrow();
  await expect(
    append({ ...capture, id: "future" }, 23, "alice", "old"),
  ).rejects.toThrow();
});
test("one concurrent writer wins and duplicate IDs cannot be replayed", async () => {
  const { append } = fixture();
  const outcomes = await Promise.allSettled([append(capture), append(capture)]);
  expect(outcomes.filter((o) => o.status === "fulfilled")).toHaveLength(1);
  await expect(append(capture)).rejects.toThrow();
});
test("default deny, explicit retention, holds and independent disposal", async () => {
  const { append, read, trust } = fixture();
  const dispose = {
    kind: "dispose",
    id: "report",
    approvedBy: "bob",
    reason: "T-1",
  } as const;
  await expect(
    append({ ...capture, policy: { version: "x", retainMs: 0 } }),
  ).rejects.toThrow();
  await append(capture);
  await expect(append(dispose, 50)).rejects.toThrow();
  await append(
    {
      ...capture,
      id: "original",
      policy: { ...capture.policy, allowDisposal: true },
    },
    12,
  );
  const action = { ...dispose, id: "original" };
  await expect(append(action, 21)).rejects.toThrow();
  await append({ kind: "hold", id: "original", reason: "hold-1" }, 22);
  await expect(append(action, 23)).rejects.toThrow();
  await expect(
    append({ ...action, kind: "release-hold", approvedBy: "alice" }, 24),
  ).rejects.toThrow();
  await append({ ...action, kind: "release-hold" }, 25);
  await expect(
    append({ ...action, approvedBy: "alice" }, 26),
  ).rejects.toThrow();
  await append(action, 27);
  expect(read().files).toHaveLength(1);
  expect(() => restoreEvidence(read(), trust, "original")).toThrow();
  expect(restoreEvidence(read(), trust, "report").cutoff).toBe(8);
  await expect(append({ ...capture, id: "original" }, 28)).rejects.toThrow();
});
test("periodic coverage preserves unavailable, late, mismatched and verified empty receipts", () => {
  const window = {
    ...scope,
    id: "q1",
    source: "hr",
    cadence: "periodic",
    start: 0,
    end: 10,
    due: 12,
    configured: true,
  } as const;
  const receipt = {
    ...scope,
    id: "attempt-1",
    source: "hr",
    window: "q1",
    received: 11,
    watermark: 10,
    expected: 0,
    observed: 0,
    complete: true,
  };
  const windows = [window];
  expect(reconcileCollections(scope, windows, [], 13)[0]?.state).toBe("missed");
  expect(
    reconcileCollections(scope, [{ ...window, configured: false }], [], 13)[0]
      ?.state,
  ).toBe("not-configured");
  const retry = { ...receipt, id: "attempt-2", received: 15 };
  const receipts = [{ ...receipt, complete: false }, retry];
  expect(reconcileCollections(scope, windows, receipts, 12)[0]?.state).toBe(
    "collection-failed",
  );
  expect(
    reconcileCollections(scope, windows, receipts, 16)[0]?.history[1],
  ).toMatchObject({ state: "verified-empty", late: true });
  expect(
    reconcileCollections(scope, windows, [{ ...receipt, watermark: 5 }], 13)[0]
      ?.state,
  ).toBe("behind");
  expect(
    reconcileCollections(scope, windows, [{ ...receipt, expected: 1 }], 13)[0]
      ?.state,
  ).toBe("count-mismatch");
  expect(() =>
    reconcileCollections(scope, windows, [receipt, receipt], 13),
  ).toThrow();
  expect(() =>
    reconcileCollections(
      scope,
      windows,
      [{ ...receipt, organization: "elsewhere" }],
      13,
    ),
  ).toThrow();
});
test("exceptions expire, failed retests reopen and independent closure preserves cutoff", () => {
  const base = { ...scope, caseId: "C1", reference: "record", actor: "alice" };
  const events: ExceptionEvent[] = [
    {
      ...base,
      kind: "open",
      id: "1",
      at: 1,
      owner: "alice",
      risk: "high",
      due: 5,
    },
    { ...base, kind: "accept-risk", actor: "bob", at: 2, id: "2", until: 4 },
  ];
  expect(assessException(scope, events, 3).state).toBe("risk-accepted");
  expect(assessException(scope, events, 5)).toMatchObject({
    state: "acceptance-expired",
    overdue: true,
  });
  const close = {
    ...base,
    kind: "close",
    actor: "bob",
    at: 10,
    id: "9",
  } as const;
  events.push(
    { ...base, kind: "correct", at: 6, id: "3" },
    { ...base, kind: "retest", at: 7, id: "4", actor: "bob", passed: false },
  );
  expect(() => assessException(scope, [...events, close], 10)).toThrow();
  events.push(
    { ...base, kind: "correct", at: 8, id: "5" },
    { ...base, kind: "retest", at: 9, id: "6", actor: "bob", passed: true },
  );
  expect(() =>
    assessException(scope, [...events, { ...close, actor: "alice" }], 10),
  ).toThrow();
  events.push(close);
  expect(assessException(scope, events, 9).state).toBe("awaiting-closure");
  expect(assessException(scope, events, 10).state).toBe("closed");
  expect(() => assessException(scope, [...events, close], 10)).toThrow();
});

test("a retired archive keeps a signed tombstone. A wrong signer never commits", async () => {
  const { trust, append, read } = fixture();
  await append({
    ...capture,
    policy: { ...capture.policy, allowDisposal: true },
  });
  await append(
    { kind: "dispose", id: "report", approvedBy: "bob", reason: "T-9" },
    20,
  );
  expect(verifyEvidenceArchive(read(), trust)).toMatchObject({
    retained: 0,
    disposed: 1,
    events: 2,
  });
  const other = generateKeyPairSync("ed25519");
  let writes = 0;
  await expect(
    appendEvidence(
      {
        read: async () => read(),
        commit: async () => {
          writes++;
          return true;
        },
      },
      trust,
      {
        at: 21,
        actor: "alice",
        keyId: "new",
        action: { ...capture, id: "later" },
        sign: async (data) => sign(null, data, other.privateKey),
      },
    ),
  ).rejects.toThrow();
  expect(writes).toBe(0);
});

import {
  exportSoc2,
  reviewSoc2Evidence,
  type AssessmentInput,
} from "../src/soc2";
test("signed readiness checks bind exact report, freshness, scope and independent head without disclosing identifiers", async () => {
  const { append, read, trust } = fixture();
  const assessment: AssessmentInput = {
    system: scope.system,
    environment: scope.environment,
    days: 1,
    asOf: 8,
    categories: ["Security"],
    checks: [],
    observations: [],
    submissions: [],
  };
  await append({ ...capture, body: Buffer.from(exportSoc2(assessment).json) });
  const args = {
    assessment,
    trust,
    snapshot: read(),
    recordId: "report",
    now: 10,
    maxAgeMs: 2,
  };
  const result = reviewSoc2Evidence(args);
  expect(result.state).toBe("gaps");
  expect(JSON.stringify(result)).not.toContain(scope.system);
  expect(reviewSoc2Evidence({ ...args, now: 11 }).state).toBe("stale");
  for (const diff of [
    { now: 7 },
    { maxAgeMs: 0 },
    { trust: { ...trust, head: null } },
    { assessment: { ...assessment, system: "other" } },
    {
      assessment: {
        ...assessment,
        categories: ["Security", "Availability"] as const,
      },
    },
    { snapshot: { ...read(), files: [] } },
  ]) {
    expect(() => reviewSoc2Evidence({ ...args, ...diff })).toThrow();
  }
});
