import { test, expect } from "bun:test";
import { SQL } from "bun";
import { createAudit, memorySink } from "@absolutejs/audit";
import {
  createDispatcher,
  memoryMessagingAdapter,
  DispatchPolicyDeniedError,
} from "@absolutejs/dispatch";
import {
  auditEvidenceSource,
  collectEvidence,
  createMemoryMessagingConsentStore,
  createPostgresMessagingConsentStore,
  createMessagingConsentDispatchPolicy,
  createMessagingConsentLedger,
  MESSAGING_CONSENT_POSTGRES_SCHEMA,
  runRetention,
  runErasure,
  type MessagingConsentStore,
} from "../src/index";
const scope = {
  tenant: "isolated",
  recipient: "+12025550100",
  programId: "alerts",
  purpose: "test",
  transport: "sms" as const,
};
async function conformance(store: MessagingConsentStore) {
  const ledger = createMessagingConsentLedger({ store });
  const evidence = {
    at: 200,
    source: "test",
    idempotencyKey: "a",
    metadata: { b: true, s: "x" },
  };
  await ledger.revoke(scope, evidence);
  await ledger.grant(scope, { at: 100, source: "test" });
  await ledger.grant(scope, { ...evidence, idempotencyKey: "z" });
  expect((await ledger.decision(scope)).allowed).toBe(false);
  expect((await ledger.history(scope)).map((r) => r.status)).toEqual([
    "revoked",
    "granted",
    "granted",
  ]);
  await ledger.revoke(scope, { ...evidence, metadata: { s: "x", b: true } });
  await expect(ledger.grant(scope, evidence)).rejects.toThrow("conflicting");
  await expect(
    ledger.revoke({ ...scope, tenant: "other" }, evidence),
  ).rejects.toThrow("conflicting");
  await expect(ledger.revoke(scope, { ...evidence, at: 199 })).rejects.toThrow(
    "conflicting",
  );
  expect(
    await store.exportRecipient({ recipient: scope.recipient }),
  ).toHaveLength(0);
  await ledger.grant(
    { ...scope, tenant: undefined },
    { source: "private", at: 1 },
  );
  expect(await store.purge({ before: 300, preserveCurrent: false })).toBe(1);
  expect(await store.purge({ tenant: scope.tenant, before: 300 })).toBe(2);
  expect((await ledger.decision(scope)).allowed).toBe(false);
  await ledger.grant(scope, { source: "test", at: 201 });
  expect((await ledger.decision(scope)).allowed).toBe(true);
}
test("memory consent conformance", () =>
  conformance(createMemoryMessagingConsentStore()));
const url = process.env.COMPLIANCE_TEST_DATABASE_URL;
test.skipIf(!url)(
  "PostgreSQL consent conformance on a private temporary table",
  async () => {
    const sql = new SQL(url!, { max: 1 });
    try {
      await sql.begin(async (tx) => {
        await tx.unsafe(
          MESSAGING_CONSENT_POSTGRES_SCHEMA.split(";")[0]!.replace(
            "CREATE TABLE IF NOT EXISTS",
            "CREATE TEMP TABLE",
          ),
        );
        const store = createPostgresMessagingConsentStore({
          query: async (text, values) => ({
            rows: await tx.unsafe(text, [...(values ?? [])]),
          }),
        });
        await conformance(store);
        const [row] = await tx.unsafe(
          "SELECT jsonb_typeof(evidence) AS encoding FROM absolute_messaging_consent_v2 LIMIT 1",
        );
        expect(row.encoding).toBe("object");
      });
    } finally {
      await sql.close();
    }
  },
);
test("Dispatch blocks revoked fallback before adapter and Audit records both decisions", async () => {
  const sink = memorySink({ max: 8 }),
    audit = createAudit({ sinks: [sink] });
  const ledger = createMessagingConsentLedger({
    audit,
    store: createMemoryMessagingConsentStore(),
  });
  const messaging = memoryMessagingAdapter();
  const dispatcher = createDispatcher({
    synthetic: true,
    onError: () => {},
    messaging,
    policies: [createMessagingConsentDispatchPolicy({ ledger })],
  });
  const message = {
    content: { kind: "text", text: "test" },
    to: { address: scope.recipient, transport: "sms" },
    fallbacks: [{ transport: "rcs" }],
    consent: { programId: scope.programId, purpose: scope.purpose },
    tenant: scope.tenant,
  } as const;
  await ledger.grant(scope, { at: 1, source: "signup" });
  const fallback = { ...scope, transport: "rcs" as const };
  await ledger.grant(fallback, { at: 1, source: "signup" });
  await dispatcher.messaging(message);
  await ledger.revoke(fallback, { at: 2, source: "stop" });
  await expect(dispatcher.messaging(message)).rejects.toBeInstanceOf(
    DispatchPolicyDeniedError,
  );
  expect(messaging.inspect()).toHaveLength(1);
  await audit.close();
  expect((await sink.list!()).map((event) => event.kind)).toEqual([
    "compliance.messaging-consent.granted",
    "compliance.messaging-consent.granted",
    "compliance.messaging-consent.revoked",
  ]);
});
const policy = {
  classifications: { pii: { id: "pii", retentionMs: 1 } },
  tenantOverrides: { t: { pii: { retentionMs: 50 } } },
};
test("require execution, enforce row age and exact tenant, preflight entire erasure plan", async () => {
  let calls = 0;
  const erase = () => {
    calls++;
    return { deleted: 1 };
  };
  const run = (
    tenant: string | undefined,
    createdAt: number,
    dryRun?: boolean,
  ) =>
    runRetention({
      policy,
      tenant: "t",
      now: () => 100,
      dryRun,
      scanners: [
        {
          classification: "pii",
          async *scan() {
            yield { tenant, id: "x", createdAt };
          },
        },
      ],
      deleters: { pii: erase },
    });
  await run("t", 1);
  for (const [tenant, at] of [
    ["t", 50],
    ["t", NaN],
    ["other", 1],
    [undefined, 1],
  ] as const)
    expect((await run(tenant, at, false)).errors.length).toBe(1);
  const entry = { name: "test", classification: "pii", erase };
  const plan = { policy, subject: { subjectId: "x" }, erasers: [entry] };
  await runErasure(plan);
  await expect(
    runErasure({
      ...plan,
      dryRun: false,
      erasers: [
        entry,
        { ...entry, name: "bad", classification: "constructor" },
      ],
    }),
  ).rejects.toThrow();
  await expect(
    runErasure({
      ...plan,
      dryRun: false,
      policy: {
        ...policy,
        tenantOverrides: { t: { pii: { retentionMs: -1 } } },
      },
    }),
  ).rejects.toThrow();
  expect(calls).toBe(0);
  await run("t", 49, false);
  expect(calls).toBe(1);
});
test("evidence rejects duplicate registrations, future windows and out-of-scope reads", async () => {
  const source = auditEvidenceSource({
    append() {},
    async *read() {
      yield { kind: "test", at: 20 };
    },
  });
  const args = {
    policy,
    period: { start: 10, end: 20 },
    now: () => 20,
    sources: [source],
  };
  await expect(
    collectEvidence({ ...args, sources: [source, source] }),
  ).rejects.toThrow();
  await expect(collectEvidence({ ...args, now: () => 19 })).rejects.toThrow();
  expect((await collectEvidence(args)).errors).toHaveLength(1);
});
