import { SQL } from "bun";
import { test, expect } from "bun:test";
import { notificationRequest } from "@absolutejs/dispatch";
import {
  postgresNotificationStore,
  NOTIFICATION_SCHEMA_SQL,
  createNotificationPreferences,
} from "../src";
const url = process.env.COMPLIANCE_TEST_DATABASE_URL;
test.skipIf(!url)(
  "offline import, exact revisions, cross-account blocks, clearance and stale work",
  async () => {
    const db = new SQL(url!);
    try {
      await db.unsafe(NOTIFICATION_SCHEMA_SQL);
      const store = postgresNotificationStore({
        transaction: (fn) =>
          db.begin(async (tx) =>
            fn({
              query: async (q, v) => ({
                rows: await tx.unsafe(q, [...(v ?? [])] as never),
              }),
            }),
          ) as never,
      });
      let owner = "a";
      const p = createNotificationPreferences({
        store,
        verifyEvidence: async (e) => e.evidence === "verified",
        resolve: async (_, t) => ({
          owner,
          canonical: t.destination,
          allowed: true,
          essentialApproved: true,
          revision: "1",
        }),
      });
      const tenant = crypto.randomUUID(),
        at = Date.now() - 1000,
        destination = "+15551234567";
      const base = {
        tenant,
        channel: "sms",
        destination,
        owner,
        purpose: "news",
        at,
        evidence: "verified",
      };
      const grant = { ...base, kind: "grant" as const, id: "g" };
      const a = { purpose: "news", essential: false, evidence: "e" };
      const r = (key: string, transport: "sms" | "rcs" = "sms") =>
        notificationRequest(owner, "messaging", {
          tenant,
          to: { transport, address: destination },
          idempotencyKey: key,
          content: { kind: "text", text: "hi" },
        });
      expect(
        await p.adopt({ ...grant, id: "bad", evidence: "?" }, "review"),
      ).toBe("quarantined");
      await expect(p.prepare(r("x"), a)).rejects.toThrow();
      await expect(
        p.record({ ...grant, at: Date.now() + 10000 }),
      ).rejects.toThrow();
      await p.adopt(grant, "review");
      await p.quarantineQueued(tenant, r("old").operation, "review");
      await expect(p.prepare(r("old"), a)).rejects.toThrow();
      await p.prepare(r("1"), a);
      expect(await p.verify(r("1"))).toBe(true);
      await p.adopt({ ...base, id: "deny", kind: "deny" }, "review");
      expect(await p.verify(r("1"))).toBe(false);
      await p.record({ ...grant, id: "again", at: at + 1 });
      expect(await p.verify(r("1"))).toBe(false);
      await p.prepare(r("2"), a);
      const stop = { ...base, id: "stop", kind: "block" as const };
      expect(
        (await Promise.all([p.record(stop), p.record(stop)])).sort(),
      ).toEqual(["duplicate", "recorded"]);
      owner = "b";
      const essential = { ...a, purpose: "login", essential: true };
      await expect(p.prepare(r("3", "rcs"), essential)).rejects.toThrow();
      await expect(
        p.record({
          ...base,
          id: "no",
          kind: "clear",
          block: "stop",
          at: at + 2,
          evidence: "?",
        }),
      ).rejects.toThrow();
      await p.record({
        ...base,
        id: "ok",
        kind: "clear",
        block: "stop",
        at: at + 2,
      });
      await p.prepare(r("4", "rcs"), essential);
      owner = "a";
      expect(await p.verify(r("2"))).toBe(false);
      await expect(p.prepare(r("2"), a)).rejects.toThrow();
    } finally {
      await db.close();
    }
  },
);
test("future legacy consent cannot outrank a current denial", async () => {
  const { createMemoryMessagingConsentStore, createMessagingConsentLedger } =
    await import("../src");
  const ledger = createMessagingConsentLedger({
    store: createMemoryMessagingConsentStore(),
  });
  const scope = {
    tenant: "t",
    programId: "p",
    purpose: "info",
    transport: "sms" as const,
    recipient: "u",
  };
  await ledger.revoke(scope, {
    at: Date.now(),
    reference: "r",
    source: "host",
  });
  await expect(
    ledger.grant(scope, {
      at: Date.now() + 60000,
      reference: "g",
      source: "host",
    }),
  ).rejects.toThrow();
});
