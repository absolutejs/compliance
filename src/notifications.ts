import { createHash } from "node:crypto";
import type { NotificationRequest } from "@absolutejs/dispatch";
import type { MessagingConsentPostgresClient } from "./messagingConsent";

export type PreferenceEvidence = {
  tenant: string;
  id: string;
  at: number;
  evidence: string;
  destination: string;
  channel: string;
} & (
  | { kind: "grant" | "deny"; owner: string; purpose: string }
  | { kind: "block" }
  | { kind: "clear"; block: string }
);
type Approval = { purpose: string; essential: boolean; evidence: string };
type StoreTransaction = {
  get(key: string): Promise<string | undefined>;
  put(key: string, value: string): Promise<void>;
};
export type NotificationStore = {
  transaction<T>(
    tenant: string,
    fn: (tx: StoreTransaction) => Promise<T>,
  ): Promise<T>;
};
export const NOTIFICATION_SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS absolute_notification_history(
tenant text NOT NULL, binding text NOT NULL, value text NOT NULL,PRIMARY KEY(tenant,binding))`;
export function postgresNotificationStore(runner: {
  transaction<T>(
    fn: (db: MessagingConsentPostgresClient) => Promise<T>,
  ): Promise<T>;
}): NotificationStore {
  return {
    transaction: (tenant, fn) =>
      runner.transaction(async (db) => {
        await db.query(
          "SELECT pg_advisory_xact_lock(hashtextextended($1, 9142))",
          [tenant],
        );
        return fn({
          async get(key) {
            return (
              await db.query(
                "SELECT value FROM absolute_notification_history WHERE tenant=$1 AND binding=$2",
                [tenant, key],
              )
            ).rows[0]?.value as string | undefined;
          },
          async put(key, value) {
            await db.query(
              "INSERT INTO absolute_notification_history VALUES($1,$2,$3) ON CONFLICT(tenant,binding) DO UPDATE SET value=excluded.value",
              [tenant, key, value],
            );
          },
        });
      }),
  };
}
const hash = (...values: unknown[]) =>
  createHash("sha256").update(JSON.stringify(values)).digest("hex");
function valid(ok: unknown): asserts ok {
  if (!ok) throw Error("Notification permission or evidence invalid");
}
function fields(...args: unknown[]) {
  valid(
    args.every(
      (v) =>
        typeof v === "string" &&
        v.trim() === v &&
        v.length > 0 &&
        v.length <= 4096,
    ),
  );
}
function destination(channel: string, address: string) {
  fields(channel, address);
  if (["sms", "mms", "rcs"].includes(channel.toLowerCase())) {
    valid(/^\+[1-9]\d{6,14}$/.test(address));
    return hash("phone", address);
  }
  return hash(
    "other",
    channel,
    channel === "email" ? address.toLowerCase() : address,
  );
}
type Target = NotificationRequest["recipients"][number];
export function createNotificationPreferences(options: {
  store: NotificationStore;
  verifyEvidence: (
    event: PreferenceEvidence,
    review?: string,
  ) => Promise<boolean>;
  resolve: (
    request: NotificationRequest,
    target: Target,
    approval: Approval,
  ) => Promise<{
    owner: string;
    canonical: string;
    allowed: boolean;
    essentialApproved?: boolean;
    revision: string;
  }>;
}) {
  const { store, verifyEvidence, resolve } = options;
  async function record(input: PreferenceEvidence, review?: string) {
    const e = structuredClone(input);
    fields(e.tenant, e.id, e.evidence);
    valid(Number.isSafeInteger(e.at) && e.at >= 0 && e.at <= Date.now());
    valid(["grant", "deny", "block", "clear"].includes(e.kind));
    if (e.kind === "grant" || e.kind === "deny") fields(e.owner, e.purpose);
    if (e.kind === "clear") fields(e.block);
    const d = destination(e.channel, e.destination);
    const key = hash("event", e.id);
    const fingerprint = hash(
      Object.entries(e).sort(([a], [b]) => a.localeCompare(b)),
    );
    const verified =
      (await verifyEvidence(structuredClone(e), review)) === true;
    return store.transaction(e.tenant, async (tx) => {
      const existing = await tx.get(key);
      if (existing) {
        valid(existing === fingerprint);
        return "duplicate" as const;
      }
      if (!verified) {
        valid(review && e.kind === "grant");
        await tx.put(key, fingerprint);
        await tx.put(hash("quarantine", e.id), hash(review));
        return "quarantined" as const;
      }
      const hard = hash("hard", d);
      if (e.kind === "grant" || e.kind === "deny") {
        const binding = hash("choice", d, e.channel, e.owner, e.purpose);
        const old = JSON.parse((await tx.get(binding)) ?? "null");
        const latest =
          !old || e.at > old.at || (e.at === old.at && e.kind === "deny");
        await tx.put(
          binding,
          JSON.stringify({
            revision: hash(old?.revision, fingerprint),
            at: latest ? e.at : old.at,
            allowed: latest ? e.kind === "grant" : old.allowed,
          }),
        );
      } else {
        const previous = JSON.parse((await tx.get(hard)) ?? '{"count":0}');
        if (e.kind === "block") {
          await tx.put(hash("active", d, e.id), String(e.at));
          previous.count++;
        } else if (e.kind === "clear") {
          const block = hash("active", d, e.block);
          const at = await tx.get(block);
          valid(
            at && at !== "cleared" && Number(at) < e.at && previous.count > 0,
          );
          await tx.put(block, "cleared");
          previous.count--;
        }
        await tx.put(
          hard,
          JSON.stringify({
            count: previous.count,
            revision: hash(previous.revision, fingerprint),
          }),
        );
      }
      await tx.put(key, fingerprint);
      if (review) await tx.put(hash("review", e.id), hash(review));
      return "recorded" as const;
    });
  }
  async function check(input: NotificationRequest, prepare?: Approval) {
    const r = structuredClone(input);
    fields(r.tenant, r.account, r.operation, r.fingerprint);
    valid(r.recipients.length);
    const key = hash("approval", r.operation);
    valid(
      !(await store.transaction(r.tenant, (tx) =>
        tx.get(hash("legacy", r.operation)),
      )),
    );
    const prior = await store.transaction(r.tenant, (tx) => tx.get(key));
    const a: Approval = prepare
      ? structuredClone(prepare)
      : JSON.parse(prior ?? "null")?.approval;
    valid(a && typeof a.essential === "boolean");
    fields(a.purpose, a.evidence);
    const targets: (readonly [string, string, string, string])[] = [];
    for (const t of r.recipients) {
      const result = await resolve(
        structuredClone(r),
        structuredClone(t),
        structuredClone(a),
      );
      fields(result.owner, result.revision);
      valid(
        result.allowed === true &&
          (!a.essential || result.essentialApproved === true),
      );
      targets.push([
        destination(t.channel, result.canonical),
        t.channel,
        result.owner,
        result.revision,
      ] as const);
    }
    return store.transaction(r.tenant, async (tx) => {
      const revisions = [];
      for (const [d, channel, owner, revision] of targets) {
        const hard = JSON.parse(
          (await tx.get(hash("hard", d))) ?? '{"count":0}',
        );
        const choice = JSON.parse(
          (await tx.get(hash("choice", d, channel, owner, a.purpose))) ??
            "null",
        );
        valid(
          hard.count === 0 && (choice ? choice.allowed === true : a.essential),
        );
        revisions.push([
          d,
          channel,
          owner,
          revision,
          hard.revision,
          choice?.revision,
        ]);
      }
      const value = JSON.stringify({
        approval: {
          purpose: a.purpose,
          essential: a.essential,
          evidence: a.evidence,
        },
        binding: hash(r.account, r.fingerprint, r.recipients, revisions),
      });
      valid(!(await tx.get(hash("legacy", r.operation))));
      const old = await tx.get(key);
      if (prepare && !old) await tx.put(key, value);
      else valid(old === value);
      return true;
    });
  }
  return {
    async quarantineQueued(tenant: string, operation: string, review: string) {
      fields(tenant, operation, review);
      await store.transaction(tenant, async (tx) => {
        const key = hash("legacy", operation);
        const old = await tx.get(key);
        valid(!old || old === hash(review));
        await tx.put(key, hash(review));
      });
    },
    record: (event: PreferenceEvidence) => record(event),
    async adopt(event: PreferenceEvidence, review: string) {
      fields(review);
      return record(event, review);
    },
    prepare: (request: NotificationRequest, approval: Approval) => {
      valid(approval);
      return check(request, approval);
    },
    async verify(request: NotificationRequest) {
      try {
        return await check(request);
      } catch {
        return false;
      }
    },
  };
}
