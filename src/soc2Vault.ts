import { createHash, createPublicKey, verify } from "node:crypto";

export type EvidenceScope = {
  organization: string;
  system: string;
  environment: string;
};
export type EvidenceKey = EvidenceScope & {
  id: string;
  publicKey: string;
  from: number;
  until?: number;
  revoked?: boolean;
};
export type EvidencePolicy = {
  version: string;
  retainMs: number;
  allowDisposal?: boolean;
};
export type EvidenceHead = { sequence: number; digest: string };
export type ArchiveAction =
  | {
      kind: "capture";
      id: string;
      policy: EvidencePolicy;
      cutoff: number;
      body: Uint8Array;
    }
  | { kind: "hold"; id: string; reason: string }
  | {
      kind: "release-hold" | "dispose";
      id: string;
      reason: string;
      approvedBy: string;
    };
export type EvidenceEvent = { payload: string; signature: string };
export type EvidenceSnapshot = {
  events: readonly EvidenceEvent[];
  files: readonly { id: string; bytes: Uint8Array }[];
};
export type ArchiveTrust = {
  scope: EvidenceScope;
  keys: readonly EvidenceKey[];
  head: EvidenceHead | null;
};
/** Implement atomic compare-and-append per scope. Persist the event and file
 * mutation together or neither. Never expose this interface to a browser. */
export type EvidenceStorage = {
  read: (scope: EvidenceScope) => Promise<EvidenceSnapshot>;
  commit: (
    scope: EvidenceScope,
    previous: EvidenceHead | null,
    event: EvidenceEvent,
    mutation: { put: string; bytes: Uint8Array } | { remove: string } | null,
  ) => Promise<boolean>;
};
type Metadata =
  | Exclude<ArchiveAction, { kind: "capture" }>
  | {
      kind: "capture";
      id: string;
      cutoff: number;
      sha256: string;
      size: number;
      policy: EvidencePolicy;
    };
type Entry = {
  scope: EvidenceScope;
  format: "absolutejs.archive.v1";
  sequence: number;
  previous: string | null;
  at: number;
  actor: string;
  keyId: string;
  action: Metadata;
};
type Capture = {
  sha256: string;
  size: number;
  cutoff: number;
  owner: string;
  retainedUntil: number;
  deletable: boolean;
  hold: string | null;
  disposed: boolean;
};
const id = (value: unknown) =>
  typeof value === "string" &&
  /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(value);
const time = (value: number) =>
  Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
const digest = (data: Uint8Array | string) =>
  createHash("sha256").update(data).digest("hex");
function check(valid: unknown): asserts valid {
  if (!valid) throw new Error("Invalid or unauthorized evidence operation");
}
function match(a: EvidenceScope, b: EvidenceScope) {
  check(
    id(a.organization) &&
      id(a.system) &&
      id(a.environment) &&
      a.organization === b.organization &&
      a.system === b.system &&
      a.environment === b.environment,
  );
}
function pinned(trust: ArchiveTrust, keyId: string, at: number) {
  const keys = trust.keys.filter((key) => key.id === keyId);
  const key = keys[0];
  check(
    keys.length === 1 &&
      key &&
      id(keyId) &&
      time(key.from) &&
      key.from <= at &&
      !key.revoked &&
      (key.until === undefined || (time(key.until) && at < key.until)),
  );
  match(key, trust.scope);
  check(key.publicKey.startsWith("-----BEGIN PUBLIC KEY-----"));
  const publicKey = createPublicKey(key.publicKey);
  check(publicKey.asymmetricKeyType === "ed25519");
  return publicKey;
}
function apply(records: Map<string, Capture>, entry: Entry) {
  const { action, at, actor } = entry;
  check(id(action.id) && id(actor) && time(at));
  const existing = records.get(action.id);
  if (action.kind === "capture") {
    const { policy, cutoff, size, sha256 } = action;
    check(
      !existing &&
        id(policy.version) &&
        Number.isSafeInteger(policy.retainMs) &&
        policy.retainMs > 0 &&
        time(at + policy.retainMs),
    );
    check(
      time(cutoff) &&
        cutoff <= at &&
        Number.isSafeInteger(size) &&
        size > 0 &&
        /^[a-f0-9]{64}$/.test(sha256),
    );
    records.set(action.id, {
      sha256,
      size,
      cutoff,
      owner: actor,
      retainedUntil: at + policy.retainMs,
      deletable: policy.allowDisposal === true,
      hold: null,
      disposed: false,
    });
    return;
  }
  check(existing && !existing.disposed && id(action.reason));
  if (action.kind === "hold") {
    check(!existing.hold);
    existing.hold = actor;
    return;
  }
  check(id(action.approvedBy) && action.approvedBy !== actor);
  if (action.kind === "release-hold") {
    check(existing.hold);
    existing.hold = null;
    return;
  }
  check(
    action.kind === "dispose" &&
      existing.deletable &&
      at >= existing.retainedUntil &&
      !existing.hold &&
      action.approvedBy !== existing.owner,
  );
  existing.disposed = true;
}
const advance = (entry: Entry, signature: string, payload: string) => ({
  sequence: entry.sequence,
  digest: digest(JSON.stringify([payload, signature])),
});
function replay(snapshot: EvidenceSnapshot, trust: ArchiveTrust) {
  match(trust.scope, trust.scope);
  check(
    trust.head === null ||
      (Number.isSafeInteger(trust.head.sequence) &&
        trust.head.sequence > 0 &&
        /^[a-f0-9]{64}$/.test(trust.head.digest)),
  );
  const records = new Map<string, Capture>();
  let head: EvidenceHead | null = null;
  let last = 0;
  check(snapshot.events.length === (trust.head?.sequence ?? 0));
  for (const { payload, signature } of snapshot.events) {
    check(
      typeof payload === "string" &&
        payload.length <= 8192 &&
        typeof signature === "string" &&
        /^[A-Za-z0-9+/]{86}==$/.test(signature),
    );
    const entry = JSON.parse(payload) as Entry;
    match(entry.scope, trust.scope);
    check(
      entry.format === "absolutejs.archive.v1" &&
        entry.sequence === (head?.sequence ?? 0) + 1 &&
        entry.previous === (head?.digest ?? null) &&
        entry.at >= last,
    );
    const bytes = Buffer.from(signature, "base64");
    check(
      bytes.toString("base64") === signature &&
        verify(
          null,
          Buffer.from(payload),
          pinned(trust, entry.keyId, entry.at),
          bytes,
        ),
    );
    apply(records, entry);
    last = entry.at;
    head = advance(entry, signature, payload);
  }
  check(
    head?.digest === trust.head?.digest &&
      head?.sequence === trust.head?.sequence,
  );
  const files = new Map<string, Uint8Array>();
  for (const file of snapshot.files) {
    const record = records.get(file.id);
    check(
      record &&
        !record.disposed &&
        !files.has(file.id) &&
        file.bytes instanceof Uint8Array,
    );
    const bytes = Uint8Array.from(file.bytes);
    check(record.size === bytes.length && digest(bytes) === record.sha256);
    files.set(file.id, bytes);
  }
  for (const [name, record] of records)
    check(record.disposed || files.has(name));
  return { files, records, last };
}
/** Verify all retained files, including archives containing only disposal records. */
export function verifyEvidenceArchive(
  snapshot: EvidenceSnapshot,
  trust: ArchiveTrust,
) {
  const { records, files, last } = replay(snapshot, trust);
  return {
    events: snapshot.events.length,
    retained: files.size,
    disposed: records.size - files.size,
    last,
  };
}
/** Verify against a previously retained independent head, never a head read from the archive itself. */
export function restoreEvidence(
  snapshot: EvidenceSnapshot,
  trust: ArchiveTrust,
  recordId: string,
) {
  const { files, records } = replay(snapshot, trust);
  const bytes = files.get(recordId),
    record = records.get(recordId);
  check(bytes && record);
  return { bytes, cutoff: record.cutoff, sha256: record.sha256 };
}
/** All principals, scope, time, policy and approval records must be resolved by a trusted host. */
export async function appendEvidence(
  store: EvidenceStorage,
  trust: ArchiveTrust,
  write: {
    actor: string;
    at: number;
    keyId: string;
    sign: (message: Uint8Array) => Promise<Uint8Array>;
    action: ArchiveAction;
  },
) {
  const { organization, system, environment } = trust.scope;
  const scope = Object.freeze({ organization, system, environment });
  match(scope, scope);
  const { actor, at, keyId, action } = write;
  const head = trust.head ? Object.freeze({ ...trust.head }) : null;
  const publicKey = pinned(trust, keyId, at);
  const bytes = action.kind === "capture" ? Uint8Array.from(action.body) : null;
  let metadata: Metadata;
  if (action.kind === "capture") {
    check(action.body instanceof Uint8Array && bytes && action.policy);
    metadata = {
      kind: action.kind,
      id: action.id,
      cutoff: action.cutoff,
      size: bytes.length,
      sha256: digest(bytes),
      policy: {
        version: action.policy.version,
        retainMs: action.policy.retainMs,
        allowDisposal: action.policy.allowDisposal === true,
      },
    };
  } else if (action.kind === "hold") {
    metadata = { kind: action.kind, id: action.id, reason: action.reason };
  } else {
    check(action.kind === "dispose" || action.kind === "release-hold");
    metadata = {
      kind: action.kind,
      id: action.id,
      reason: action.reason,
      approvedBy: action.approvedBy,
    };
  }
  const { records, last } = replay(await store.read(scope), {
    ...trust,
    scope,
    head,
  });
  check(at >= last);
  const entry: Entry = {
    scope,
    format: "absolutejs.archive.v1",
    sequence: (head?.sequence ?? 0) + 1,
    previous: head?.digest ?? null,
    actor,
    at,
    keyId,
    action: metadata,
  };
  apply(records, entry);
  const payload = JSON.stringify(entry);
  const signed = Buffer.from(await write.sign(Buffer.from(payload)));
  check(verify(null, Buffer.from(payload), publicKey, signed));
  const signature = signed.toString("base64");
  const next = advance(entry, signature, payload);
  check(
    await store.commit(
      scope,
      head,
      { payload, signature },
      bytes
        ? { put: metadata.id, bytes }
        : metadata.kind === "dispose"
          ? { remove: metadata.id }
          : null,
    ),
  );
  return next;
}

export type CollectionWindow = EvidenceScope & {
  id: string;
  source: string;
  cadence: "event" | "periodic" | "continuous";
  start: number;
  end: number;
  due: number;
  configured: boolean;
};
export type CollectionReceipt = EvidenceScope & {
  id: string;
  window: string;
  source: string;
  received: number;
  watermark: number;
  expected: number;
  observed: number;
  complete: boolean;
};
/** The scheduler supplies expected intervals independently of the collector.
 * A quarterly interval counts once. Event windows require a source watermark. */
export function reconcileCollections(
  scope: EvidenceScope,
  windows: readonly CollectionWindow[],
  receipts: readonly CollectionReceipt[],
  asOf: number,
) {
  match(scope, scope);
  check(time(asOf));
  const seen = new Set<string>(),
    ids = new Set<string>();
  const byWindow = new Map<string, CollectionReceipt[]>();
  for (const window of windows) {
    match(window, scope);
    check(
      id(window.id) &&
        id(window.source) &&
        !byWindow.has(window.id) &&
        time(window.start) &&
        time(window.end) &&
        time(window.due) &&
        window.start < window.end &&
        window.end <= window.due &&
        typeof window.configured === "boolean" &&
        ["event", "periodic", "continuous"].includes(window.cadence),
    );
    byWindow.set(window.id, []);
  }
  for (const item of receipts) {
    match(item, scope);
    const entries = byWindow.get(item.window);
    check(
      entries &&
        id(item.id) &&
        !seen.has(item.id) &&
        id(item.source) &&
        time(item.received) &&
        time(item.watermark) &&
        item.watermark <= item.received &&
        Number.isSafeInteger(item.expected) &&
        item.expected >= 0 &&
        Number.isSafeInteger(item.observed) &&
        item.observed >= 0 &&
        typeof item.complete === "boolean",
    );
    seen.add(item.id);
    if (item.received <= asOf) entries.push(item);
  }
  return windows.map((window) => {
    const entries = byWindow.get(window.id)!;
    const key = JSON.stringify([window.source, window.start, window.end]);
    check(!ids.has(key));
    ids.add(key);
    entries.sort(
      (a, b) => a.received - b.received || a.id.localeCompare(b.id, "en"),
    );
    const history = entries.map((item) => {
      check(
        item.source === window.source &&
          window.configured &&
          item.received >= window.start,
      );
      const state = !item.complete
        ? "collection-failed"
        : item.watermark < window.end
          ? "behind"
          : item.observed !== item.expected
            ? "count-mismatch"
            : item.expected === 0
              ? "verified-empty"
              : "collected";
      return {
        id: item.id,
        received: item.received,
        watermark: item.watermark,
        expected: item.expected,
        observed: item.observed,
        late: item.received > window.due,
        state,
      };
    });
    const latest = history.at(-1);
    return {
      window: window.id,
      source: window.source,
      cadence: window.cadence,
      state: !window.configured
        ? "not-configured"
        : (latest?.state ?? (asOf > window.due ? "missed" : "scheduled")),
      history,
    };
  });
}

export type ExceptionEvent = EvidenceScope & {
  id: string;
  caseId: string;
  actor: string;
  at: number;
  reference: string;
} & (
    | {
        kind: "open";
        owner: string;
        due: number;
        risk: "low" | "medium" | "high" | "critical";
      }
    | { kind: "accept-risk"; until: number }
    | { kind: "correct" | "close" }
    | { kind: "retest"; passed: boolean }
  );
/** Replay an ordered, append-only history. Acceptance temporarily changes
 * urgency only and never closes a finding or replaces the original evidence. */
export function assessException(
  scope: EvidenceScope,
  events: readonly ExceptionEvent[],
  asOf: number,
) {
  const first = events[0];
  check(
    first?.kind === "open" &&
      id(first.owner) &&
      id(first.caseId) &&
      time(first.due) &&
      first.due > first.at &&
      time(asOf) &&
      first.at <= asOf &&
      ["low", "medium", "high", "critical"].includes(first.risk),
  );
  let last = 0,
    closed = false,
    corrected = false,
    passed = false,
    until = 0;
  const ids = new Set<string>(),
    contributors = new Set([first.owner, first.actor]);
  for (const event of events) {
    match(event, scope);
    check(
      event.caseId === first.caseId &&
        time(event.at) &&
        event.at >= last &&
        id(event.id) &&
        id(event.reference) &&
        id(event.actor) &&
        !ids.has(event.id),
    );
    ids.add(event.id);
    last = event.at;
    if (event.at > asOf) continue;
    check(!closed);
    switch (event.kind) {
      case "open":
        check(event === first);
        break;
      case "accept-risk":
        check(
          !contributors.has(event.actor) &&
            time(event.until) &&
            event.until > event.at &&
            !corrected,
        );
        until = event.until;
        break;
      case "correct":
        check(event.actor === first.owner);
        corrected = true;
        passed = false;
        until = 0;
        break;
      case "retest":
        check(
          corrected &&
            event.actor !== first.owner &&
            typeof event.passed === "boolean",
        );
        passed = event.passed;
        corrected = passed;
        break;
      case "close":
        check(passed && !contributors.has(event.actor));
        closed = true;
        break;
      default:
        throw new Error("Invalid exception transition");
    }
  }
  return {
    caseId: first.caseId,
    owner: first.owner,
    risk: first.risk,
    due: first.due,
    overdue: !closed && asOf >= first.due,
    acceptedUntil: until || null,
    state: closed
      ? "closed"
      : passed
        ? "awaiting-closure"
        : corrected
          ? "awaiting-retest"
          : until > asOf
            ? "risk-accepted"
            : until
              ? "acceptance-expired"
              : "open",
  };
}
