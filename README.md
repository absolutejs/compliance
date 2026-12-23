# `@absolutejs/compliance`

> Framework-agnostic compliance policy used by the hosted AbsoluteJS.ai platform.

`@absolutejs/compliance` gives a control plane composable
primitives. None of them know about a specific framework — SOC2,
HIPAA, ISO 27001, and GDPR all map onto the same shape.

## Upgrading to 0.13

Run `absolute doctor --compliance` or `absolute-doctor --compliance` in the consuming project. The provider checks imported calls without running the application. Dynamic values and actual evidence need runtime verification. Use `--metadata-only` to disable execution of installed providers.

- `runRetention` and `runErasure` now preview by default. Pass `dryRun: false` only after approval. The destructive manifest tool already requires approval and opts in. Review the error list before reporting success. A later batch or audit failure cannot undo an earlier external deletion. Reconcile the records before retrying.
- Run one sweep per tenant. Omitted tenant means only unscoped records. Every executable row must carry an exact tenant match, a stable ID and a nonnegative integer `createdAt` strictly before the effective cutoff. Validate and recheck eligibility in the deleter transaction. Keep holds and exemptions in the host policy. Unknown classifications, invalid overrides and duplicate registrations block the plan.
- Use trusted evidence timestamps in milliseconds. Both consent stores sort newest first, then revocations before grants, then descending ID. Late delivery cannot restore revoked permission. Review old decisions with equal timestamps before rollout. A later grant requires genuinely new evidence. Validate event authenticity and clock skew before recording.
- Export and purge only the requested tenant, including when no tenant is supplied. Preserve the current decision unless an approved erasure requires removing it. Use globally unique immutable event IDs. Identical retries deduplicate while retained. Reusing a retained ID for different evidence fails. Keep a separate replay barrier if events can arrive after purge.
- Custom stores must implement the same ordering, conflict and isolation rules. PostgreSQL keeps the v2 table and reads previous string-encoded evidence. New writes use JSONB objects. Bind the audit sink and store to the same host transaction when atomicity is required. Otherwise an audit failure can follow a committed consent change. Reconcile by event ID before retrying.
- Audit 0.3 provides an append handle. For evidence, supply an independent paginated reader with a timestamp on every event, matching the requested prefix and the half-open period. Reject incomplete bundles when any source fails. Use the [signed readiness guide](SOC2.md) for archived assessments.

## Messaging consent

The messaging consent ledger records immutable grant/revocation evidence at an
exact tenant, program, purpose, transport, and recipient scope. Memory and
Postgres stores are included. Its dispatch policy blocks messages before an
adapter or provider call when evidence is missing or revoked.

```ts
const store = createPostgresMessagingConsentStore(postgres);
const consent = createMessagingConsentLedger({ audit, store });

await consent.grant(
  {
    recipient: "+12025550100",
    programId: "acme-incident-alerts",
    purpose: "incident-alerts",
    tenant: "tenant-a",
    transport: "sms",
  },
  { at: Date.now(), reference: "signup-42", source: "signup-form" },
);

const dispatcher = createDispatcher({
  policies: [createMessagingConsentDispatchPolicy({ ledger: consent })],
  sms,
});
```

Apply `MESSAGING_CONSENT_POSTGRES_SCHEMA` once before using the Postgres
store. Provider adapters can write signed opt-in/opt-out callbacks into the
same ledger.

## Primitives

### 1. `createCompliancePolicy({ classifications, tenantOverrides? })`

Declarative shape. Each classification gets a stable id,
retention window, optional residency region, optional
`erasureExempt` flag, and an open `flags` bag.

```ts
const policy = createCompliancePolicy({
  classifications: {
    pii: { id: "pii", retentionMs: 730 * DAY, residency: "eu" },
    "audit-log": {
      id: "audit-log",
      retentionMs: Infinity,
      erasureExempt: true, // SOX / many regulators require 7+ years
      flags: { immutable: true },
    },
    operational: { id: "operational", retentionMs: 90 * DAY },
  },
  tenantOverrides: {
    "gdpr-strict-tenant": { pii: { retentionMs: 90 * DAY } },
  },
});
```

### 2. `createResidencyGuard(policy)`

Pure check. The runtime, sync, queue, and blob layers call
`guard.check({ classification, region, tenant? })` before letting
data move. Mismatches throw `ResidencyViolation`.

```ts
guard.check({ classification: "pii", region: "us-east" });
// throws ResidencyViolation if policy says 'eu'

// non-throwing variant
const v = guard.inspect({
  classification: "pii",
  region: "eu",
  tenant: "acme",
});
if (v !== null) return new Response(v.message, { status: 451 });
```

### 3. `runRetention({ policy, scanners, deleters, audit?, ... })`

Orchestrator. Each scanner streams expired records for a
classification; each deleter removes them (batched). Per-scanner
failures are isolated. Optional audit broker logs a
`'compliance.retention.swept'` event per class. `dryRun: true`
counts without deleting. The example below is a preview.

```ts
const report = await runRetention({
  policy,
  audit: broker,
  scanners: [
    { classification: "audit-log", scan: auditTable.scan },
    { classification: "pii", scan: userTable.scan },
  ],
  deleters: {
    "audit-log": (rows) => auditTable.delete(rows.map((r) => r.id)),
    pii: (rows) => userTable.delete(rows.map((r) => r.id)),
  },
});
// report = { byClassification: { pii: { scanned, deleted, durationMs }, ... }, errors }
```

### 4. `runSubjectAccess({ subject, collectors })` + `runErasure({ subject, erasers, ... })`

Compose a "find / forget everything about user X" pipeline across
packages. Each package provides a collector / eraser pair. The
substrate runs them and returns a structured bundle.

`runErasure` automatically routes to `eraser.anonymize` for
`erasureExempt` classifications (typical: anonymize audit-log
subject references rather than delete the log itself). Records the
erasure to audit if a broker is provided.

```ts
const bundle = await runSubjectAccess({
  subject: { tenant: "acme", subjectId: "u-1" },
  collectors: [
    {
      name: "profile",
      classification: "pii",
      collect: userTable.findBySubject,
    },
    {
      name: "audit",
      classification: "audit-log",
      collect: auditTable.findBySubject,
    },
    {
      name: "sync-packs",
      classification: "sync-packs",
      collect: syncPacks.findBySubject,
    },
  ],
});

await runErasure({
  dryRun: true,
  policy,
  audit: broker,
  subject: { tenant: "acme", subjectId: "u-1" },
  erasers: [
    {
      name: "profile",
      classification: "pii",
      erase: userTable.deleteBySubject,
    },
    {
      name: "audit",
      classification: "audit-log",
      anonymize: auditTable.anonymizeSubject,
    },
  ],
});
```

### 5. `collectEvidence({ policy, period, sources })`

Bundles per-source JSON evidence into a single structure an
external auditor can read. Each source returns arbitrary JSON-
serializable evidence for the period; the bundler doesn't
interpret the shape. Ships with `auditEvidenceSource(broker)`
for the typical "all audit events in the period" case.

```ts
const bundle = await collectEvidence({
  policy,
  period: { start: lastQuarter, end: now },
  sources: [
    auditEvidenceSource(broker, { kindPrefix: "compliance." }),
    { name: "access-log", collect: () => accessLog.dump(period) },
    { name: "config-snapshot", collect: () => config.snapshot() },
  ],
});
// Write `bundle` to disk → hand to your SOC2 / ISO / HIPAA auditor.
```

## Tenant overrides

A per-tenant override wins over the class default. GDPR-strict
tenants riding a default-US-East platform get their own residency,
retention, and erasure-exempt behavior without forking the policy.

## SOC 2 evidence review

Try the [offline starter](https://github.com/absolutejs/compliance/blob/main/examples/starter.mjs), read the [server guide](SOC2.md), or follow the [continuous compliance roadmap](https://github.com/absolutejs/compliance/blob/main/SOC2-ROADMAP.md).

[Start with the verified sample, API reference, integration matrix, upgrade instructions, threat model and benchmark](https://github.com/absolutejs/compliance/blob/main/SOC2.md). The matching version of the guide ships as `SOC2.md` in the package.

```sh
npm install --save-exact @absolutejs/compliance@0.12.1
node node_modules/@absolutejs/compliance/examples/starter.mjs
node node_modules/@absolutejs/compliance/examples/benchmark.mjs
```

Import `@absolutejs/compliance/soc2` on the server. This optional subpath
provides original review prompts mapped to 61 criterion IDs across all five
categories of the [2017 Trust Services Criteria with revised 2022 guidance](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022).
Confirm applicability, scope, commitments and control design with your CPA.
The software organizes evidence. Only an independent examination can provide
a SOC 2 opinion. No generated report or score represents an attestation.

```ts
import {
  assessSoc2,
  categories,
  collectDaily,
  exportSoc2,
  reconcilePopulation,
  reviewSubmission,
  soc2EvidenceSource,
  verifySoc2Digest,
  type Collector,
} from "@absolutejs/compliance/soc2";

const scope = { system: "billing", environment: "production" };
const checks: Collector[] = [
  {
    id: "training-v1",
    criterion: "CC1.4",
    title: "Required training",
    guidance: "Reconcile the staff roster with completed training each day.",
    run: async (signal) =>
      reconcilePopulation(
        await currentStaffIds(signal),
        await trainedStaffIds(signal),
      ),
  },
];
const observations = await collectDaily(scope, checks, { timeoutMs: 5000 });
// Persist these observations, then read the entire window for this scope.
const input = {
  ...scope,
  categories,
  days: 90,
  asOf: Date.now(),
  checks,
  observations: await saveAndLoadHistory(scope, observations),
  submissions: await readSubmissions(scope),
};
const assessment = assessSoc2(input);
const source = soc2EvidenceSource(assessment); // for collectEvidence()
const { json, sha256 } = exportSoc2(input);
```

### Host responsibilities

- Run collection on a reliable schedule and store history by system, environment,
  check ID and UTC day. Keep the check ID stable until the test changes. Keep
  old definitions available for historical assessments. Use read-only collectors,
  honor the abort signal and set provider timeouts. A failed, invalid, timed-out
  or empty source is unavailable. No raw exception text enters the report.
- Authenticate and authorize operators. Derive IDs from trusted sessions. Use
  opaque IDs for people and evidence stored in a restricted repository.
  Keep secrets, signed URLs and document contents out of references. Control
  titles and guidance are trusted configuration. Keep even metadata private.
- A submission records the inclusive first and last UTC dates covered by the
  artifact, expressed as midnight epoch milliseconds. Record submission and
  review instants in epoch milliseconds. Use `validateSubmission` before storage
  and `reviewSubmission` under a transaction with a single immutable decision
  per submission. Require independent actors, compare evidence digests with
  the original files and document decisions. Rejections need an opaque reason
  code. Correct a rejected submission with a new record. Keep both in history.
- The review window includes the current UTC day. An accepted record contributes
  only the days it covers. Pending records require review. A missing day or
  source cannot produce full coverage. Historical exceptions and unavailability
  persist for the window even after a successful retry. Documented means the
  defined evidence requirements have coverage. It does not establish operating
  effectiveness. Security is always included. Owners are suggested functions.
- Pass `{start: assessment.start, end: assessment.asOf}` to the parent evidence
  collector and inspect its errors. Archive both original records and the exact
  JSON bytes under a retention policy. Store the SHA-256 digest independently or
  sign it. `verifySoc2Digest(json, trustedDigest)` compares bytes, without
  validating authorship, authenticity of a source, or truth of a submission.

## License

BSL-1.1 with named carveout against hosted compliance / GRC SaaS
(Vanta, Drata, Secureframe, OneTrust, TrustCloud, Sprinto,
Tugboat Logic). See `LICENSE`. Change date: **2030-05-31** →
Apache 2.0.

### Release evidence pilot

Run `bun run build` and then `node examples/release-evidence.mjs` from this checkout. The example uses the built server entry point with synthetic records and a simulated GitHub transport. Compare a current approval, a changed revision and an inaccessible source.

- `githubReviewSource(repository, request)` reads one repository's merged pull requests and review pages using GitHub REST. Supply a server-side GET transport that respects abort signals and redirect rejection. Use a repository-scoped read-only credential, keep it out of URLs and never log response bodies. No provider credentials are needed for the demo.
- `traceRelease(input, source, asOf)` compares an observed deployment with a trusted receipt result and checks prior approvals for each supplied PR. Pass epoch milliseconds, stable numeric GitHub account IDs and full commit and binary hashes. The host must resolve every contributor, distinguish automation accounts, establish authorized humans and supply the policy version applicable at release. Use a null policy where no review policy applies.
- The host must independently establish the complete change inventory for the exact release tip. Set `rangeComplete` to false for any unexplained commit, direct change in a mixed release, uncertain merge mapping or missing page of the inventory. Do not infer a complete inventory from one PR. For a standalone direct push, supply an empty change list. Disabled and pre-activation policies do not fetch reviews.
- The host verifies the signed build or CI provenance, including signing trust, source, environment, configuration, toolchain, diagnostics and executable digest. Never take the verification field from a browser or untrusted receipt. A matching digest does not prove that traffic switched to that binary. Collect activation and health evidence independently.
- The exported record separates artifact comparison from prior approval. The adapter sees the current GitHub review state, including dismissals. It cannot reconstruct past permissions or historical state on its own. Archive dated snapshots and preserve all exceptions. An unavailable source, ambiguous ordering or stale approval cannot supply a positive result. Use the separate digest with `verifySoc2Digest` and store it independently.

Use `githubDeploymentSource(repository, request)` with two deployment IDs, the independently observed running SHA, the branch, environment, workflow path and exact step names. It follows each successful deployment status to its specific job and run attempt. For forward ranges it compares commits and lists candidate PRs. Supply read access to deployments, actions, repository contents and pull requests. The collector returns an unavailable result on inconsistent metadata, interrupted pagination or ranges above 200 commits. Use adjacent deployment pairs for manageable ranges. A non-forward change or repeated revision is reported separately.

The host must establish that the two deployments are consecutive and account for manual releases. PR associations are candidates only. A skipped compile step cannot establish signature verification. The collector neither verifies signatures nor enforces deployment policy. See the [offline example](https://github.com/absolutejs/compliance/blob/main/examples/release-evidence.mjs) for a complete fixture.

### Evidence archives, monitoring and exceptions

The server-only `@absolutejs/compliance/soc2` entry point includes a provider-neutral archive contract. See [the executable fixtures](https://github.com/absolutejs/compliance/blob/main/tests/vault.test.ts) for signing, recovery and lifecycle examples.

1. Establish the organization, system and environment from trusted server configuration. Check current role, MFA and access on **every** call. Scope every storage query and checkpoint to those three fields. A valid signature does not authorize a read.
2. Supply an `EvidenceStorage` adapter with a consistent snapshot and atomic compare-and-append. Compare both sequence and digest, including the initial empty state. Commit the event and corresponding put or removal together. Reject overwrites, duplicate IDs and concurrent losers. Re-read after a conflict. Require storage access controls, independent backups and tested recovery before using real data.
3. Call `appendEvidence` with an opaque record ID, exact bytes, original cutoff and approved retention policy. Use trusted time and identities. Sign with a host-managed Ed25519 callback. Store the returned checkpoint separately from the untrusted archive. Resolve a crash between commit and checkpoint publication by reconciling against the independent record of writes. Never substitute the provider's most recent head.
4. Use `verifyEvidenceArchive` to check the complete chain and all retained files. Use `restoreEvidence` to retrieve a verified copy with its original cutoff. Preserve old public keys with bounded signing intervals after rotation. Explicit revocation invalidates affected history. Maintain a protected trust store. A compromised active signer can backdate a claim, so retain independent timestamps and checkpoints.
5. Retention starts at capture. Disposal is disabled unless explicitly permitted when captured. Require a separate authorized approver, expiry and no active hold. Release a hold only with a second actor. Derive both actors and the reason reference from a verified approval workflow, never client input. Preserve signed tombstones. Coordinate downstream copies and applicable holds outside this interface.

The archive verifies a complete in-memory snapshot on each operation. Bound the size and number of records per archive, keep signed checkpoints for each partition and benchmark before production use. Confidentiality, key custody, retention enforcement on physical storage and deletion from backups remain host responsibilities.

`reconcileCollections` compares independently scheduled event, periodic or continuous windows with scoped source receipts. Supply a trusted source watermark and independently established counts. An explicit complete zero population differs from a missed interval. Preserve history when a retry succeeds. Counts alone cannot establish identity-level completeness. Use `reconcilePopulation` when both rosters are available.

`assessException` replays an ordered per-case history as of a cutoff. Record the original finding, owner, risk, deadline and restricted evidence references. Acceptance expires at its deadline. Owner correction requires a separate successful retest and independent closure. Store the original events append-only and derive actor IDs, roles and timestamps server-side.

### Reviewing evidence populations

Import `reviewSource` and `SourceEvidence` from `@absolutejs/compliance/soc2`. Pass the trusted organization, system and environment separately from one bounded snapshot. Use opaque identifiers and unique original receipt references. Archive the exact input, effective policy, adapter version and result together with an independent checkpoint. Never pass names, messages, recordings, keys or arbitrary user input. The host must validate payloads, authorization, timestamps, source authenticity, roster completeness and pagination. Set `complete: false` on any collection gap. Only a verified complete empty population yields `verified-empty`. Unexpected identifiers are reported separately from exceptions against the expected denominator. Use the returned status, not just the exception count.

| Snapshot | Independent expectation and read permissions | Failure drill and limits |
| --- | --- | --- |
| access | Approved grant per principal and permission, authoritative workforce and service roster, read-only grant inventory per system. Supply eligible reviewers only as reviewers. Use epoch milliseconds for the calendar quarter and rerun on departures with removal deadlines. | Remove a principal or add a grant. Uncollected systems and indirect privileges require separate coverage. |
| recovery | Scheduled job, trusted SHA-256, maximum recovery time and maximum data loss in ms. Read backup job metadata and isolated restore receipts. | Omit the restore or change a byte. Loss uses restore start as the simulated outage and snapshot time as the data watermark. A digest does not exercise application behavior. |
| incident | Expected alert IDs and escalation rule. Read stage receipts with actual delivery outcomes. | Drop delivery or retry a failed delivery. Preserve failures even after recovery. No message content or timing SLA is inferred. |
| processing | Expected business operations and integer amounts in one unit per snapshot. Read finalized receipts. Corrections reference the prior effect and replace its full amount. | Omit or duplicate a result. The host defines charge eligibility and attribution. A failed attempt must have zero effect. |
| privacy | Consent version, deletion deadline and required destinations per request. Read local and processor confirmations. | Omit a destination. Receipts alone cannot prove physical destruction. Include requests due for review only. |
| governance | One obligation per vendor or workforce member and requirement, with expected version. Read current attestations and restricted acceptance references. | Remove training or expire a vendor acceptance. Risk acceptance stays visible and never changes the original expiry. |

The synthetic examples in `tests/sources.test.ts` exercise each failure. The evaluator opens no network connections, grants no permissions and performs no remediation.

### Restricted reviewer samples

Use `freezeSample` with trusted scoped assessment input and a selected control, number of days ending at the assessment cutoff, open and overdue finding counts and an explicit list of accepted artifact SHA-256 values. Only approved records fully inside the selected window are eligible. Inspect the exact JSON before disclosure. Small counts and known hashes can still reveal information.

Store the exact returned bytes in a private, append-only host history. Bind the configured recipient to the freeze event. Use `reviewHistory` on a complete sequence on every operation. Supply current server time and record an independently authorized approval of the exact digest before sharing. Each amendment references the previous digest and requires a new approval. Expiration is exclusive, no more than seven days after freezing. Revocation ends the thread. Structured requests and responses carry no free text.

The host must authenticate and authorize every actor, serialize transitions, reject stale writes, protect the original log and prevent direct file access. Reviewers must never receive the raw event stream or the internal replay state. Serve only the current active sample after recording its authorized access. Use `verifySample` with an independently retained digest for older downloads. Digests are integrity checks, not signatures. Revocation cannot recall downloaded copies.

## Health

`@absolutejs/compliance` has no health checks of its own. Policy decisions
(classification, residency, retention, subject requests, erasure) are computed
in memory. Evidence collection fails closed and says so in the report: a source
that can't be read is `source-unavailable`, and counts that can't be read are
left out rather than guessed; raw error text is dropped because it may hold
sensitive data. The evidence report is the health signal for evidence
collection.

### Dispatch 0.11

Keep createMessagingConsentDispatchPolicy in the policies list and configure Dispatch protection separately. Require consent for each transport, including fallback routes, and check live permission per attempt. Stop old senders and quarantine legacy keys before enabling new grants. Use synthetic mode only for offline fixtures.

### Notification history and 0.14 cutover

Stop all producers and consumers. Inventory legacy keys, preserve denials and
destination blocks, quarantine old queued work and start a new Dispatch cutover.
Install NOTIFICATION_SCHEMA_SQL. Pass a READ COMMITTED transaction runner to
postgresNotificationStore. Custom stores must serialize all operations per
tenant, roll back on failure and keep replay records indefinitely.

Use createNotificationPreferences with trusted host callbacks. During offline
adopt, verify ownership, evidence, timestamp and reviewer independently. Hold
unverifiable grants in quarantine. An unverifiable denial stops cutover.
Keep the original evidence in protected host storage. Use opaque approval
references. Resolve each target to its current owner, canonical destination
and current permission revision. Check the exact operation, purpose, evidence
and message fingerprint in resolve. Allow essentialApproved only under
separately verified rules. Prepare before enqueue and pass the service as
Dispatch protection.preferences. Any change requires a fresh operation.

In recordStop verify the authenticated event, use its stable source-scoped ID
and original timestamp, and await record with kind block before returning true.
Use canonical E.164 for SMS, MMS and RCS. Block permanent bounces likewise.
START alone never clears a block. Independently verify a later clear referencing
each original block ID. A new grant cannot clear a block.

Call quarantineQueued(tenant, operation, review) for every identifiable old
operation. This fence survives later approval attempts. For unauthenticated or
incomplete records keep the original queue offline. Use stable first-observed
times for provider events without a trustworthy source timestamp. Scope event
IDs to provider, account and stream. Never use a phone number as evidence text.
