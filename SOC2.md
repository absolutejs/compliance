# SOC 2 readiness with AbsoluteJS

Build an evidence register on the server. Start with one population you can count independently, preserve the original, and share only a reviewed sample. The package evaluates inputs supplied by a host. It does not issue an opinion or certify the service running it.

## First verified sample

Use a clean directory. The example requires no account, database or credentials. After installation it runs offline.

```sh
mkdir readiness-pilot
cd readiness-pilot
npm init -y
npm install --save-exact --ignore-scripts @absolutejs/compliance@0.12.1
node node_modules/@absolutejs/compliance/examples/starter.mjs
node node_modules/@absolutejs/compliance/examples/benchmark.mjs
```

Bun users can run the same files with `bun --no-env-file`. Copy both files into the same project directory to edit them. They import the public server entry point `@absolutejs/compliance/soc2`. Keep the installed versions pinned and the lockfile in source control.

The starter records one daily observation covering ten synthetic records, including one exception. It reviews a synthetic artifact, freezes a one-day PI1.3 sample, replays approval and download, and checks the exact bytes, expiry and five scope or recipient substitutions. Expect `verified: true`, one open finding and SHA-256 `64b93b7653f9b0abb381bc62a2704c3a74abd3b18e5af33b2c75055208622c72`. A changed byte must fail. The fixture intentionally uses fixed timestamps, identities and a dummy artifact digest.

To adapt the starter, replace the check with two independently sourced lists of opaque identifiers. For example, compare the scheduled jobs with successful receipts for the same interval. Preserve the expected list even when collection fails. Supply actual submission times, verified identities, real artifact digests, eligible hashes and scoped findings. Persist original bytes and events before sharing. Never serve a fixture or an internal report as customer evidence.

## Server API reference

Use the installed declarations under `dist/soc2*.d.ts` for the complete field types. Import only the public subpath. Times are Unix milliseconds. Use UTC day starts for coverage dates, and retain each source's actual observation time. Errors from invalid inputs must block publication. Do not convert them to a successful empty population.

| Export                                                    | Inputs and result                                                                                                                                                                                                        |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `categories`, `criteria`, `catalogVersion`, `isCriterion` | Original readiness prompts grouped by area, their version and an identifier guard. Preserve the version with frozen reports.                                                                                             |
| `dayMs`, `dayStart`                                       | Day length and UTC boundary for a timestamp.                                                                                                                                                                             |
| `populationCriteria`, `populationCollector`               | Map a supported population kind, check descriptor and asynchronous roster reader to a daily collector.                                                                                                                   |
| `reconcilePopulation`                                     | Compare expected and completed identifiers. Reject duplicate or unexpected IDs. Return population and exceptions.                                                                                                        |
| `collectDaily`                                            | Supply scope, collectors and optional clock and timeout. Each collector receives an abort signal. Failure, timeout and zero population remain unavailable. Enforce cancellation in the adapter too.                      |
| `validateSubmission`, `reviewSubmission`                  | Validate submission, scope and time. Add one independent review to a submission. Rejections need a reason reference.                                                                                                     |
| `assessSoc2`                                              | Supply AssessmentInput with days, cutoff, selected categories including Security, checks, observations and submissions. Returns coverage, states and daily gaps.                                                         |
| `soc2EvidenceSource`                                      | Wrap an assessment for the main package's evidence collector, with matching period.                                                                                                                                      |
| `exportSoc2`, `verifySoc2Digest`                          | Produce internal JSON with SHA-256 and check exact text against a trusted digest. Internal reports contain references and actor IDs.                                                                                     |
| `reviewSource`, `incidentStages`                          | Evaluate a trusted SourceEvidence snapshot against an independent EvidenceScope. Inspect status, expected count, unexpected rows and per-sample issues. The incident sequence names the required stages.                 |
| `reconcileCollections`                                    | Compare source windows and receipts as of a cutoff. Separate missed, late, behind, failed, unconfigured, verified-empty and mismatched collections.                                                                      |
| `traceRelease`                                            | Supply ReleaseInput, review source and cutoff. Returns a record, JSON and digest. Check authorization and artifact status separately.                                                                                    |
| `githubReviewSource`, `githubDeploymentSource`            | Build read-only adapters from repository and host-injected transport. Resolve a PR snapshot or the exact deployment workflow attempt. Keep tokens in the transport.                                                      |
| `appendEvidence`                                          | Pass EvidenceStorage, independent ArchiveTrust and a trusted write with signing callback. Atomically commit the event and file mutation and retain the returned head independently.                                      |
| `verifyEvidenceArchive`, `restoreEvidence`                | Replay a bounded snapshot under independent trust. Restore a retained record by ID to exact bytes, cutoff and digest.                                                                                                    |
| `assessException`                                         | Replay scoped events as of a cutoff. Returns owner, risk, deadline, overdue flag, acceptance and correction state.                                                                                                       |
| `freezeSample`, `verifySample`                            | Project one control using server-resolved findings and selected hashes from accepted records fully within the period. Verify exact JSON against an independent SHA-256.                                                  |
| `reviewHistory`                                           | Replay ordered ReviewerEvent records with trusted ReviewerScope and current time. Check active status and append a matching authorized access event before serving the current file. Never expose the full replay state. |

## Integration matrix

| Capability             | Exercised path                                                                                              | Host responsibility and remaining proof                                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Daily register         | Database-backed app pilot with synthetic accounts                                                           | Scope all queries and store original observations. Run an independent monitor for stopped collectors.                                 |
| Publication integrity  | Separate documentation app renders its own views and compares the search index to the selected Git revision | Preserve a complete roster. This establishes local content correspondence only.                                                       |
| Release review         | Offline PR fixtures and injected GitHub readers                                                             | Establish complete deployment inventory, author mapping, effective policy, artifact verification and traffic handoff independently.   |
| Access and workforce   | Synthetic quarterly grants, departures, onboarding and training                                             | Obtain an authorized roster and each system's complete grant inventory.                                                               |
| Recovery and incidents | Isolated SQLite restore and synthetic dispatch receipts                                                     | Test actual provider restores, business objectives and alert delivery.                                                                |
| Processing and privacy | Local settlement checks, erasure steps and simulated downstream receipts                                    | Reconcile independent billing totals, consent history and processor confirmations.                                                    |
| Vendors                | Synthetic obligations, expirations and accepted risk                                                        | Maintain a complete vendor roster and restricted source references.                                                                   |
| Archive and review     | Local signed history with key rotation, separate reviewer and revocation fixtures                           | Provision protected storage, independent checkpoints, retention, verified sessions and recipient-specific grants before external use. |

Only the two application pilots exercised application-specific paths. The reusable fixtures do not install live connectors. The service owner controls access, data location, retention and implementation choices.

## Threat model

Treat provider responses, client fields, attachments, links and stored records as untrusted. Protect the boundary between a tenant, the collection worker, the evidence store and the reviewer. Restrict the worker to source metadata. Require independent authenticated principals for decisions.

| Failure                              | Required control                                                                                                                                                                  | Negative check                                                                |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Wrong tenant or environment          | Resolve scope from the authenticated host. Partition all jobs, queries and caches. AssessmentInput has system and environment only, so enforce organization before assembling it. | Substitute each scope field and recipient.                                    |
| Lost source or incomplete pagination | Reconcile against an independently maintained schedule and denominator. Monitor the monitor from another process.                                                                 | Stop one collector entirely and retain the missed interval.                   |
| False approval                       | Resolve authors, authorized humans, effective time and exact revision.                                                                                                            | Try self-review, stale approvals and reviews after merge.                     |
| Replaced archive or rollback         | Restrict signing, pin public keys, retain trusted heads separately, encrypt data and enforce retention at storage.                                                                | Change one byte, truncate a copy and replay an event.                         |
| Overbroad disclosure                 | Keep logs metadata-only. Review small counts and known hashes. Use a dedicated account, current MFA, no impersonation, no-store responses and bounded grants.                     | Check canary values, a second sample, revoked access and the expiry boundary. |
| Conflicting decisions                | Serialize updates and access against the same sequence. Reject stale versions.                                                                                                    | Race access against revocation and recheck before sending bytes.              |

Hashes alone provide no authenticity. A hostile source can report false data, a compromised signer can sign it, and the package cannot recall downloaded copies. Resolve these risks with independent controls. Never use a dashboard percentage as a prediction of an examination result.

## Upgrade and rollback

The full walkthrough targets 0.12.0 and 0.12.1. Version 0.12.1 bundles this documentation, starter and benchmark. There is no host database migration in this package update. A host application can have its own migrations. Test those separately in isolation.

1. Record the current version, lockfile, runtime and existing sample digests. Retain old public keys and independent archive heads.
2. Install the exact candidate in a clean consumer. Run the walkthrough under each supported runtime. Replay historical fixtures and compare exact sample digests before enabling any new grant.
3. Verify scope denials, independent approval and expiry. A fresh acceptance of an old file must never rewrite the original decision. Reissue a changed sample as a new version.
4. If checks fail, disable new sharing, preserve the complete event history and restore the previously tested dependency and lockfile. Keep review disabled if the older reader cannot interpret newer history. Never roll the evidence ledger back to match an older reader.

Earlier versions lack parts of this walkthrough. The 0.9 line includes release tracing, 0.10 adds the archive and reconciliation, 0.11 adds source populations and 0.12 adds restricted samples. For 0.12.0, copy the two examples from 0.12.1 into a clean consumer pinned to 0.12.0.

## Reproducing the benchmark

Run the benchmark twice on an idle host. Record the exact package, runtime, fixture, machine, lockfile and sample digest. The harness runs ten synthetic release cases, an independent schedule with a stopped collector, and two rounds of 100 complete in-memory samples. It exits unsuccessfully on unexpected decisions, disclosure, access errors or a digest change. Expect one prior approval, zero false approvals and a missing interval between a collected and scheduled interval. The fixture supplies no executable digest, so even the approved revision lacks artifact proof.

The median covers collection through verification and negative checks. It excludes installation, storage, network, human review and deployment. For the separate onboarding gate, have an unfamiliar engineer start in a clean directory and stop at the first verified sample. Record elapsed time, assistance and errors. The proposed target is 30 minutes. For preparation time, use the same sample set in two matched manual and assisted runs. Include corrections and approval time, then compare the medians. Do not claim a 50% savings without that baseline.

## Separate hosted-service planning record

Keep a restricted copy for each service. The package release does not cover any hosting operation. Start every row as unconfirmed. Record the decision date, named approver and evidence reference for each row.

| Owner               | Decision to record                                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Management          | Legal entity, accountable executive, service name, customers, commitments and explicit exclusions                      |
| Engineering         | Production boundaries, applications, infrastructure, personnel, data classes, data flows and customer responsibilities |
| Security            | Selected criteria, controls, owners, review frequency, evidence locations and remediation deadlines                    |
| Supplier management | Subservice providers, responsibilities, access, assurance reports and unresolved dependencies                          |
| Privacy             | Consent, retention, deletion, geography and incident notification commitments                                          |
| Examination sponsor | Independent firm's agreed scope, period or point in time, deliverables and open requests                               |

Keep supplier evidence, incidents, release decisions, reviews and archive trust roots separate for each organization. Never combine pilot records into a hosted-service operating history.

## Signed readiness review in 0.13

Call `reviewSoc2Evidence` on the server with the original assessment input, an archive snapshot, a record ID, the host's trusted scope, keys and independent checkpoint in `trust`, the current time in `now` and a positive `maxAgeMs`. Capture the exact bytes of `exportSoc2(input).json` at cutoff `input.asOf`. A different report, incorrect scope, invalid archive or future cutoff throws. Treat exceptions as blocked. The result contains only control counts, age and a state of `documented`, `gaps` or `stale`. Verify collection coverage separately using `reconcileCollections` and your independently scheduled windows. Only the host can confirm that every required source and control was included.

## Keeping a register

`@absolutejs/compliance/register` keeps the daily checks, evidence and exceptions an application needs over months. `@absolutejs/compliance/register/postgres` stores them through the application's Drizzle connection. The application supplies its scope, its checks and its sign-in rule.

```ts
import { createSoc2Register } from "@absolutejs/compliance/register";
import { createPostgresSoc2RegisterStore } from "@absolutejs/compliance/register/postgres";

const register = createSoc2Register({
  checks,
  scope: {
    environment: "production",
    organization: "acme",
    system: "platform",
  },
  store: createPostgresSoc2RegisterStore(db),
});

await register.collect(); // today's checks, once per UTC day
const { exceptions, report } = await register.read();
```

Export the five `soc2*` tables from the application's Drizzle schema so its own migrations create them.

- The first result of a day stands. A failed check cannot be replaced, and a missed day is never filled in.
- `submit` and `review` refuse a review by the person who submitted. The database refuses it too.
- Methods that change something return `false` when the change is refused.
- `actor` is trusted. Authenticate the person, require a second factor and refuse impersonation before calling, and log each call.
- Whoever can write to the database can still change history. Send exports, or their digests, somewhere that person cannot reach.
