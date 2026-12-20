# AbsoluteJS continuous compliance roadmap

Proposed product plan • December 16, 2026 • First application: private pilot

The [published offline starter](https://unpkg.com/@absolutejs/compliance@0.12.1/examples/starter.mjs) and [server guide](SOC2.md) demonstrate the released features. The checklist below records the original plan. It does not certify any service or describe a completed examination.

## What a customer should be able to do

An engineering lead should be able to install the server module, connect a read-only source and answer three questions without assembling screenshots. What changed in production? Who authorized the exact revision that shipped? Which records are missing or disputed?

The first public demo should show two releases. Open one to verify its history. Open the second to see why an approval on an earlier revision does not count. Disconnect the source and show when collection stopped. Export the same selection and verify it offline. A customer should be able to run this demo locally without a hosted AbsoluteJS account.

The product helps customers operate controls and prepare for independent examination. Only describe capabilities demonstrated in a released version. A report on one hosted system never transfers to the framework or its users.

## Starting point

Published in `@absolutejs/compliance@0.8.0`, the optional [SOC 2 module](README.md#soc-2-evidence-review) has 61 prompts across five categories, daily observations, population reconciliation, independent review validation and a checksummed JSON index. The [catalog](src/soc2Catalog.ts) is a starting point for scoping. A prompt can need several controls and one control can support several criteria.

The first host has a local dashboard, seven operational checks and two-person evidence review. Its optional post-deployment review is separate from authorization before deployment. Production operation and independent examination remain to be demonstrated.

## Product boundaries

| Component | Responsibility |
| --- | --- |
| Compliance core | Versioned evidence schema, control mappings, scope, review rules, exception history, coverage and deterministic exports. Keep the core usable offline. |
| Optional integrations | Read-only collection from GitHub and other providers. Translate each source into common records. Keep credentials and SDK dependencies outside the core. |
| AbsoluteJS packages | Evaluate audit and its Postgres and S3 adapters for history and archiving, attest for artifact provenance, Auth for identity, Errors and Beacon for operational signals, and Incidents for delivery retries. Verify each integration before advertising it. |
| Application | Own identity mapping, authorization, scope, change policy, evidence location, business checks, retention and remediation. Keep customer-specific queries out of the package. |
| Reusable admin UI | Provide accessible views over the same typed contract after a second application proves it portable. Keep authorization on the server. |
| Organization | Own risk decisions, people, procedures, original records, management assertions and engagement with an independent CPA. |

## Milestones and decision gates

Sequence by dependency. The dates in the pilot plan are checkpoints, not release commitments. Owners below are roles to assign.

### 1. Trace one production release end to end

**Lead** — Compliance and release engineering. **Pilot** — a private pilot, then a minimal independent application.

- [ ] Define an evidence record with schema and collector versions, organization, system, environment, stable source ID, event and acquisition times, actor identity source, period, outcome, restricted evidence reference and optional digest. Round-trip existing 0.8.0 exports.
- [ ] Create a read-only GitHub integration for a repository allowlist. Inventory production runs, PRs, reviewed revisions, approvals, dismissals and check results. Record API permissions, pagination and collection failures. Start with polling. Add webhooks only with replay protection and reconciliation.
- [ ] Join the deployed revision, release range, CI run, verified build receipt, artifact digest and observed activation. Preserve provenance for local signed builds and CI fallback separately. A command receipt alone cannot establish which bytes ran.
- [ ] Compare all observed deployments with CI and manual release records in both directions. Show rollbacks, direct pushes, failed activations and unexplained gaps. One release may contain multiple PRs. Verify each applicable change, including the reviewed source behind a squash or merge. Flag ambiguous mappings.
- [ ] Evaluate the version of the customer's policy effective at release time. Distinguish independent prior approval, permitted exception, review after deployment, missing evidence and unavailable source. Never count a bot, self-review, stale approval or later review as independent prior authorization.
- [ ] Deliver the local demo, fixture dataset, setup guide, redacted export and offline verification command. Prove read-only operation with no credential in logs, browser responses or exported evidence.

**Exit test** — Seed a clean release and one each with a dismissed approval, changed revision, missing receipt, invalid signature, manual deployment, rollback, duplicate event and interrupted pagination. Every expected gap is visible, duplicate events count once, and an interrupted collection cannot turn green. A second app passes the same suite without importing the pilot's database or UI.

### 2. Make the evidence safe to rely on

**Lead** — Platform security. Begin the threat model with milestone 1. Complete this gate before exposing customer evidence externally.

- [ ] Isolate every record, job, cache, query and export by organization, system and environment. Require verified sessions, least privilege, independent decisions and revocation. Log evidence reads, decisions and exports with minimal metadata.
- [ ] Record expected sources, counts, watermarks, missed intervals and late arrivals. Separate a verified empty population from a failed query and an unconfigured source. Support event-based, periodic and continuous controls so quarterly work never needs invented daily records.
- [ ] Preserve immutable originals under an approved retention and deletion policy. Sign versioned manifests with independently managed keys. Exercise rotation, verification after rotation, legal holds, restoration and authorized disposal. Validate storage guarantees per provider.
- [ ] Track exceptions with owner, due date, risk, corrective action, retest and independent closure. Retain original failures and dated explanations. Make time-limited exceptions expire automatically.

**Exit test** — Deny cross-tenant reads, stale sessions and self-approval. Detect a changed file, removed record and replayed event. Restore an archived sample, verify its signature offline and reproduce the report as of the original cutoff.

### 3. Expand the evidence sources

**Lead** — Integration maintainers with each pilot control owner. After milestone 1, build in the order below. Each integration ships with synthetic fixtures, permissions, known blind spots and a failure drill.

| Order | Workflow | Proof required |
| --- | --- | --- |
| 1 | Access and identity | Compare a trusted roster with app, GitHub, infrastructure and service access. Prove an unlisted grant, orphaned account and overdue removal are detected. Run a quarterly review and event-driven departure checks. |
| 2 | Backups and recovery | Collect expected backups and successful jobs separately. Restore into isolation, verify data integrity and measure elapsed recovery time and data loss against customer objectives. |
| 3 | Incidents and monitoring | Follow a synthetic alert through acknowledgment, escalation, containment, recovery and corrective action. Preserve gaps in delivery. Avoid raw session recordings and customer content. |
| 4 | Processing integrity | Reconcile an expected business population with actual results, including omissions, duplicates, retries and corrections. Use a host adapter for billing semantics. |
| 5 | Privacy and confidentiality | Track consent versions, retention, deletion and downstream confirmations. Demonstrate that an incomplete deletion stays visible. |
| 6 | Vendors and workforce | Track critical vendors, evidence expiry, risk acceptance, onboarding, training and policy acknowledgment against complete rosters. Support restricted references for manual records. |

**Exit test** — For every claimed integration, a reviewer can trace a sample to an original, identify the population denominator, reproduce the result and explain what the signal cannot establish.

### 4. Give reviewers controlled access

**Lead** — Admin experience and security. Depends on milestone 2.

- [ ] Let an owner freeze a period, select a sample, inspect included fields and approve a redacted evidence package. Record scope, exclusions, unresolved findings and export history.
- [ ] Provide a read-only, time-limited reviewer workspace restricted to an explicitly shared sample. Deny access to unrelated controls, live operational systems and private originals by default. Test expiry and immediate revocation.
- [ ] Support reviewer requests, responses and amended packages with a complete version history. Preserve integrity checks for previous downloads.

**Exit test** — An independent pilot reviewer completes a sample request without production access. Their expired link and any attempt to open a different sample fail.

### 5. Validate the product and the service separately

**Product lead** — Publish a starter, API reference, integration matrix, upgrade guide, threat model and reproducible benchmark. Run the second pilot on a separate AbsoluteJS service. Test supported package versions with real registry installs. Release only integrations that pass their gates.

**Service owner** — If pursuing a report for a hosted AbsoluteJS service, define that service's boundary, commitments, suppliers and management ownership. Agree scope and examination timing with a CPA firm. Maintain a separate set of operating records from the first customer. Do not promise an opinion or examination date based on a dashboard window.

## Pilot scorecard

Proposed targets, to be measured against the first manual baseline.

| Measure | Gate |
| --- | --- |
| Time from clean starter to first verified sample | At most 30 minutes for an engineer unfamiliar with the module |
| Release reconciliation | Every seeded release accounted for or explicitly flagged, zero false approvals |
| Detection of a missed scheduled collection | Visible by the next scheduled check, including when the collector itself stops |
| Evidence preparation | Cut median preparation time by half for the same sample set across two pilot runs |
| Data protection | Zero cross-scope disclosures or seeded secrets in integration tests |
| Portability | Two independently configured apps use published packages without private imports |

Track actual exceptions, unknowns, overdue work and collection freshness separately. Never present a single percentage as the probability of passing an examination.

## Design references

Use the [AICPA Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) and [guidance on software tools](https://www.aicpa-cima.com/resources/article/faqs-effect-of-the-use-of-software-tools-on-soc-2-r-examinations) when reviewing product claims. Maintain original prompts and document the criteria version. Consult the examiner on the selected controls and evidence.
