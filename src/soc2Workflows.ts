import type { EvidenceScope } from "./soc2Vault";

type Ref = { id: string; ref: string };
type Sample = Ref & { at: number };
type Population<E, O> = {
  expected: readonly (E & Ref)[];
  observed: readonly (O & Sample)[];
};
export const incidentStages = [
  "alert",
  "delivery",
  "acknowledgment",
  "escalation",
  "containment",
  "recovery",
  "correction",
] as const;
export type SourceEvidence = EvidenceScope & {
  asOf: number;
  sourceRef: string;
  rosterRef: string;
  complete: boolean;
} & (
    | ({
        kind: "access";
        reviewStart: number;
        reviewDue: number;
        people: readonly { id: string; removalDue?: number }[];
      } & Population<
        { subject: string; permission: string },
        {
          subject: string;
          permission: string;
          reviewer?: string;
          reviewedAt?: number;
        }
      >)
    | ({ kind: "recovery" } & Population<
        { due: number; rtoMs: number; rpoMs: number; digest: string },
        {
          successful: boolean;
          restore?: {
            snapshotAt: number;
            started: number;
            finished: number;
            isolated: boolean;
            restoredDigest: string;
          };
        }
      >)
    | ({ kind: "incident" } & Population<
        { escalate: boolean },
        { stage: (typeof incidentStages)[number]; successful: boolean }
      >)
    | ({ kind: "processing" } & Population<
        { amount: number },
        {
          status: "failed" | "applied" | "corrected";
          amount: number;
          replaces?: string;
        }
      >)
    | ({ kind: "privacy" } & Population<
        {
          consentVersion: string;
          deleteBy: number;
          destinations: readonly string[];
        },
        { stage: "consent" | "deleted" | "confirmed"; value: string }
      >)
    | ({ kind: "governance" } & Population<
        {
          requirement: "vendor" | "training" | "onboarding" | "policy";
          version: string;
        },
        {
          version: string;
          expires: number;
          acceptance?: { by: string; until: number; ref: string };
        }
      >)
  );
const valid = (condition: unknown) => {
  if (!condition) throw Error("Invalid source evidence");
};
const token = (value: string) =>
  typeof value === "string" && /^[a-z0-9][a-z0-9_.:-]{0,159}$/i.test(value);
const number = (value: number) => Number.isSafeInteger(value) && value >= 0;
const digest = (value: string) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

/** One bounded, trusted host snapshot per source. References are opaque identifiers.
 * Never infer completeness from an empty result. Validate external payloads in the adapter. */
export function reviewSource(scope: EvidenceScope, input: SourceEvidence) {
  const { asOf, expected, observed, sourceRef, rosterRef, kind } = input;
  valid(
    number(asOf) &&
      [sourceRef, rosterRef].every(token) &&
      typeof input.complete === "boolean",
  );
  for (const key of ["system", "organization", "environment"] as const)
    valid(token(scope[key]) && scope[key] === input[key]);
  const plans = new Map(expected.map((row) => [row.id, row] as const));
  valid(
    plans.size === expected.length &&
      expected.every((row) => token(row.id) && token(row.ref)),
  );
  const refs = new Set<string>();
  type Row = (typeof observed)[number];
  const groups = new Map<string, Row[]>();
  for (const row of observed) {
    valid(
      token(row.id) &&
        token(row.ref) &&
        !refs.has(row.ref) &&
        number(row.at) &&
        row.at <= asOf,
    );
    refs.add(row.ref);
    const list = groups.get(row.id) ?? [];
    list.push(row);
    groups.set(row.id, list);
  }
  const people = new Map<string, number | undefined>();
  if (input.kind === "access") {
    valid(
      number(input.reviewStart) &&
        number(input.reviewDue) &&
        input.reviewDue >= input.reviewStart,
    );
    for (const person of input.people) {
      valid(
        token(person.id) &&
          !people.has(person.id) &&
          (person.removalDue === undefined || number(person.removalDue)),
      );
      people.set(person.id, person.removalDue);
    }
  }
  const samples = Array.from(new Set([...plans.keys(), ...groups.keys()]))
    .sort()
    .map((id) => {
      const plan = plans.get(id);
      const rows = (groups.get(id) ?? []).sort(
        (a, b) => a.at - b.at || (a.ref < b.ref ? -1 : 1),
      );
      const issues = new Set<string>();
      const note = (issue: string) => issues.add(issue);
      const metrics: {
        elapsedMs?: number;
        lossMs?: number;
        attempts?: number;
        acceptedUntil?: number;
      } = {};
      if (!plan) note("unexpected");
      if (rows.length === 0) note("missing");
      // The discriminant binds both arrays to the same adapter.
      switch (input.kind) {
        case "access": {
          const grant = plan as (typeof input.expected)[number] | undefined;
          if (grant) valid(token(grant.subject) && token(grant.permission));
          if (rows.length > 1) note("duplicate");
          for (const row of rows as typeof input.observed) {
            valid(token(row.subject) && token(row.permission));
            if (!people.has(row.subject)) note("orphan");
            const due = people.get(row.subject);
            if (due !== undefined)
              note(due <= asOf ? "removal-overdue" : "removal-pending");
            if (
              !grant ||
              grant.subject !== row.subject ||
              grant.permission !== row.permission
            )
              note("unlisted-grant");
            if (row.reviewer !== undefined) valid(token(row.reviewer));
            if (row.reviewedAt !== undefined)
              valid(number(row.reviewedAt) && row.reviewedAt <= asOf);
            if (
              !row.reviewer ||
              !people.has(row.reviewer) ||
              people.get(row.reviewer) !== undefined ||
              row.reviewer === row.subject ||
              row.reviewedAt === undefined ||
              row.reviewedAt < Math.max(row.at, input.reviewStart) ||
              row.reviewedAt > input.reviewDue
            )
              note(
                asOf >= input.reviewDue ? "review-overdue" : "review-pending",
              );
          }
          break;
        }
        case "recovery": {
          const job = plan as (typeof input.expected)[number] | undefined;
          if (job)
            valid(
              [job.due, job.rtoMs, job.rpoMs].every(number) &&
                digest(job.digest),
            );
          if (rows.length > 1) note("duplicate");
          for (const row of rows as typeof input.observed) {
            if (row.successful !== true) {
              note("backup-failed");
              continue;
            }
            if (job && row.at > job.due) note("late-backup");
            const restore = row.restore;
            if (!restore) {
              note("missing-restore");
              continue;
            }
            valid(
              [restore.snapshotAt, restore.started, restore.finished].every(
                number,
              ) &&
                restore.snapshotAt <= row.at &&
                row.at <= restore.started &&
                restore.started <= restore.finished &&
                restore.finished <= asOf,
            );
            if (restore.isolated !== true) note("unsafe-restore");
            metrics.elapsedMs = restore.finished - restore.started;
            metrics.lossMs = restore.started - restore.snapshotAt;
            if (job) {
              if (restore.restoredDigest !== job.digest) note("integrity");
              if (metrics.elapsedMs > job.rtoMs) note("rto");
              if (metrics.lossMs > job.rpoMs) note("rpo");
            }
          }
          break;
        }
        case "incident": {
          const incident = plan as (typeof input.expected)[number] | undefined;
          if (incident) valid(typeof incident.escalate === "boolean");
          const events = rows as typeof input.observed;
          for (const event of events) {
            valid(incidentStages.includes(event.stage));
            if (event.successful !== true) note("failed-" + event.stage);
          }
          let last = 0;
          for (const stage of incidentStages) {
            const times = events
              .filter(
                (event) => event.stage === stage && event.successful === true,
              )
              .map((event) => event.at)
              .sort((a, b) => a - b);
            if (!times.length) {
              if (stage !== "escalation" || incident?.escalate)
                note("missing-" + stage);
              continue;
            }
            if (times[0]! < last) note("out-of-order");
            last = times[0]!;
          }
          break;
        }
        case "processing": {
          const order = plan as (typeof input.expected)[number] | undefined;
          if (order) valid(number(order.amount));
          let current: (typeof input.observed)[number] | undefined;
          metrics.attempts = rows.length;
          for (const row of rows as typeof input.observed) {
            valid(number(row.amount));
            if (row.status === "failed") {
              if (row.amount !== 0) note("failed-with-charge");
              continue;
            }
            if (row.status === "corrected") {
              if (
                !current ||
                row.replaces !== current.ref ||
                row.at <= current.at
              ) {
                note("invalid-correction");
                continue;
              }
            } else {
              valid(row.status === "applied" && row.replaces === undefined);
              if (current) note("duplicate");
            }
            current = row;
          }
          if (!current) note("unprocessed");
          else if (order && current.amount !== order.amount) note("amount");
          break;
        }
        case "privacy": {
          const request = plan as (typeof input.expected)[number] | undefined;
          if (!request) break;
          valid(
            token(request.consentVersion) &&
              number(request.deleteBy) &&
              request.destinations.every(token) &&
              new Set(request.destinations).size ===
                request.destinations.length,
          );
          const events = rows as typeof input.observed;
          for (const event of events)
            valid(
              token(event.value) &&
                ["consent", "deleted", "confirmed"].includes(event.stage),
            );
          const consents = events
            .filter((event) => event.stage === "consent")
            .sort((a, b) => b.at - a.at);
          const deleted = events.filter((event) => event.stage === "deleted");
          if (
            consents[0]?.value !== request.consentVersion ||
            (deleted[0] && consents[0].at > deleted[0].at) ||
            (consents[1] && consents[0].at === consents[1].at)
          )
            note("consent");
          if (deleted.length !== 1) note("deletion-incomplete");
          if (deleted.some((event) => event.at > request.deleteBy))
            note("late-deletion");
          for (const target of request.destinations) {
            const confirmations = events.filter(
              (event) => event.stage === "confirmed" && event.value === target,
            );
            if (!confirmations.length) note("downstream-incomplete");
            else if (
              !confirmations.some((event) => event.at <= request.deleteBy)
            )
              note("late-confirmation");
          }
          if (
            asOf >= request.deleteBy &&
            (!deleted.length || issues.has("downstream-incomplete"))
          )
            note("overdue");
          break;
        }
        case "governance": {
          const item = plan as (typeof input.expected)[number] | undefined;
          if (item)
            valid(
              ["vendor", "training", "onboarding", "policy"].includes(
                item.requirement,
              ) && token(item.version),
            );
          if (rows.length > 1) note("duplicate");
          for (const row of rows as typeof input.observed) {
            valid(number(row.expires) && token(row.version));
            if (item && row.version !== item.version) note("version");
            if (row.expires <= asOf) note("expired");
            if (row.acceptance) {
              valid(
                item?.requirement === "vendor" &&
                  token(row.acceptance.by) &&
                  token(row.acceptance.ref) &&
                  number(row.acceptance.until),
              );
              metrics.acceptedUntil = row.acceptance.until;
              note(
                row.acceptance.until > asOf
                  ? "risk-accepted"
                  : "acceptance-expired",
              );
            }
          }
          break;
        }
        default:
          throw Error("Unsupported source");
      }
      return {
        id,
        expectedRef: plan?.ref ?? null,
        observedRefs: rows.map((row) => row.ref),
        issues: [...issues].sort(),
        metrics,
      };
    });
  valid(
    [
      "access",
      "recovery",
      "incident",
      "processing",
      "privacy",
      "governance",
    ].includes(kind),
  );
  return {
    organization: scope.organization,
    system: scope.system,
    environment: scope.environment,
    asOf,
    kind,
    sourceRef,
    rosterRef,
    complete: input.complete,
    status: !input.complete
      ? "unavailable"
      : samples.some((s) => s.issues.length)
        ? "review"
        : samples.length
          ? "clear"
          : "verified-empty",
    population: expected.length,
    observations: observed.length,
    exceptions: samples.filter(
      (row) => row.expectedRef !== null && row.issues.length,
    ).length,
    unexpected: samples.filter((row) => row.expectedRef === null).length,
    samples,
  };
}
