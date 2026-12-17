import { createHash } from "node:crypto";
import { assessSoc2, dayMs, dayStart, type AssessmentInput } from "./soc2";
import type { EvidenceScope } from "./soc2Vault";
const digest = (data: string) =>
  createHash("sha256").update(data).digest("hex");
const sha = (data: string) =>
  typeof data === "string" && /^[a-f0-9]{64}$/.test(data);
const token = (data: string) =>
  typeof data === "string" && /^[a-z0-9_.:-]{1,128}$/i.test(data);
const valid = (condition: unknown) => {
  if (!condition) throw Error("Invalid reviewer sample");
};
const time = (value: number) =>
  Number.isSafeInteger(value) && value > 0 && value < 8640000000000000;
export type SampleSelection = {
  id: string;
  version: number;
  previous: string | null;
  criterion: string;
  days: number;
  open: number;
  overdue: number;
  hashes: readonly string[];
};
export function freezeSample(
  scope: EvidenceScope,
  input: AssessmentInput,
  selection: SampleSelection,
) {
  const { organization, system, environment } = scope;
  valid(
    [organization, system, environment, selection.id].every(token) &&
      system === input.system &&
      environment === input.environment,
  );
  const { version, previous, days, open, overdue, criterion } = selection;
  valid(
    Number.isSafeInteger(version) &&
      version > 0 &&
      (version === 1 ? previous === null : sha(previous ?? "")),
  );
  valid(
    Number.isSafeInteger(days) &&
      days > 0 &&
      days <= input.days &&
      [open, overdue].every(Number.isSafeInteger) &&
      open >= overdue &&
      overdue >= 0,
  );
  const report = assessSoc2({ ...input, days });
  const control = report.controls.find((item) => item.id === criterion);
  if (!control) throw Error("Unknown sample control");
  const hashes = [...new Set(selection.hashes)].sort();
  valid(
    hashes.length === selection.hashes.length &&
      hashes.every(
        (hash) =>
          sha(hash) &&
          control.records.some(
            (record) =>
              record.artifactSha256 === hash &&
              record.review?.decision === "accepted" &&
              record.start >= report.start &&
              record.end <= report.end,
          ),
      ),
  );
  const json =
    JSON.stringify(
      {
        format: "absolutejs.review.v1",
        organization,
        system,
        environment,
        id: selection.id,
        version,
        previous,
        criterion,
        asOf: report.asOf,
        start: report.start,
        end: report.end,
        days,
        state: control.state,
        coveredDays: control.coveredDays,
        open,
        overdue,
        hashes,
        excluded: [
          "other controls",
          "identities",
          "private references",
          "original files",
          "unselected hashes",
          "operational records",
        ],
        checks: control.signals.map((signal, index) => ({
          number: index + 1,
          missingDays: days - signal.observedDays,
          observations: signal.observations.map((row) => ({
            day: dayStart(row.at),
            outcome: row.outcome,
            population: row.population,
            exceptions: row.exceptions,
          })),
        })),
      },
      null,
      2,
    ) + "\n";
  return { json, sha256: digest(json) };
}
export function verifySample(json: string, expected: string) {
  return sha(expected) && digest(json) === expected;
}
export type ReviewerEvent = { actor: string; at: number; sha256: string } & (
  | { kind: "freeze"; reviewer: string; json: string; expires: number }
  | { kind: "approve" | "revoke" | "view" | "download" }
  | { kind: "request"; topic: "coverage" | "hashes" | "findings" }
  | { kind: "respond"; answer: "unavailable" | "included" | "amending" }
);
export type ReviewerScope = EvidenceScope & { id: string; reviewer: string };
/** Replay trusted host events in sequence. Host verifies identities, authorizations,
 * immutable package creation and scope, and serializes writes with revocation. */
export function reviewHistory(
  scope: ReviewerScope,
  events: readonly ReviewerEvent[],
  now: number,
) {
  valid(
    time(now) &&
      [
        scope.id,
        scope.reviewer,
        scope.system,
        scope.organization,
        scope.environment,
      ].every(token),
  );
  let owner = "",
    approvedBy = "",
    sha256 = "",
    json = "",
    criterion = "",
    version = 0,
    expires = 0,
    last = 0,
    revoked = false;
  let pending = "";
  for (const event of events) {
    valid(
      !revoked &&
        token(event.actor) &&
        time(event.at) &&
        event.at >= last &&
        event.at <= now &&
        sha(event.sha256),
    );
    last = event.at;
    const reader = event.actor === scope.reviewer;
    if (event.kind === "freeze") {
      valid(
        !reader &&
          event.reviewer === scope.reviewer &&
          (!owner || owner === event.actor) &&
          !pending &&
          time(event.expires) &&
          event.expires > last &&
          event.expires <= last + 7 * dayMs &&
          verifySample(event.json, event.sha256),
      );
      const file = JSON.parse(event.json);
      valid(
        file.format === "absolutejs.review.v1" &&
          file.id === scope.id &&
          file.organization === scope.organization &&
          file.system === scope.system &&
          file.environment === scope.environment &&
          file.version === version + 1 &&
          file.previous === (sha256 || null) &&
          file.asOf <= last &&
          (!criterion || criterion === file.criterion),
      );
      owner = event.actor;
      criterion = file.criterion;
      version++;
      expires = event.expires;
      sha256 = event.sha256;
      json = event.json;
      approvedBy = "";
      continue;
    }
    valid(version && event.sha256 === sha256);
    switch (event.kind) {
      case "approve":
        valid(
          !reader && event.actor !== owner && !approvedBy && last < expires,
        );
        approvedBy = event.actor;
        break;
      case "revoke":
        valid(!reader);
        revoked = true;
        break;
      case "view":
      case "download":
      case "request":
        valid(reader && approvedBy && last < expires);
        if (event.kind === "request") {
          valid(
            !pending &&
              ["coverage", "hashes", "findings"].includes(event.topic),
          );
          pending = event.topic;
        }
        break;
      case "respond":
        valid(
          owner === event.actor &&
            pending &&
            ["unavailable", "included", "amending"].includes(event.answer),
        );
        pending = "";
        break;
      default:
        throw Error("Invalid review action");
    }
  }
  return {
    owner,
    approvedBy,
    sha256,
    json,
    version,
    criterion,
    expires,
    revoked,
    pending,
    active: !!approvedBy && !revoked && now < expires,
  };
}
