/**
 * The SOC 2 register: what an application needs to keep daily checks, evidence
 * and exceptions over months, on top of the rules in `@absolutejs/compliance/soc2`.
 *
 * The application supplies its scope, its checks and a store, and decides who may
 * call it. Everything here is append-only: a failed check, a rejected record and a
 * closed exception all stay in the history.
 */
import { createHash } from "node:crypto";
import {
  assessException,
  assessSoc2,
  categories,
  collectDaily,
  dayMs,
  dayStart,
  isCriterion,
  reviewSubmission,
  validateSubmission,
  type Collector,
  type Criterion,
  type EvidenceScope,
  type ExceptionEvent,
  type Observation,
  type Review,
  type Submission,
} from "./soc2";

export const registerDays = 90;

export type ExceptionRecord = {
  criterion: Criterion;
  event: ExceptionEvent;
  /** Position in the case, from 1. A store refuses a position already taken. */
  sequence: number;
};

/**
 * Where the register lives. Writes return false when the row already exists, and
 * must leave the existing row as it was: that is what keeps a failed check from
 * being overwritten and a second reviewer from replacing the first.
 */
export type RegisterStore = {
  addException: (record: ExceptionRecord) => Promise<boolean>;
  addExport: (record: {
    actor: string;
    asOf: number;
    scope: EvidenceScope;
    sha256: string;
  }) => Promise<void>;
  /** One result per scope, check and UTC day. Returns how many were new. */
  addObservations: (
    scope: EvidenceScope,
    day: number,
    rows: readonly Observation[],
  ) => Promise<number>;
  /** One review per submission. */
  addReview: (
    scope: EvidenceScope,
    submissionId: string,
    review: Review,
  ) => Promise<boolean>;
  addSubmission: (
    scope: EvidenceScope,
    submission: Submission,
  ) => Promise<boolean>;
  listExceptions: (
    scope: EvidenceScope,
    until: number,
  ) => Promise<ExceptionRecord[]>;
  listObservations: (
    scope: EvidenceScope,
    from: number,
    until: number,
  ) => Promise<Observation[]>;
  listSubmissions: (
    scope: EvidenceScope,
    until: number,
  ) => Promise<Submission[]>;
};

export type EvidenceInput = {
  artifactSha256?: string;
  criterion: string;
  end: number;
  id: string;
  reference: string;
  start: number;
};

export type ExceptionInput = {
  caseId: string;
  criterion: string;
  /** How many events the caller has seen, so two people cannot act on one state. */
  sequence: number;
  reference: string;
} & (
  | { kind: "open"; due: number; risk: "low" | "medium" | "high" | "critical" }
  | { kind: "accept-risk"; until: number }
  | { kind: "retest"; passed: boolean }
  | { kind: "correct" | "close" }
);

const accepted = (check: () => unknown) => {
  try {
    check();

    return true;
  } catch {
    return false;
  }
};

const groupCases = (records: readonly ExceptionRecord[]) => {
  const cases = new Map<string, ExceptionRecord[]>();
  const ordered = [...records].sort((a, b) => a.sequence - b.sequence);
  for (const record of ordered) {
    const history = cases.get(record.event.caseId) ?? [];
    if (
      record.sequence !== history.length + 1 ||
      (history[0] && history[0].criterion !== record.criterion)
    )
      throw new Error("Exception history has a gap or changed criterion");
    history.push(record);
    cases.set(record.event.caseId, history);
  }

  return cases;
};

export const createSoc2Register = (options: {
  checks: readonly Collector[];
  now?: () => number;
  scope: EvidenceScope;
  store: RegisterStore;
}) => {
  const { checks, scope, store } = options;
  const clock = options.now ?? Date.now;
  const firstDay = (now: number) => dayStart(now) - (registerDays - 1) * dayMs;

  const readInput = async (asOf: number) => {
    const [observations, submissions] = await Promise.all([
      store.listObservations(scope, firstDay(asOf), asOf),
      store.listSubmissions(scope, asOf),
    ]);
    const current = new Set(checks.map((check) => check.id));

    return {
      asOf,
      categories,
      checks,
      days: registerDays,
      environment: scope.environment,
      // A check that was retired keeps its rows in the store, not on the page.
      observations: observations.filter((row) => current.has(row.id)),
      submissions,
      system: scope.system,
    };
  };
  const readExceptions = async (asOf: number) =>
    [...groupCases(await store.listExceptions(scope, asOf)).values()].flatMap(
      (history) => {
        const [first] = history;
        if (!first) return [];
        const events = history.map(({ event }) => event);

        return [
          {
            ...assessException(scope, events, asOf),
            criterion: first.criterion,
            events,
          },
        ];
      },
    );
  const read = async () => {
    const asOf = clock();
    const [input, exceptions] = await Promise.all([
      readInput(asOf),
      readExceptions(asOf),
    ]);

    return { exceptions, report: assessSoc2(input) };
  };

  return {
    /**
     * Record today's result for each check that has none yet. Safe to call often
     * and from several instances. It never fills in a day that was missed.
     */
    collect: async () => {
      const now = clock();
      const today = dayStart(now);
      const recorded = new Set(
        (await store.listObservations(scope, today, now)).map(({ id }) => id),
      );
      const due = checks.filter(({ id }) => !recorded.has(id));
      if (due.length === 0) return 0;
      const rows = await collectDaily(scope, due, { now: () => now });

      return store.addObservations(scope, today, rows);
    },
    /** Open, correct, retest, accept or close an exception. False if refused. */
    changeException: async (actor: string, input: ExceptionInput) => {
      if (!isCriterion(input.criterion)) return false;
      const at = clock();
      const history =
        groupCases(await store.listExceptions(scope, at)).get(input.caseId) ??
        [];
      if (
        history.length !== input.sequence ||
        (history[0] && history[0].criterion !== input.criterion)
      )
        return false;
      const base = {
        actor,
        at,
        caseId: input.caseId,
        environment: scope.environment,
        id: crypto.randomUUID(),
        organization: scope.organization,
        reference: input.reference,
        system: scope.system,
      };
      const toEvent = (): ExceptionEvent => {
        switch (input.kind) {
          case "open":
            return {
              ...base,
              due: input.due,
              kind: input.kind,
              owner: actor,
              risk: input.risk,
            };
          case "accept-risk":
            return { ...base, kind: input.kind, until: input.until };
          case "retest":
            return { ...base, kind: input.kind, passed: input.passed };
          default:
            return { ...base, kind: input.kind };
        }
      };
      const event = toEvent();
      const events = [...history.map((record) => record.event), event];
      if (!accepted(() => assessException(scope, events, at))) return false;

      return store.addException({
        criterion: input.criterion,
        event,
        sequence: history.length + 1,
      });
    },
    /** The whole register as text, with a SHA-256 to keep somewhere else. */
    exportReport: async (actor: string) => {
      const { exceptions, report } = await read();
      const json = `${JSON.stringify(
        { ...report, exceptions, organization: scope.organization },
        null,
        2,
      )}\n`;
      const sha256 = createHash("sha256").update(json).digest("hex");
      await store.addExport({ actor, asOf: report.asOf, scope, sha256 });

      return { json, sha256 };
    },
    read,
    /** Accept or reject someone else's evidence. False if refused. */
    review: async (
      actor: string,
      input: Pick<Review, "decision" | "reason"> & { id: string },
    ) => {
      const now = clock();
      const submission = (await store.listSubmissions(scope, now)).find(
        ({ id }) => id === input.id,
      );
      if (!submission || submission.end < firstDay(now)) return false;
      const review: Review = {
        at: now,
        by: actor,
        decision: input.decision,
        ...(input.reason === undefined ? {} : { reason: input.reason }),
      };
      if (!accepted(() => reviewSubmission(submission, scope, review, now)))
        return false;

      return store.addReview(scope, submission.id, review);
    },
    /** Point at evidence kept elsewhere, for the days it covers. False if refused. */
    submit: async (actor: string, input: EvidenceInput) => {
      const now = clock();
      if (!isCriterion(input.criterion) || input.start < firstDay(now))
        return false;
      const submission: Submission = {
        criterion: input.criterion,
        end: input.end,
        environment: scope.environment,
        id: input.id,
        reference: input.reference,
        start: input.start,
        submittedAt: now,
        submittedBy: actor,
        system: scope.system,
        ...(input.artifactSha256 === undefined
          ? {}
          : { artifactSha256: input.artifactSha256 }),
      };
      if (!accepted(() => validateSubmission(submission, scope, now)))
        return false;

      return store.addSubmission(scope, submission);
    },
  };
};

export type Soc2Register = ReturnType<typeof createSoc2Register>;
export type RegisterReport = Awaited<ReturnType<Soc2Register["read"]>>;
