/** The SOC 2 register on Postgres, through the application's Drizzle connection. */
import { and, asc, eq, gte, lte, sql } from "drizzle-orm";
import {
  bigint,
  check,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  unique,
  type PgAsyncDatabase,
  type PgQueryResultHKT,
} from "drizzle-orm/pg-core";
import type { ExceptionRecord, RegisterStore } from "./register";
import {
  dayStart,
  isCriterion,
  type EvidenceScope,
  type ExceptionEvent,
  type Observation,
  type Review,
  type Submission,
} from "./soc2";

export type RegisterDatabase = PgAsyncDatabase<PgQueryResultHKT>;

const scopeColumns = {
  environment: text("environment").notNull(),
  organization: text("organization").notNull(),
  system: text("system").notNull(),
};

export const soc2Observations = pgTable(
  "soc2_observations",
  {
    ...scopeColumns,
    at: bigint("at", { mode: "number" }).notNull(),
    check_id: text("check_id").notNull(),
    day: bigint("day", { mode: "number" }).notNull(),
    exceptions: integer("exceptions").notNull(),
    outcome: text("outcome").$type<Observation["outcome"]>().notNull(),
    population: integer("population").notNull(),
  },
  (table) => [
    primaryKey({
      columns: [
        table.organization,
        table.system,
        table.environment,
        table.day,
        table.check_id,
      ],
      name: "soc2_observations_pkey",
    }),
    check(
      "soc2_observations_counts",
      sql`${table.exceptions} >= 0 and ${table.population} >= ${table.exceptions}`,
    ),
  ],
);

export const soc2Submissions = pgTable(
  "soc2_submissions",
  {
    ...scopeColumns,
    artifact_sha256: text("artifact_sha256"),
    criterion: text("criterion").notNull(),
    end_day: bigint("end_day", { mode: "number" }).notNull(),
    id: text("id").primaryKey(),
    reference: text("reference").notNull(),
    start_day: bigint("start_day", { mode: "number" }).notNull(),
    submitted_at: bigint("submitted_at", { mode: "number" }).notNull(),
    submitted_by: text("submitted_by").notNull(),
  },
  (table) => [
    check(
      "soc2_submissions_dates",
      sql`${table.start_day} <= ${table.end_day} and ${table.end_day} <= ${table.submitted_at}`,
    ),
    index("soc2_submissions_scope_idx").on(
      table.organization,
      table.system,
      table.environment,
      table.end_day,
    ),
  ],
);

export const soc2Reviews = pgTable(
  "soc2_reviews",
  {
    decision: text("decision").$type<Review["decision"]>().notNull(),
    reason: text("reason"),
    reviewed_at: bigint("reviewed_at", { mode: "number" }).notNull(),
    reviewed_by: text("reviewed_by").notNull(),
    submission_id: text("submission_id")
      .primaryKey()
      .references(() => soc2Submissions.id),
    // Copied from the submission so the database itself refuses a self-review.
    submitted_by: text("submitted_by").notNull(),
  },
  (table) => [
    check(
      "soc2_reviews_independent",
      sql`${table.reviewed_by} <> ${table.submitted_by}`,
    ),
    check(
      "soc2_reviews_outcome",
      sql`${table.decision} = 'accepted' or (${table.decision} = 'rejected' and ${table.reason} is not null)`,
    ),
  ],
);

export const soc2ExceptionEvents = pgTable(
  "soc2_exception_events",
  {
    ...scopeColumns,
    at: bigint("at", { mode: "number" }).notNull(),
    case_id: text("case_id").notNull(),
    criterion: text("criterion").notNull(),
    // JSON kept as text: drivers disagree on how a jsonb parameter is encoded.
    event: text("event").notNull(),
    id: text("id").primaryKey(),
    sequence: integer("sequence").notNull(),
  },
  (table) => [
    unique("soc2_exception_events_sequence").on(
      table.organization,
      table.system,
      table.environment,
      table.case_id,
      table.sequence,
    ),
    check("soc2_exception_events_positive", sql`${table.sequence} > 0`),
  ],
);

export const soc2Exports = pgTable("soc2_exports", {
  ...scopeColumns,
  actor: text("actor").notNull(),
  as_of: bigint("as_of", { mode: "number" }).notNull(),
  id: text("id").primaryKey(),
  sha256: text("sha256").notNull(),
});

const criterionOf = (value: string) => {
  if (!isCriterion(value))
    throw new Error("The register holds an unknown SOC 2 criterion");

  return value;
};

const toSubmission = (
  row: typeof soc2Submissions.$inferSelect,
  review: typeof soc2Reviews.$inferSelect | null,
): Submission => ({
  criterion: criterionOf(row.criterion),
  end: row.end_day,
  environment: row.environment,
  id: row.id,
  reference: row.reference,
  start: row.start_day,
  submittedAt: row.submitted_at,
  submittedBy: row.submitted_by,
  system: row.system,
  ...(row.artifact_sha256 === null
    ? {}
    : { artifactSha256: row.artifact_sha256 }),
  ...(review === null
    ? {}
    : {
        review: {
          at: review.reviewed_at,
          by: review.reviewed_by,
          decision: review.decision,
          ...(review.reason === null ? {} : { reason: review.reason }),
        },
      }),
});

const toException = (
  row: typeof soc2ExceptionEvents.$inferSelect,
): ExceptionRecord => {
  const event: ExceptionEvent = JSON.parse(row.event);
  if (
    event.id !== row.id ||
    event.caseId !== row.case_id ||
    event.at !== row.at
  )
    throw new Error("An exception event does not match its row");

  return {
    criterion: criterionOf(row.criterion),
    event,
    sequence: row.sequence,
  };
};

export const createPostgresSoc2RegisterStore = <DB extends RegisterDatabase>(
  db: DB,
): RegisterStore => {
  const within = (
    table:
      | typeof soc2ExceptionEvents
      | typeof soc2Observations
      | typeof soc2Submissions,
    scope: EvidenceScope,
  ) =>
    and(
      eq(table.organization, scope.organization),
      eq(table.system, scope.system),
      eq(table.environment, scope.environment),
    );
  const scopeValues = (scope: EvidenceScope) => ({
    environment: scope.environment,
    organization: scope.organization,
    system: scope.system,
  });

  return {
    addException: async ({ criterion, event, sequence }) => {
      const rows = await db
        .insert(soc2ExceptionEvents)
        .values({
          ...scopeValues(event),
          at: event.at,
          case_id: event.caseId,
          criterion,
          event: JSON.stringify(event),
          id: event.id,
          sequence,
        })
        .onConflictDoNothing()
        .returning({ id: soc2ExceptionEvents.id });

      return rows.length === 1;
    },
    addExport: async ({ actor, asOf, scope, sha256 }) => {
      await db.insert(soc2Exports).values({
        ...scopeValues(scope),
        actor,
        as_of: asOf,
        id: crypto.randomUUID(),
        sha256,
      });
    },
    addObservations: async (scope, day, rows) => {
      if (rows.length === 0) return 0;
      const added = await db
        .insert(soc2Observations)
        .values(
          rows.map((row) => ({
            ...scopeValues(scope),
            at: row.at,
            check_id: row.id,
            day,
            exceptions: row.exceptions,
            outcome: row.outcome,
            population: row.population,
          })),
        )
        .onConflictDoNothing()
        .returning({ id: soc2Observations.check_id });

      return added.length;
    },
    addReview: async (scope, submissionId, review) => {
      const [submission] = await db
        .select({ submittedBy: soc2Submissions.submitted_by })
        .from(soc2Submissions)
        .where(
          and(
            within(soc2Submissions, scope),
            eq(soc2Submissions.id, submissionId),
          ),
        );
      if (!submission) return false;
      const rows = await db
        .insert(soc2Reviews)
        .values({
          decision: review.decision,
          reason: review.reason ?? null,
          reviewed_at: review.at,
          reviewed_by: review.by,
          submission_id: submissionId,
          submitted_by: submission.submittedBy,
        })
        .onConflictDoNothing()
        .returning({ id: soc2Reviews.submission_id });

      return rows.length === 1;
    },
    addSubmission: async (scope, submission) => {
      const rows = await db
        .insert(soc2Submissions)
        .values({
          ...scopeValues(scope),
          artifact_sha256: submission.artifactSha256 ?? null,
          criterion: submission.criterion,
          end_day: submission.end,
          id: submission.id,
          reference: submission.reference,
          start_day: submission.start,
          submitted_at: submission.submittedAt,
          submitted_by: submission.submittedBy,
        })
        .onConflictDoNothing()
        .returning({ id: soc2Submissions.id });

      return rows.length === 1;
    },
    listExceptions: async (scope, until) => {
      const rows = await db
        .select()
        .from(soc2ExceptionEvents)
        .where(
          and(
            within(soc2ExceptionEvents, scope),
            lte(soc2ExceptionEvents.at, until),
          ),
        )
        .orderBy(
          asc(soc2ExceptionEvents.case_id),
          asc(soc2ExceptionEvents.sequence),
        );

      return rows.map(toException);
    },
    listObservations: async (scope, from, until) => {
      const rows = await db
        .select()
        .from(soc2Observations)
        .where(
          and(
            within(soc2Observations, scope),
            gte(soc2Observations.day, dayStart(from)),
            lte(soc2Observations.at, until),
          ),
        )
        .orderBy(asc(soc2Observations.at));

      return rows.map((row) => ({
        at: row.at,
        environment: row.environment,
        exceptions: row.exceptions,
        id: row.check_id,
        outcome: row.outcome,
        population: row.population,
        system: row.system,
      }));
    },
    listSubmissions: async (scope, until) => {
      const rows = await db
        .select({ record: soc2Submissions, review: soc2Reviews })
        .from(soc2Submissions)
        .leftJoin(
          soc2Reviews,
          and(
            eq(soc2Reviews.submission_id, soc2Submissions.id),
            lte(soc2Reviews.reviewed_at, until),
          ),
        )
        .where(
          and(
            within(soc2Submissions, scope),
            lte(soc2Submissions.submitted_at, until),
          ),
        )
        .orderBy(asc(soc2Submissions.submitted_at));

      return rows.map(({ record, review }) => toSubmission(record, review));
    },
  };
};
