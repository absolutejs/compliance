import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { drizzle } from "drizzle-orm/pglite";
import { getTableConfig, PgDialect, type PgTable } from "drizzle-orm/pg-core";
import { createSoc2Register } from "../src/register";
import {
  createPostgresSoc2RegisterStore,
  soc2ExceptionEvents,
  soc2Exports,
  soc2Observations,
  soc2Reviews,
  soc2Submissions,
} from "../src/registerPostgres";
import { dayMs, dayStart, type Collector } from "../src/soc2";

const today = dayStart(Date.UTC(2026, 11, 23));
const noon = today + dayMs / 2;
const client = new PGlite();
const store = createPostgresSoc2RegisterStore(drizzle({ client }));

// The same tables the application migrates, with their constraints.
const createTable = (table: PgTable) => {
  const config = getTableConfig(table);
  const names = (columns: readonly { name: string }[]) =>
    columns.map(({ name }) => `"${name}"`).join(", ");
  const parts = [
    ...config.columns.map(
      (column) =>
        `"${column.name}" ${column.getSQLType()}${column.notNull ? " NOT NULL" : ""}${column.primary ? " PRIMARY KEY" : ""}`,
    ),
    ...config.primaryKeys.map((key) => `PRIMARY KEY (${names(key.columns)})`),
    ...config.uniqueConstraints.map(
      (key) => `UNIQUE (${names([...key.columns])})`,
    ),
    ...config.checks.map(
      (rule) =>
        `CHECK (${new PgDialect().sqlToQuery(rule.value).sql.replaceAll(`"${config.name}".`, "")})`,
    ),
  ];

  return `CREATE TABLE "${config.name}" (${parts.join(", ")});`;
};

beforeAll(async () => {
  await client.exec(
    [
      soc2Observations,
      soc2Submissions,
      soc2Reviews,
      soc2ExceptionEvents,
      soc2Exports,
    ]
      .map(createTable)
      .join("\n"),
  );
});
afterAll(() => client.close());

const build = (
  environment: string,
  run: Collector["run"] = async () => ({ exceptions: 0, population: 3 }),
) => {
  const clock = { now: noon };
  const scope = { environment, organization: "acme", system: "platform" };
  const register = createSoc2Register({
    checks: [
      {
        criterion: "CC6.1",
        guidance: "Look at administrators without a passkey.",
        id: "admin-passkey-v1",
        run,
        title: "Administrator passkeys",
      },
    ],
    now: () => clock.now,
    scope,
    store,
  });

  return { clock, register, scope };
};
const evidence = (id: string) => ({
  criterion: "CC6.1",
  end: today,
  id,
  reference: "SEC-104",
  start: today - 9 * dayMs,
});
const control = async (register: ReturnType<typeof build>["register"]) => {
  const { report } = await register.read();
  const found = report.controls.find(({ id }) => id === "CC6.1");
  if (!found) throw new Error("CC6.1 is missing");

  return found;
};

describe("daily checks", () => {
  test("the first result of a day stands, even a failure", async () => {
    let exceptions = 1;
    const { clock, register } = build("first-wins", async () => ({
      exceptions,
      population: 3,
    }));
    expect(await register.collect()).toBe(1);
    exceptions = 0;
    expect(await register.collect()).toBe(0);
    expect((await control(register)).signals[0]?.latest?.outcome).toBe(
      "exception",
    );

    clock.now += dayMs;
    expect(await register.collect()).toBe(1);
    const [signal] = (await control(register)).signals;
    expect(signal?.latest?.outcome).toBe("ok");
    expect(signal?.exceptionDays).toBe(1);
  });

  test("two instances collecting together record one result", async () => {
    const { register } = build("two-instances");
    const added = await Promise.all([register.collect(), register.collect()]);

    expect(added[0] + added[1]).toBe(1);
  });

  test("a missed day stays missing", async () => {
    const { clock, register } = build("missed-day");
    await register.collect();
    clock.now += 2 * dayMs;
    await register.collect();

    expect((await control(register)).signals[0]?.observedDays).toBe(2);
  });

  test("a check that throws is unavailable, not passed", async () => {
    const { register } = build("throws", async () => {
      throw new Error("source is down");
    });
    await register.collect();

    expect((await control(register)).signals[0]?.latest?.outcome).toBe(
      "unavailable",
    );
  });
});

describe("evidence", () => {
  test("only someone else can accept it, once", async () => {
    const { register } = build("evidence");
    expect(await register.submit("ana", evidence("e1"))).toBe(true);
    expect(await register.submit("ana", evidence("e1"))).toBe(false);

    const accept = { decision: "accepted", id: "e1" } as const;
    expect(await register.review("ana", accept)).toBe(false);
    expect(await register.review("ben", accept)).toBe(true);
    expect(
      await register.review("cat", {
        decision: "rejected",
        id: "e1",
        reason: "WRONG-PERIOD",
      }),
    ).toBe(false);
    expect((await control(register)).coveredDays).toBe(10);
  });

  test("the database refuses a self-review the code let through", () => {
    const { scope } = build("evidence");

    expect(
      (async () => {
        await store.addSubmission(scope, {
          ...evidence("e2"),
          criterion: "CC6.1",
          environment: scope.environment,
          submittedAt: noon,
          submittedBy: "ana",
          system: scope.system,
        });
        await store.addReview(scope, "e2", {
          at: noon,
          by: "ana",
          decision: "accepted",
        });
      })(),
    ).rejects.toThrow();
  });

  test("environments cannot see or review each other's evidence", async () => {
    const staging = build("isolated-staging").register;
    const production = build("isolated-production").register;
    await staging.submit("ana", evidence("e3"));

    expect(
      await production.review("ben", { decision: "accepted", id: "e3" }),
    ).toBe(false);
    expect((await control(production)).records).toHaveLength(0);
  });
});

describe("exceptions", () => {
  test("another person retests, and two people cannot act on one state", async () => {
    const { register } = build("exceptions");
    const act = (
      actor: string,
      sequence: number,
      input:
        | { due: number; kind: "open"; risk: "high" }
        | { kind: "close" | "correct" }
        | { kind: "retest"; passed: boolean },
    ) =>
      register.changeException(actor, {
        ...input,
        caseId: "case-1",
        criterion: "CC6.1",
        reference: "SEC-105",
        sequence,
      });

    expect(
      await act("ana", 0, { due: noon + dayMs, kind: "open", risk: "high" }),
    ).toBe(true);
    expect(await act("ana", 1, { kind: "correct" })).toBe(true);
    expect(await act("ben", 1, { kind: "correct" })).toBe(false);
    expect(await act("ana", 2, { kind: "retest", passed: true })).toBe(false);
    expect(await act("ben", 2, { kind: "retest", passed: true })).toBe(true);
    const { exceptions } = await register.read();
    expect(exceptions).toMatchObject([
      { criterion: "CC6.1", owner: "ana", state: "awaiting-closure" },
    ]);
  });
});

test("an export is logged with the digest of exactly what was handed over", async () => {
  const { register } = build("export");
  const file = await register.exportReport("ana");
  const { rows } = await client.query<{ actor: string; sha256: string }>(
    `SELECT actor, sha256 FROM soc2_exports WHERE environment = 'export'`,
  );

  expect(rows).toEqual([{ actor: "ana", sha256: file.sha256 }]);
  expect(new Bun.CryptoHasher("sha256").update(file.json).digest("hex")).toBe(
    file.sha256,
  );
});
