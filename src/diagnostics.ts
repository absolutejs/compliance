import {
  absent,
  scanCalls,
  unknown as unresolved,
  type ImportedCall,
} from "@absolutejs/doctor/source";
import type { DiagnosticsProvider, Finding } from "@absolutejs/doctor";
import { dirname, join } from "node:path";

const pkg = "@absolutejs/compliance";

const base = new Set([
  "createCompliancePolicy",
  "runRetention",
  "runErasure",
  "collectEvidence",
  "auditEvidenceSource",
  "createMessagingConsentLedger",
  "createMessagingConsentDispatchPolicy",
  "createPostgresMessagingConsentStore",
  "createMemoryMessagingConsentStore",
]);
const soc = new Set(["assessSoc2", "exportSoc2", "reviewSoc2Evidence"]);
function sameInstallation(file: string) {
  try {
    return (
      Bun.resolveSync(pkg + "/manifest.json", dirname(file)) ===
      join(import.meta.dir, "manifest.json")
    );
  } catch {
    return false;
  }
}

function inspect(call: ImportedCall): Pick<Finding, "detail" | "status"> {
  const issues = new Set<string>();
  let partial = false;
  let warning = "";
  function check(
    value: unknown,
    valid: (v: any) => boolean,
    message: string,
    optional = false,
  ) {
    if (value === unresolved) {
      partial = true;
      return;
    }
    if (value === absent && optional) return;
    if (value === absent || !valid(value)) issues.add(message);
  }
  const text = (v: unknown) => typeof v === "string" && !!v.trim();
  const count = (v: number) => Number.isSafeInteger(v) && v >= 0;
  const fn = (v: unknown) => v === true;
  const field = (k: string) => call.literal(k);
  function object(key: string) {
    if (!call.objectLiteral?.(key))
      check(field(key), () => false, "Supply " + key + " as an object.");
  }
  function list(key: string) {
    const items = call.members?.(key, "list");
    if (!items) {
      if (call.invalidList?.(key) || field(key) === absent)
        issues.add("Supply " + key + " as an array.");
      else partial = true;
    }
    return items ?? [];
  }
  function callback(k: string) {
    check(call.callback!(k), fn, "Supply a " + k + " function.");
  }
  if (call.invalidOptions) issues.add("Supply an options object.");
  const name = call.name;
  if (name === "createMemoryMessagingConsentStore") {
    if (!call.outsideProduction)
      warning =
        "Memory consent history disappears on restart. Use durable storage in production.";
  } else if (name === "createPostgresMessagingConsentStore") callback("query");
  else if (name === "createMessagingConsentLedger") {
    const factory = call.factory("store");
    if (
      typeof factory === "object" &&
      factory.from === pkg &&
      [
        "createMemoryMessagingConsentStore",
        "createPostgresMessagingConsentStore",
      ].includes(factory.name)
    ) {
      if (factory.asValue) issues.add("Call the consent store factory.");
    } else
      for (const k of [
        "append",
        "latest",
        "history",
        "purge",
        "exportRecipient",
      ])
        callback("store." + k);
  } else if (name === "createMessagingConsentDispatchPolicy")
    callback("ledger.decision");
  else if (name === "auditEvidenceSource") callback("read");
  else if (name === "createCompliancePolicy") {
    const entries = call.members?.("classifications", "registry");
    if (!entries) object("classifications");
    for (const item of entries ?? []) {
      check(
        item.literal("id"),
        (v) => text(v) && v === item.name,
        "Match classification keys and IDs.",
      );
      check(
        item.literal("retentionMs"),
        count,
        "Use nonnegative integer retentionMs or Infinity.",
      );
      check(
        item.literal("erasureExempt"),
        (v) => typeof v === "boolean",
        "Use a boolean erasureExempt.",
        true,
      );
    }
    if (field("tenantOverrides") !== absent) partial = true;
  } else if (
    name === "runRetention" ||
    name === "runErasure" ||
    name === "collectEvidence"
  ) {
    object("policy");
    const key =
      name === "runRetention"
        ? "scanners"
        : name === "runErasure"
          ? "erasers"
          : "sources";
    const seen = new Set<string>();
    for (const item of list(key)) {
      const id = item.literal(key === "scanners" ? "classification" : "name");
      check(
        id,
        text,
        "Provide a nonempty registration name or classification.",
      );
      if (typeof id === "string") {
        if (seen.has(id)) issues.add("Remove duplicate registrations.");
        seen.add(id);
      }
      if (key !== "sources")
        check(item.literal("classification"), text, "Supply a classification.");
      if (key === "erasers") {
        const a = item.callback("erase"),
          b = item.callback("anonymize");
        if (a !== true && b !== true) {
          if (a === unresolved || b === unresolved) partial = true;
          else issues.add("Supply erase or anonymize.");
        }
      } else
        check(
          item.callback(key === "sources" ? "collect" : "scan"),
          fn,
          "Supply the registered callback.",
        );
    }
    if (name === "collectEvidence") {
      const start = field("period.start"),
        end = field("period.end");
      for (const n of [start, end])
        check(n, count, "Supply nonnegative integer evidence timestamps.");
      if (typeof start === "number" && typeof end === "number" && end <= start)
        issues.add("Evidence end must follow start.");
    } else {
      check(
        field("dryRun"),
        (v) => typeof v === "boolean",
        "Use a boolean dryRun.",
        true,
      );
      if (field("dryRun") === absent)
        warning =
          "Preview only. Explicit dryRun false is required for deletion.";
      if (name === "runRetention") {
        object("deleters");
        check(
          field("batchSize"),
          (v) => count(v) && v > 0,
          "Use a positive integer batchSize.",
          true,
        );
        check(field("tenant"), text, "Use a nonempty tenant.", true);
      } else check(field("subject.subjectId"), text, "Supply a subject ID.");
    }
  } else if (name === "reviewSoc2Evidence") {
    for (const k of ["assessment", "trust", "snapshot", "trust.head"])
      object(k);
    check(
      field("maxAgeMs"),
      (v) => count(v) && v > 0,
      "Use a positive integer maxAgeMs.",
    );
    check(field("now"), count, "Supply the trusted current time.");
    check(field("recordId"), text, "Supply the archive record ID.");
    partial = true;
  } else {
    for (const k of ["system", "environment"])
      check(field(k), text, "Provide system and environment.");
    check(
      field("days"),
      (v) => count(v) && v >= 1 && v <= 3660,
      "Use a review window of 1 to 3660 days.",
    );
    check(field("asOf"), count, "Supply an assessment timestamp.");
    for (const k of ["categories", "checks", "observations", "submissions"])
      list(k);
    const categories = call
      .members?.("categories", "list")
      ?.map((item) => item.literal("$self"));
    if (
      categories &&
      !categories.includes(unresolved) &&
      !categories.includes("Security")
    )
      issues.add("Include Security in the assessment.");
    partial = true;
  }
  if (issues.size) return { status: "fail", detail: [...issues].join(" ") };
  if (warning) return { status: "warn", detail: warning };
  return partial
    ? {
        status: "skip",
        detail:
          "Dynamic Compliance inputs or evidence require runtime verification.",
      }
    : {
        status: "ok",
        detail:
          "Static Compliance settings checked. Verify authorization and evidence at runtime.",
      };
}
const provider: DiagnosticsProvider = {
  contract: 1,
  check(ctx) {
    const findings: Finding[] = [];
    const scan = scanCalls(
      ctx.root,
      (code) => code.includes(pkg),
      (call, { id, file, label }) => {
        if (
          call.method ||
          !(call.from === pkg
            ? base.has(call.name)
            : call.from === pkg + "/soc2" && soc.has(call.name))
        )
          return;
        if (findings.length >= 96) return false;
        const result = sameInstallation(call.importFile ?? file)
          ? inspect(call)
          : {
              status: "skip" as const,
              detail:
                "Different Compliance installation. Check from its own project root.",
            };
        findings.push({
          id,
          label: label.slice(-76) + " " + call.name,
          ...result,
        });
      },
      ctx.signal,
      {
        followImports: true,
      },
    );
    if (
      scan.truncated ||
      scan.skipped ||
      scan.configIssues ||
      scan.presetWarning ||
      findings.length >= 96
    )
      findings.push({
        id: "partial",
        label: "Compliance discovery",
        status: "warn",
        detail:
          "Scan may be incomplete. Check source size, syntax and import aliases.",
      });
    if (!findings.length && ctx.scope !== "quick")
      findings.push({
        id: "wiring",
        label: "Compliance wiring",
        status: "skip",
        detail: "No supported Compliance calls found.",
      });
    return findings;
  },
};
export default provider;
