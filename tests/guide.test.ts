import { test } from "bun:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../src/soc2";
test("server guide lists every SOC 2 runtime export", () => {
  const guide = readFileSync(new URL("../SOC2.md", import.meta.url), "utf8");
  for (const key of Object.keys(api))
    assert.ok(guide.includes("\x60" + key + "\x60"), key);
});
