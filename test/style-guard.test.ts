import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BANNED_PUNCTUATION = new RegExp("[\\u2014\\u2013\\u00B7\\u30FB\\u2022\\u2219\\u2027]");
const CHECKED_EXTENSIONS = new Set([".ts", ".md", ".json", ".txt", ".yml", ".yaml"]);

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === ".git" || name === "node_modules" || name === "assets") continue;
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (CHECKED_EXTENSIONS.has(path.extname(name))) out.push(full);
  }
  return out;
}

test("repository prose and code contain zero em-dashes, en-dashes, or middle dots", () => {
  const hits: string[] = [];
  for (const file of walk(ROOT)) {
    const rel = path.relative(ROOT, file);
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, idx) => {
      if (BANNED_PUNCTUATION.test(line)) {
        hits.push(`${rel}:${idx + 1}: ${line.trim().slice(0, 120)}`);
      }
    });
  }
  assert.deepEqual(hits, [], `Banned punctuation found:\n${hits.join("\n")}`);
});
