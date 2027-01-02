import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  createPoppyOperator,
  generateEs256KeyPair,
  mintInboundRequestToken,
  verifyInboundRequestToken,
  verifyPoppyRequest,
  type ReplayProfile,
} from "../src/index.ts";
import {
  SqliteReplayStore,
  createSqliteReplayStore,
  type SqliteReplayStoreOptions,
} from "../src/replay-sqlite.ts";
import type { ReplayStore } from "../src/jws.ts";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const t0 = Date.parse("2026-12-31T00:00:00.000Z");

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "pomi-replay-sqlite-"));
}

test("SqliteReplayStore implements ReplayStore and accepts a fresh key exactly once", () => {
  const store: ReplayStore = new SqliteReplayStore();
  assert.equal(store.consume("iss:a", t0 + 10_000, t0), true);
  assert.equal(store.consume("iss:a", t0 + 10_000, t0), false);
  assert.equal(store.consume("iss:b", t0 + 10_000, t0), true);
  assert.equal(store.count(), 2);
  (store as SqliteReplayStore).close();
});

test("SqliteReplayStore enforces the exact expiry boundary like ReplayCache", () => {
  const store = new SqliteReplayStore();
  assert.equal(store.consume("k1", t0 + 1_000, t0), true);
  // existing > nowMs: still active
  assert.equal(store.consume("k1", t0 + 5_000, t0 + 999), false);
  // existing === nowMs: expired, may be consumed again
  assert.equal(store.consume("k1", t0 + 5_000, t0 + 1_000), true);
  assert.equal(store.consume("k1", t0 + 6_000, t0 + 1_000), false);
  store.close();
});

test("SqliteReplayStore guards empty keys, expired timestamps, and non-finite timestamps", () => {
  const store = new SqliteReplayStore();
  const future = t0 + 10_000;
  assert.equal(store.consume("", future, t0), false);
  assert.equal(store.consume("exp_equal", t0, t0), false);
  assert.equal(store.consume("exp_past", t0 - 1, t0), false);
  assert.equal(store.consume("nan_exp", Number.NaN, t0), false);
  assert.equal(store.consume("inf_exp", Number.POSITIVE_INFINITY, t0), false);
  assert.equal(store.consume("nan_now", future, Number.NaN), false);
  assert.equal(store.consume("inf_now", future, Number.POSITIVE_INFINITY), false);
  assert.equal(store.count(), 0);

  assert.equal(store.consume("victim", future, t0), true);
  assert.equal(store.consume("victim", future, Number.NaN), false);
  assert.equal(store.prune(Number.NaN), 0);
  assert.equal(store.prune(Number.POSITIVE_INFINITY), 0);
  assert.equal(store.consume("victim", future, t0 + 1), false);

  // Keys that look like object prototype names are ordinary keys.
  assert.equal(store.consume("__proto__", future, t0), true);
  assert.equal(store.consume("__proto__", future, t0), false);
  assert.equal(store.consume("constructor", future, t0), true);
  store.close();
});

test("SqliteReplayStore prune() removes only expired entries and reports the count", () => {
  const store = new SqliteReplayStore();
  assert.equal(store.consume("short_a", t0 + 1_000, t0), true);
  assert.equal(store.consume("short_b", t0 + 1_000, t0), true);
  assert.equal(store.consume("long", t0 + 60_000, t0), true);
  assert.equal(store.prune(t0 + 500), 0);
  assert.equal(store.count(), 3);
  assert.equal(store.prune(t0 + 1_000), 2);
  assert.equal(store.count(), 1);
  assert.equal(store.size, 1);
  assert.equal(store.consume("long", t0 + 60_000, t0 + 1_000), false);
  store.close();
});

test("SqliteReplayStore fails closed at capacity and never evicts unexpired entries", () => {
  const store = new SqliteReplayStore({ maxEntries: 16 });
  assert.equal(store.capacity, 16);
  for (let i = 0; i < 16; i++) {
    assert.equal(store.consume(`k_${i}`, t0 + 10_000, t0), true);
  }
  assert.equal(store.consume("flood", t0 + 10_000, t0), false);
  for (let i = 0; i < 16; i++) {
    assert.equal(store.consume(`k_${i}`, t0 + 10_000, t0 + 5_000), false);
  }
  assert.equal(store.count(), 16);

  // An expired record of the same key frees its own slot, as in ReplayCache.
  const small = new SqliteReplayStore({ maxEntries: 1 });
  assert.equal(small.capacity, 16);
  small.close();

  // Once entries expire, capacity is reclaimed by pruning inside consume().
  assert.equal(store.consume("after_expiry", t0 + 30_000, t0 + 10_000), true);
  assert.equal(store.count(), 1);
  store.close();

  const floored = new SqliteReplayStore({ maxEntries: Number.NEGATIVE_INFINITY });
  assert.equal(floored.capacity, 16);
  floored.close();
  const nanCap = new SqliteReplayStore({ maxEntries: Number.NaN });
  assert.equal(nanCap.capacity, 10_000);
  nanCap.close();
});

test("SqliteReplayStore persists consumed keys across close and reopen of a file", () => {
  const dir = tempDir();
  try {
    const path = join(dir, "replay.sqlite");
    const first = createSqliteReplayStore({ path });
    assert.equal(first.consume("iss:persisted", t0 + 60_000, t0), true);
    assert.equal(first.consume("iss:short", t0 + 1_000, t0), true);
    first.close();
    first.close();

    const second = createSqliteReplayStore({ path });
    assert.equal(second.count(), 2);
    assert.equal(second.consume("iss:persisted", t0 + 60_000, t0 + 10), false);
    // Expired persisted entries can be consumed again after the boundary.
    assert.equal(second.consume("iss:short", t0 + 60_000, t0 + 1_000), true);
    second.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SqliteReplayStore fails closed after close() and on storage errors", () => {
  const store = new SqliteReplayStore();
  assert.equal(store.consume("before_close", t0 + 10_000, t0), true);
  store.close();
  assert.equal(store.consume("after_close", t0 + 10_000, t0), false);
  assert.equal(store.consume("before_close", t0 + 10_000, t0), false);
  assert.equal(store.prune(t0 + 20_000), 0);
  assert.equal(store.count(), 0);

  const broken = new SqliteReplayStore();
  assert.equal(broken.consume("kept", t0 + 10_000, t0), true);
  // Simulate a storage failure by removing the backing table.
  (broken as unknown as { db: DatabaseSync }).db.exec("DROP TABLE pomi_replay_jti");
  assert.equal(broken.consume("new_key", t0 + 10_000, t0), false);
  assert.equal(broken.consume("kept", t0 + 10_000, t0), false);
  assert.equal(broken.prune(t0), 0);
  assert.equal(broken.count(), 0);
  broken.close();

  assert.throws(() => new SqliteReplayStore({ path: "" }), TypeError);
  const dir = tempDir();
  try {
    assert.throws(() => createSqliteReplayStore({ path: join(dir, "missing-dir", "replay.sqlite") }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SqliteReplayStore rejects a corrupted expiry value instead of treating it as expired", () => {
  const dir = tempDir();
  try {
    const path = join(dir, "replay.sqlite");
    const store = createSqliteReplayStore({ path });
    assert.equal(store.consume("iss:victim", t0 + 60_000, t0), true);
    const raw = new DatabaseSync(path);
    raw.prepare("UPDATE pomi_replay_jti SET expires_at_ms = 'garbage' WHERE key = ?").run("iss:victim");
    raw.close();
    assert.equal(store.consume("iss:victim", t0 + 60_000, t0 + 1), false);
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

interface ChildResult {
  accepted: number;
  rejected: number;
}

function runChild(script: string, args: string[]): Promise<ChildResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk: Buffer) => {
      out += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      err += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code !== 0) {
        reject(new Error(`child exited ${code}: ${err}`));
        return;
      }
      resolve(JSON.parse(out) as ChildResult);
    });
  });
}

test("concurrent processes sharing one SQLite file consume each key exactly once", async () => {
  const dir = tempDir();
  try {
    const path = join(dir, "shared.sqlite");
    createSqliteReplayStore({ path }).close();
    const moduleUrl = pathToFileURL(join(repoRoot, "src", "replay-sqlite.ts")).href;
    const script = `
      const { createSqliteReplayStore } = await import(process.argv[1]);
      const store = createSqliteReplayStore({ path: process.argv[2], busyTimeoutMs: 10_000 });
      const now = Number(process.argv[3]);
      let accepted = 0;
      let rejected = 0;
      for (let round = 0; round < 40; round++) {
        for (let i = 0; i < 10; i++) {
          if (store.consume("shared:" + i, now + 600000, now)) accepted++;
          else rejected++;
        }
        if (store.consume("unique:" + process.argv[4] + ":" + round, now + 600000, now)) accepted++;
        else rejected++;
      }
      store.close();
      process.stdout.write(JSON.stringify({ accepted, rejected }));
    `;
    const workers = 4;
    const results = await Promise.all(
      Array.from({ length: workers }, (_, i) => runChild(script, [moduleUrl, path, String(t0), String(i)])),
    );
    let accepted = 0;
    for (const result of results) {
      accepted += result.accepted;
    }
    // 10 shared keys plus 40 unique keys per worker.
    assert.equal(accepted, 10 + workers * 40);

    const check = createSqliteReplayStore({ path });
    assert.equal(check.count(), 10 + workers * 40);
    for (let i = 0; i < 10; i++) {
      assert.equal(check.consume(`shared:${i}`, t0 + 600_000, t0), false);
    }
    check.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("two connections in one process cannot both consume the same key", () => {
  const dir = tempDir();
  try {
    const path = join(dir, "two.sqlite");
    const a = createSqliteReplayStore({ path });
    const b = createSqliteReplayStore({ path });
    const results = [a.consume("k", t0 + 10_000, t0), b.consume("k", t0 + 10_000, t0)];
    assert.deepEqual(results, [true, false]);
    a.close();
    b.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SqliteReplayStore works as consumeJti for Inbound A2A and Poppy verification", async () => {
  const store = new SqliteReplayStore();
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const targetUrl = "https://in.pomi.to/api/a2a/agents/pomi_abcdef012345";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const token = mintInboundRequestToken({
    cardUrl,
    targetUrl,
    privateKey: kp.privateKey,
    kid: kp.kid,
    ttlSeconds: 180,
    nowMs: t0,
  });
  const inboundInput = {
    authorization: `Bearer ${token}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: store.asJtiConsumer(t0),
    replayProfile: "strict" as ReplayProfile,
    nowMs: t0,
  };
  assert.equal((await verifyInboundRequestToken(inboundInput)).ok, true);
  assert.deepEqual(await verifyInboundRequestToken(inboundInput), { ok: false, code: "used" });

  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({ origin: "https://pomi.to", keyPair: operatorKey });
  const url = "https://merchant.example/poppy/conversations";
  const headers = operator.signRequest({
    subject: "sub_1",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs: t0,
  });
  const poppyInput = {
    headers,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey: (_iss: string, kid: string) => (kid === operatorKey.kid ? operatorKey.publicKey : null),
    consumeJti: store.asJtiConsumer(t0),
    replayProfile: "strict" as ReplayProfile,
    nowMs: t0,
  };
  assert.equal((await verifyPoppyRequest(poppyInput)).ok, true);
  const replayed = await verifyPoppyRequest(poppyInput);
  assert.equal(replayed.ok, false);
  assert.equal(replayed.code, "replay_detected");
  store.close();
});

test("strict replay profile rejects verification without consumeJti and keeps default behavior otherwise", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const targetUrl = "https://in.pomi.to/api/a2a/agents/pomi_abcdef012345";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const mint = (): string =>
    mintInboundRequestToken({ cardUrl, targetUrl, privateKey: kp.privateKey, kid: kp.kid, ttlSeconds: 180, nowMs: t0 });
  const base = { targetUrl, expectedIssuer: cardUrl, keys, nowMs: t0 };

  const token = mint();
  // Default profile: unchanged, consumeJti stays optional.
  assert.equal((await verifyInboundRequestToken({ ...base, authorization: `Bearer ${token}` })).ok, true);
  assert.equal(
    (await verifyInboundRequestToken({ ...base, authorization: `Bearer ${token}`, replayProfile: "default" })).ok,
    true,
  );
  assert.deepEqual(
    await verifyInboundRequestToken({ ...base, authorization: `Bearer ${token}`, replayProfile: "strict" }),
    { ok: false, code: "replay_check_required" },
  );
  assert.deepEqual(
    await verifyInboundRequestToken({
      ...base,
      authorization: `Bearer ${token}`,
      replayProfile: "STRICT" as ReplayProfile,
    }),
    { ok: false, code: "replay_profile_invalid" },
  );
  // Strict never masks an earlier failure.
  assert.deepEqual(
    await verifyInboundRequestToken({
      ...base,
      authorization: `Bearer ${token}`,
      expectedIssuer: "https://other.example/.well-known/agent-card.json",
      replayProfile: "strict",
    }),
    { ok: false, code: "not_for_here" },
  );

  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({ origin: "https://pomi.to", keyPair: operatorKey });
  const url = "https://merchant.example/poppy/conversations";
  const headers = operator.signRequest({
    subject: "sub_1",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs: t0,
  });
  const poppyBase = {
    headers,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey: (_iss: string, kid: string) => (kid === operatorKey.kid ? operatorKey.publicKey : null),
    nowMs: t0,
  };
  assert.equal((await verifyPoppyRequest(poppyBase)).ok, true);
  assert.equal((await verifyPoppyRequest({ ...poppyBase, replayProfile: "default" })).ok, true);
  const strictMissing = await verifyPoppyRequest({ ...poppyBase, replayProfile: "strict" });
  assert.equal(strictMissing.ok, false);
  assert.equal(strictMissing.code, "replay_check_required");
  const invalid = await verifyPoppyRequest({ ...poppyBase, replayProfile: "loose" as ReplayProfile });
  assert.equal(invalid.ok, false);
  assert.equal(invalid.code, "replay_profile_invalid");

  const store = new SqliteReplayStore();
  const strictOk = await verifyPoppyRequest({
    ...poppyBase,
    replayProfile: "strict",
    consumeJti: store.asJtiConsumer(t0),
  });
  assert.equal(strictOk.ok, true);
  store.close();
  // A closed store rejects, so strict verification fails closed.
  const strictClosed = await verifyPoppyRequest({
    ...poppyBase,
    replayProfile: "strict",
    consumeJti: store.asJtiConsumer(t0),
  });
  assert.equal(strictClosed.ok, false);
  assert.equal(strictClosed.code, "replay_detected");
});

test("root entrypoint and core subpaths do not reach node:sqlite or src/replay-sqlite.ts", async () => {
  type ExportEntry = string | { types?: string; import?: string };
  const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
    exports: Record<string, ExportEntry>;
  };
  const resolveImportTarget = (entry: ExportEntry | undefined): string => {
    if (typeof entry === "string") {
      return entry;
    }
    return entry?.import ?? "";
  };
  const toSourceFile = (target: string): string => {
    if (target.startsWith("./dist/") && target.endsWith(".js")) {
      return join(repoRoot, "src", `${target.slice("./dist/".length, -".js".length)}.ts`);
    }
    return join(repoRoot, target);
  };

  const replayExport = pkg.exports["./replay-sqlite"];
  assert.deepEqual(replayExport, {
    types: "./dist/replay-sqlite.d.ts",
    import: "./dist/replay-sqlite.js",
  });

  const seen = new Set<string>();
  const queue = [join(repoRoot, "src", "index.ts")];
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    if (subpath !== "./replay-sqlite") {
      const target = resolveImportTarget(entry);
      assert.ok(target, `missing import target for subpath ${subpath}`);
      queue.push(toSourceFile(target));
    }
  }
  while (queue.length > 0) {
    const file = queue.pop() as string;
    if (seen.has(file)) {
      continue;
    }
    seen.add(file);
    const source = readFileSync(file, "utf8");
    assert.equal(source.includes("node:sqlite"), false, `${file} references node:sqlite`);
    assert.equal(source.includes("replay-sqlite"), false, `${file} references replay-sqlite`);
    const importPattern = /(?:from\s+|import\s*\(\s*)["'](\.\.?\/[^"']+)["']/g;
    let match = importPattern.exec(source);
    while (match !== null) {
      queue.push(join(dirname(file), match[1] as string));
      match = importPattern.exec(source);
    }
  }
  assert.equal(seen.has(join(repoRoot, "src", "jws.ts")), true);

  const root = await import("../src/index.ts");
  assert.equal("SqliteReplayStore" in root, false);
  assert.equal(readdirSync(join(repoRoot, "src")).includes("replay-sqlite.ts"), true);

  const builtReplayPath = join(repoRoot, "dist", "replay-sqlite.js");
  if (readdirSync(repoRoot).includes("dist") && readdirSync(join(repoRoot, "dist")).includes("replay-sqlite.js")) {
    const builtFiles = readdirSync(join(repoRoot, "dist")).filter(
      (name) => name.endsWith(".js") && name !== "replay-sqlite.js",
    );
    for (const name of builtFiles) {
      const builtSource = readFileSync(join(repoRoot, "dist", name), "utf8");
      assert.equal(builtSource.includes("node:sqlite"), false, `dist/${name} references node:sqlite`);
      assert.equal(builtSource.includes("replay-sqlite"), false, `dist/${name} references replay-sqlite`);
    }
    assert.ok(builtReplayPath.endsWith("replay-sqlite.js"));
    const subpathSpecifier = "@pomi/a2a/replay-sqlite";
    const subpath = (await import(subpathSpecifier)) as { SqliteReplayStore: typeof SqliteReplayStore };
    const viaSubpath = new subpath.SqliteReplayStore({} satisfies SqliteReplayStoreOptions);
    assert.equal(viaSubpath.consume("subpath", t0 + 1_000, t0), true);
    viaSubpath.close();
  }
});

test("a non-SQLite file is rejected at construction", () => {
  const dir = tempDir();
  try {
    const path = join(dir, "not-a-db.sqlite");
    writeFileSync(path, "this is not a sqlite database\n".repeat(20));
    assert.throws(() => createSqliteReplayStore({ path }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
