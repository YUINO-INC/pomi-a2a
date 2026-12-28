import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalizeJson, pruneEmptyValues } from "../src/jcs.ts";

test("canonicalizeJson sorts object keys deterministically in UTF-16 code unit order", () => {
  assert.equal(
    canonicalizeJson({ b: 2, a: 1, nested: { z: true, m: null, a: [3, 1, 2] } }),
    '{"a":1,"b":2,"nested":{"a":[3,1,2],"m":null,"z":true}}',
  );
  assert.equal(canonicalizeJson({ "\uE000": 1, "\uD83D\uDE00": 2 }), '{"\uD83D\uDE00":2,"\uE000":1}');
});

test("canonicalizeJson normalizes -0, omits undefined keys, and rejects non-finite numbers", () => {
  assert.equal(canonicalizeJson({ a: -0, b: undefined, c: [1, undefined, 2] }), '{"a":0,"c":[1,null,2]}');
  assert.throws(() => canonicalizeJson(Number.NaN), TypeError);
  assert.throws(() => canonicalizeJson(Number.POSITIVE_INFINITY), TypeError);
});

test("pruneEmptyValues removes empty strings, nulls, and empty containers recursively", () => {
  assert.deepEqual(
    pruneEmptyValues({
      name: "Agent",
      bio: "",
      emptyObj: {},
      emptyArr: [],
      nested: { keep: "ok", drop: null, inner: { alsoDrop: "" } },
      list: ["a", "", null, "b"],
    }),
    {
      name: "Agent",
      nested: { keep: "ok" },
      list: ["a", "b"],
    },
  );
});
