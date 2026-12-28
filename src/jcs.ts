/**
 * Deterministic JSON Canonicalization Scheme (RFC 8785) for A2A 8.4 Agent Card signatures.
 * Written in flat, imperative Go-like style for direct portability to Go.
 */

export interface JsonObject {
  [key: string]: unknown;
}

function compareUtf16(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/** Serializes a JSON value into deterministic RFC 8785 canonical JSON text. */
export function canonicalizeJson(value: unknown): string {
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean" || kind === "string") {
    return JSON.stringify(value);
  }
  if (kind === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new TypeError("Non-finite numbers are not valid in RFC 8785 JSON");
    }
    if (Object.is(num, -0)) {
      return "0";
    }
    return JSON.stringify(num);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      if (item === undefined) {
        parts.push("null");
      } else {
        parts.push(canonicalizeJson(item));
      }
    }
    return `[${parts.join(",")}]`;
  }
  if (kind === "object") {
    const obj = value as JsonObject;
    const keys: string[] = [];
    for (const k of Object.keys(obj)) {
      if (obj[k] !== undefined) {
        keys.push(k);
      }
    }
    keys.sort(compareUtf16);
    const members: string[] = [];
    for (const k of keys) {
      members.push(`${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
    }
    return `{${members.join(",")}}`;
  }
  throw new TypeError(`Unsupported JSON value type: ${kind}`);
}

function isEmptyValue(value: unknown): boolean {
  if (value === "" || value === null || value === undefined) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.length === 0;
  }
  if (typeof value === "object") {
    return Object.keys(value as JsonObject).length === 0;
  }
  return false;
}

/** Strips empty strings, nulls, and empty containers for A2A 8.4 canonicalization compatibility. */
export function pruneEmptyValues(value: unknown): unknown {
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      const cleaned = pruneEmptyValues(item);
      if (!isEmptyValue(cleaned)) {
        out.push(cleaned);
      }
    }
    return out;
  }
  if (value && typeof value === "object") {
    const src = value as JsonObject;
    const out: JsonObject = {};
    for (const key of Object.keys(src)) {
      const cleaned = pruneEmptyValues(src[key]);
      if (!isEmptyValue(cleaned)) {
        out[key] = cleaned;
      }
    }
    return out;
  }
  return value;
}
