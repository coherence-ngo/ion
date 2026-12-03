// Minimal RFC 8949 encoder for the exact deterministic fixture shapes used here.
// It deliberately has no decoder and no Ion verification semantics.

import assert from "node:assert/strict";

const MAX_UINT64 = (1n << 64n) - 1n;

function asUnsigned(value, label) {
  const integer = typeof value === "bigint" ? value : BigInt(value);
  assert(integer >= 0n, `${label} must be unsigned`);
  assert(integer <= MAX_UINT64, `${label} exceeds uint64`);
  return integer;
}

function majorHeader(major, argument) {
  const value = asUnsigned(argument, "CBOR argument");
  assert(Number.isInteger(major) && major >= 0 && major <= 7, "invalid CBOR major type");

  if (value <= 23n) return Buffer.from([(major << 5) | Number(value)]);
  if (value <= 0xffn) return Buffer.from([(major << 5) | 24, Number(value)]);
  if (value <= 0xffffn) {
    const encoded = Buffer.alloc(3);
    encoded[0] = (major << 5) | 25;
    encoded.writeUInt16BE(Number(value), 1);
    return encoded;
  }
  if (value <= 0xffff_ffffn) {
    const encoded = Buffer.alloc(5);
    encoded[0] = (major << 5) | 26;
    encoded.writeUInt32BE(Number(value), 1);
    return encoded;
  }

  const encoded = Buffer.alloc(9);
  encoded[0] = (major << 5) | 27;
  encoded.writeBigUInt64BE(value, 1);
  return encoded;
}

export function cborInteger(value) {
  const integer = typeof value === "bigint" ? value : BigInt(value);
  return integer >= 0n
    ? majorHeader(0, integer)
    : majorHeader(1, -1n - integer);
}

export function cborBytes(value) {
  const bytes = Buffer.from(value);
  return Buffer.concat([majorHeader(2, bytes.length), bytes]);
}

export function cborText(value) {
  assert(typeof value === "string", "CBOR text must be a string");
  const bytes = Buffer.from(value, "utf8");
  return Buffer.concat([majorHeader(3, bytes.length), bytes]);
}

export function cborArray(values) {
  assert(Array.isArray(values), "CBOR array input must be an array");
  return Buffer.concat([majorHeader(4, values.length), ...values.map(Buffer.from)]);
}

export function cborMap(entries) {
  assert(Array.isArray(entries), "CBOR map input must be an entry array");
  const sorted = entries
    .map(([key, value]) => [Buffer.from(key), Buffer.from(value)])
    .sort(([left], [right]) => Buffer.compare(left, right));

  for (let index = 1; index < sorted.length; index += 1) {
    assert(!sorted[index - 1][0].equals(sorted[index][0]), "duplicate deterministic CBOR map key");
  }

  return Buffer.concat([
    majorHeader(5, sorted.length),
    ...sorted.flatMap(([key, value]) => [key, value]),
  ]);
}

export function cborTag(tag, value) {
  return Buffer.concat([majorHeader(6, tag), Buffer.from(value)]);
}

export const cborNull = () => Buffer.from([0xf6]);
