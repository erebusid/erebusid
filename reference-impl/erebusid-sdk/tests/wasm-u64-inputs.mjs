import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  initSync,
  buildAgeProofInputs,
  buildGhostModeInputs,
  commit,
} from "../erebusid.js";

const wasmPath = fileURLToPath(new URL("../erebusid_bg.wasm", import.meta.url));
initSync({ module: readFileSync(wasmPath) });

const maxU64 = (1n << 64n) - 1n;
const zeroHex = "00".repeat(32);
const ghostArgs = [
  zeroHex,
  "test",
  0n,
  zeroHex,
  0n,
  0n,
  zeroHex,
  zeroHex,
  zeroHex,
  zeroHex,
  zeroHex,
];

function expectInvalidInput(call, value, errorName, fieldName) {
  assert.throws(
    () => call(value),
    (error) => error.name === errorName && error.message.includes(fieldName),
  );
}

assert.doesNotThrow(() => commit(maxU64, zeroHex));

for (const [value, errorName] of [
  [-1n, "RangeError"],
  [maxU64 + 1n, "RangeError"],
  [1, "TypeError"],
]) {
  expectInvalidInput((m) => commit(m, zeroHex), value, errorName, "m");
}

assert.doesNotThrow(() => buildAgeProofInputs(0n, zeroHex, maxU64, 0n));
for (const [index, field] of [
  [0, "birthdate"],
  [2, "currentEpoch"],
  [3, "thresholdYears"],
]) {
  for (const [value, errorName] of [
    [-1n, "RangeError"],
    [maxU64 + 1n, "RangeError"],
    [1, "TypeError"],
  ]) {
    const args = [0n, zeroHex, 0n, 0n];
    args[index] = value;
    expectInvalidInput(
      (input) => buildAgeProofInputs(...input),
      args,
      errorName,
      field,
    );
  }
}

assert.doesNotThrow(() => buildGhostModeInputs(...ghostArgs));
for (const [index, field] of [
  [2, "birthdate"],
  [4, "currentEpoch"],
  [5, "thresholdYears"],
]) {
  for (const [value, errorName] of [
    [-1n, "RangeError"],
    [maxU64 + 1n, "RangeError"],
    [1, "TypeError"],
  ]) {
    const args = [...ghostArgs];
    args[index] = value;
    expectInvalidInput(
      (input) => buildGhostModeInputs(...input),
      args,
      errorName,
      field,
    );
  }
}

console.log("WASM u64 input validation passed");
