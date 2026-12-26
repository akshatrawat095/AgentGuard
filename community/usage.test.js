import test from "node:test";
import assert from "node:assert/strict";
import { valid, record, summary } from "./usage.js";

test("only the current month and an opaque id are accepted", () => {
  const month = "2026-12", id = "a".repeat(32);
  assert.ok(valid({ month, id }, month));
  for (const body of [null, [], {month}, {month, id, path:"private"}, {month, id:"bad"},
                      {month:"2026-11", id}]) assert.equal(valid(body, month), false);
});

test("deduplicates retries, publishes totals only and discards old hashes on rollover", () => {
  const state = {month:"2026-12", ids:[], totals:{}};
  for (const digest of ["one", "one", "two"]) record(state,"2026-12",digest);
  assert.deepEqual(summary(state,"2026-12"), {
    month:"2026-12", activeInstallations:2, totals:{"2026-12":2}
  });
  assert.equal(summary(state,"2027-01").activeInstallations,0);
  record(state,"2027-01","three");
  assert.deepEqual(state.ids, ["three"]);
  assert.deepEqual(summary(state,"2027-01").totals, {"2026-12":2,"2027-01":1});
});
