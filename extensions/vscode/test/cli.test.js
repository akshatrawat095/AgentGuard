const { test } = require('node:test');
const assert = require('node:assert/strict');
const { executable, findBinary, report, preview } = require('../cli');

test('skip relative PATH entries and reject relative overrides', () => {
  assert.equal(findBinary('agentguard', '.'), undefined);
  assert.throws(() => executable('./agentguard'), /absolute/);
  assert.equal(executable(process.execPath), process.execPath);
});

test('reject invalid checkpoint IDs before starting a process', async () => {
  for (const bad of ['--help', -1, 0, 1.1]) {
    await assert.rejects(preview('missing', '.', bad), /Invalid checkpoint/);
  }
});

test('report distinguishes deletions, replacements and preserved databases', () => {
  const plan = report({checkpoint_id: 7, remove: ['later.txt'], replace: ['source.js'],
    recreate: [], restore_databases: [], preserve_databases: ['work.sqlite']});
  assert.match(plan, /Remove \(1\)\n  "later.txt"/);
  assert.match(plan, /Replace \(1\)\n  "source.js"/);
  assert.match(plan, /Leave database untouched \(1\)\n  "work.sqlite"/);
  assert.match(plan, /your own edits/);
});
