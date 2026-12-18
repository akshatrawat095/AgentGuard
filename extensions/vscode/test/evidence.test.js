const { test } = require('node:test');
const assert = require('node:assert/strict');
const { summarize } = require('../evidence');
const { overlaps } = require('../activity');

test('statement matches exact completed sessions and keeps missing usage unknown', () => {
  const {compareCharges} = require('../activity');
  const rows = [12, null].map((reported_tokens,i) => ({session:{id:'session'+i, ended_at:3},reported_tokens}));
  const entries = rows.map(r => ({session_id:r.session.id, provider:'demo', billed_usd_micros:125, billed_tokens:15}));
  const report = compareCharges(rows, entries);
  assert.match(report, /observed tokens 3/);
  assert.match(report, /observed tokens unknown/);
  assert.match(report, /0\.000250/);
  assert.throws(() => compareCharges(rows, entries.concat(entries)));
  assert.throws(() => compareCharges([], entries));
  assert.throws(() => compareCharges(rows, [{...entries[0], billed_tokens:-1}]));
});

for (const [kind, name, source] of [
  ['node', 'suite.test.js', "const test=require('node:test'); test('one',()=>{}); test.skip('two',()=>{});"],
  ['python', 'test_suite.py', "import unittest\nclass Suite(unittest.TestCase):\n def test_one(self): pass\n @unittest.skip('two')\n def test_two(self): pass\n"]
]) {
  test(kind + ' distinguishes partial, failed and empty suites', async t => {
    const fs = require('node:fs/promises');
    const path = require('node:path');
    const { verify } = require('../evidence');
    const dir = await fs.mkdtemp(path.join(require('node:os').tmpdir(), 'ag-suite-'));
    t.after(() => fs.rm(dir, {recursive:true, force:true}));
    assert.equal((await verify(dir, kind)).state, 'no test results');
    await fs.writeFile(path.join(dir, name), source);
    const record = await verify(dir, kind);
    assert.deepEqual([record.passed, record.ignored, record.state], [1,1,'partial']);
    await fs.writeFile(path.join(dir, name), 'invalid syntax!');
    assert.equal((await verify(dir, kind)).state, 'failed');
  });
}

test('unknown, partial and failed runs do not count as verified passes', () => {
  const result = 'test result: ok. 5 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out;';
  assert.equal(summarize(result, 0, 'x', 'x').state, 'partial');
  assert.equal(summarize(result, 101, 'x', 'x').state, 'failed');
  assert.equal(summarize('tests passed', 0, null, null).state, 'no test results');
  assert.equal(summarize(result, 0, 'x', 'y').freshness, 'changed during run');
  assert.equal(summarize(result, 0, null, null).freshness, 'unknown');
  const failed = 'test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;';
  const combined = summarize(result + '\n' + failed, 0, 'x', 'x');
  assert.equal(combined.state, 'failed');
  assert.equal(combined.passed, 7);
});

test('overlap requires a common path and overlapping session times', () => {
  const row = (id, start, end, ...paths) => ({
    session: { id, started_at: start, ended_at: end }, observed_paths: paths
  });
  const rows = [row('a', 1, 4, 'x', 'y'), row('b', 3, 5, 'y'),
    row('c', 6, null, 'x'), row('d', 7, null, 'z')];
  assert.deepEqual(overlaps(rows), [{file:'y',first:'a',second:'b'}]);
});
