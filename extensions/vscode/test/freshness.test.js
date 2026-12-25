const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const { verify, review } = require('../evidence');

test('review of a real Rust workspace detects stale code, skips and failed tests', async t => {
  const cwd = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-evidence-'));
  t.after(() => fs.rm(cwd, { recursive:true, force:true }));
  const run = (cmd, args) => execFileSync(cmd, args, {cwd, windowsHide:true});
  run('git', ['init', '--quiet']);
  await fs.writeFile(path.join(cwd, '.gitignore'), 'target/\n');
  // Give each run a separate test binary so Windows need not replace a
  // recently executed file while a previous process handle is closing.
  async function fixture(name) {
    // TMPDIR may be inside the AgentGuard checkout during local validation.
    await fs.writeFile(path.join(cwd, 'Cargo.toml'),
      '[workspace]\n[package]\nname="' + name + '"\nversion="0.1.0"\nedition="2021"\n[lib]\npath="test.rs"\n');
    run('cargo', ['generate-lockfile', '--offline']);
  }
  const source = path.join(cwd, 'test.rs');
  await fs.writeFile(source, '#[test] fn ok() {}');
  await fixture('evidence_pass');
  const record = await verify(cwd);
  assert.equal(record.passed, 1);
  assert.equal(record.state, 'passed');
  assert.match(await review(cwd, record), /matches recorded scan/);
  await fs.appendFile(source, '\n#[test] #[ignore] fn omitted() {}');
  assert.match(await review(cwd, record), /stale/);
  await fixture('evidence_skip');
  const partial = await verify(cwd);
  assert.equal(partial.state, 'partial');
  assert.equal(partial.ignored, 1);
  await fs.appendFile(source, '\n#[test] fn bad() { assert!(false); }');
  await fixture('evidence_fail');
  const failed = await verify(cwd);
  assert.equal(failed.state, 'failed');
  assert.equal(failed.failed, 1);
});
