const path = require('node:path');
const fs = require('node:fs/promises');
const { createHash } = require('node:crypto');
const { promisify } = require('node:util');
const exec = promisify(require('node:child_process').execFile);
const { findBinary } = require('./cli');

const args = ['test', '--workspace', '--locked', '--offline', '--no-fail-fast', '-j', '2', '--color', 'never'];
const command = 'cargo ' + args.join(' ');
const runners = {
  cargo: { name: 'Rust', args },
  node: { name: 'Node.js', args: ['--test', '--test-reporter=tap'] },
  python: { name: 'Python', args: ['-B', '-m', 'unittest', 'discover'] }
};

function countResults(kind, text) {
  const count = re => Number(text.match(re)?.[1] || 0);
  if (kind === 'node') {
    return { passed: count(/^# pass (\d+)/m), failed: count(/^# fail (\d+)/m) + count(/^# cancelled (\d+)/m),
      ignored: count(/^# skipped (\d+)/m) + count(/^# todo (\d+)/m) };
  }
  const ran = count(/^Ran (\d+) tests? in /m);
  const status = text.trimEnd().split('\n').pop();
  if (!/^(OK|FAILED)( |$)/.test(status)) return { passed:0, failed:0, ignored:0 };
  const field = name => Number(status.match(new RegExp(name + '=(\\d+)'))?.[1] || 0);
  const failed = field('failures') + field('errors') + field('unexpected successes');
  const ignored = field('skipped') + field('expected failures');
  return { passed: Math.max(0, ran - failed - ignored), failed, ignored };
}

// Hash the working tree rather than HEAD because uncommitted changes matter.
// Skip ignored files and report unknown freshness for unsupported inputs.
async function fingerprint(cwd) {
  const git = findBinary('git');
  if (!git) return null;
  try {
    const {stdout} = await exec(git, ['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', '.'],
      { cwd, maxBuffer: 8388608, windowsHide:true, timeout:15000 });
    const names = [...new Set(stdout.split('\0').filter(Boolean))].sort();
    if (!names.length || names.length > 25000) return null;
    let total = 0;
    const hash = createHash('sha256');
    for (const name of names) {
      const file = path.join(cwd, name);
      const stat = await fs.lstat(file);
      total += stat.size;
      if (!stat.isFile() || total > 268435456 || stat.size > 33554432) return null;
      const content = await fs.readFile(file);
      hash.update(JSON.stringify([name, stat.mode, content.length])).update(content);
    }
    return hash.digest('hex');
  } catch {
    return null;
  }
}

function summarize(stdout, exit, before, after) {
  const totals = { passed: 0, failed: 0, ignored: 0, filtered: 0 };
  const result = /^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+ measured; (\d+) filtered out;/gm;
  let failed = false;
  for (const match of stdout.matchAll(result)) {
    failed ||= match[1] === 'FAILED';
    totals.passed += Number(match[2]);
    totals.failed += Number(match[3]);
    totals.ignored += Number(match[4]);
    totals.filtered += Number(match[5]);
  }
  const state = failed || totals.failed || exit !== 0 ? 'failed'
    : !totals.passed ? 'no test results'
    : totals.ignored || totals.filtered ? 'partial' : 'passed';
  const freshness = !before || !after ? 'unknown' : before === after ? 'matched' : 'changed during run';
  return { ...totals, state, exit, freshness, fingerprint: freshness === 'matched' ? after : null };
}

async function verify(cwd, kind = 'cargo') {
  if (!Object.hasOwn(runners, kind)) throw new Error('Unknown test runner');
  const binary = kind === 'python' && process.platform !== 'win32' && findBinary('python3') ? 'python3' : kind;
  const file = findBinary(binary);
  if (!file) throw new Error(binary + ' is missing from PATH.');
  if (kind === 'cargo') await fs.access(path.join(cwd, 'Cargo.toml'));
  const options = runners[kind].args;
  const before = await fingerprint(cwd);
  const started = Date.now();
  let stdout, stderr, exit = 0;
  try {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    ({ stdout, stderr } = await exec(file, options, {cwd, env, windowsHide:true, maxBuffer:16777216}));
  } catch (error) {
    if (!Number.isInteger(error.code)) throw new Error('Test run interrupted or output limit reached. Check the terminal manually.');
    stdout = error.stdout || '';
    stderr = error.stderr || '';
    exit = error.code;
  }
  const elapsed = Date.now() - started;
  const after = await fingerprint(cwd);
  const result = summarize(kind === 'cargo' ? stdout : '', exit, before, after);
  if (kind !== 'cargo') {
    Object.assign(result, countResults(kind, kind === 'python' ? stderr : stdout));
    const empty = kind === 'python' && exit === 5 && /^Ran 0 tests in /m.test(stderr);
    result.state = empty ? 'no test results' : exit || result.failed ? 'failed' : !result.passed ? 'no test results'
      : result.ignored ? 'partial' : 'passed';
  }
  return { ...result, started, elapsed, command: [binary, ...options].join(' ') };
}

async function review(cwd, record) {
  let freshness = record.freshness;
  if (record.fingerprint) {
    const now = await fingerprint(cwd);
    freshness = !now ? 'unknown' : now === record.fingerprint ? 'matches recorded scan' : 'stale';
  }
  return [record.command, new Date(record.started).toISOString() + ' · ' + record.elapsed + ' ms',
    'Observed result: ' + record.state + ' · exit ' + record.exit,
    record.passed + ' passed · ' + record.failed + ' failed · ' + record.ignored + ' ignored · ' + record.filtered + ' filtered',
    'Saved Git workspace: ' + freshness,
    'Based on test summaries. Ignored files, unsaved buffers and external services are outside this check.'
  ].join('\n');
}

module.exports = { verify, review, command, summarize, runners };
