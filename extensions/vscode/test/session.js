// Run only from smoke.ps1 in its generated workspace.
const { execFile, spawnSync } = require('node:child_process');
const { promisify } = require('node:util');
const { writeFileSync } = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { approvals } = require('../approvals');
const { preview, activity } = require('../cli');

async function child(bin) {
  assert.equal(process.env.AGENTGUARD_EDITOR_KEYS, undefined);
  for (const [file_path, expected] of [['example.txt', 0], ['unrelated.txt', 2]]) {
    const result = spawnSync(bin, ['hook', 'check'], {
      input: JSON.stringify({tool_name:'Edit', tool_input:{file_path}}), timeout:5000
    });
    assert.equal(result.status, expected, String(result.stderr));
  }
  writeFileSync('example.txt', 'agent\nmiddle\nunchanged\nfooter\n');
  const proxy = new URL(process.env.HTTPS_PROXY);
  await new Promise((resolve, reject) => {
    const request = require('node:http').request({
      host: proxy.hostname, port: proxy.port, method: 'CONNECT', path: 'approval.invalid:443'
    });
    request.on('connect', (res, socket) => {
      socket.destroy();
      if (res.statusCode !== 403) reject(new Error('Expected blocked request: ' + res.statusCode));
      else resolve();
    });
    request.on('error', reject);
    request.setTimeout(10000, () => request.destroy(new Error('Approval timeout')));
    request.end();
  });
}

async function run(bin, cwd) {
  const calls = [];
  const channel = await approvals(request => { calls.push(request); return false; });
  try {
    const file = path.join(process.env.AGENTGUARD_HOME, 'test-policy.json');
    writeFileSync(file, JSON.stringify({max_seconds:30,write_paths:['example.txt']}));
    await promisify(execFile)(bin, [
      'run', '--no-ui', '--editor-port', String(channel.port), '--policy', file,
      '--', process.execPath, __filename, 'child', bin
    ], {cwd, windowsHide:true, timeout:45000, env:{
      ...process.env, AGENTGUARD_EDITOR_KEYS:channel.keys, AGENTGUARD_PINNED_PASSTHROUGH:'approval.invalid'
    }});
    assert.equal(calls.length, 1);
    assert.equal(calls[0].method, 'CONNECT');
    assert.equal(calls[0].host.split(':')[0], 'approval.invalid');
    assert.equal((await preview(bin, cwd))[0].label, 'session_end');
    assert.ok((await activity(bin, cwd))[0].observed_paths.includes('example.txt'));
    console.log('Session, hook scope, approval block and checkpoint checks passed.');
  } finally {
    channel.dispose();
  }
}

const [, , mode, bin, cwd] = process.argv;
(mode === 'child' ? child(bin) : run(bin, cwd)).catch(err => {
  console.error(err.message);
  process.exitCode = 1;
});
