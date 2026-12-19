const assert = require('node:assert/strict');
const { once } = require('node:events');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

async function run(binary) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-token-test-'));
  const cwd = path.join(root, 'project');
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { content: 'sample' } }], usage: { total_tokens: 25 } }));
  });
  try {
    await fs.mkdir(cwd);
    await fs.writeFile(path.join(root, 'policy.json'), JSON.stringify({max_reported_tokens: 20, max_seconds: 10}));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const env = {
      ...process.env, AGENTGUARD_HOME: root,
      AGENTGUARD_IPC_ENDPOINT: process.platform === 'win32' ? '\\\\.\\pipe\\test-' + randomUUID() : path.join(root, 'ipc'),
      OPENAI_BASE_URL: 'http://127.0.0.1:' + server.address().port
    };
    const invoke = args => promisify(execFile)(binary, args, { env, cwd, timeout: 20000, windowsHide:true });
    await assert.rejects(invoke(['run', '--no-ui', '--policy', path.join(root, 'policy.json'), '--',
      process.execPath, __filename, 'client']), error => error.code === 125);
    const { stdout } = await invoke(['preview', '--activity']);
    const [report] = JSON.parse(stdout);
    assert.equal(report.reported_tokens, 25);
    assert.equal(report.metered_turns, 1);
    console.log('Local usage budget stopped the running session at 25 reported tokens (threshold 20).');
  } finally {
    server.close();
    await fs.rm(root, {recursive:true, force:true, maxRetries:3});
  }
}

if (process.argv[2] === 'client') {
  const base = new URL(process.env.OPENAI_BASE_URL);
  assert.equal(base.hostname, '127.0.0.1');
  const request = http.request(new URL('/v1/chat/completions', base), { method: 'POST',
    headers: { 'Content-Type': 'application/json' } }, res => res.resume());
  request.end('{}');
  setTimeout(() => process.exit(1), 15000);
} else {
  run(path.resolve(process.argv[2])).catch(error => { console.error(error.message); process.exitCode = 1; });
}
