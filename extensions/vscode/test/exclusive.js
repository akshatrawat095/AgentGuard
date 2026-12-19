const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const exec = require('node:util').promisify(require('node:child_process').execFile);
const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'ag-lock-'));
const cwd = path.join(root, 'project');
fs.mkdirSync(cwd);
const cli = path.resolve(process.argv[2]);
const managed = path.join(root, 'managed');
const proposal = path.join(root, 'proposal.json');
const team = path.join(managed, 'active.json');
const ready = path.join(root, 'ready');
const done = path.join(root, 'done');
fs.writeFileSync(proposal, JSON.stringify({exclusive:true, max_seconds:20, write_paths:['src']}));
const env = {...process.env, AGENTGUARD_HOME:root, AGENTGUARD_IPC_ENDPOINT:
  process.platform === 'win32' ? '\\\\.\\pipe\\ag-lock-' + process.pid : path.join(root, 'test.sock')};
const run = (extra, ...args) => exec(cli, ['run','--no-ui','--',process.execPath,...args],
  {cwd,env:{...env,...extra},timeout:30000});

async function test() {
  const activate = () => exec(cli, ['team-policy',proposal,'--activate-in',managed], {cwd,env});
  await activate();
  const active = fs.readFileSync(team, 'utf8');
  fs.writeFileSync(proposal, JSON.stringify({max_seconds:0}));
  await assert.rejects(activate(), /time limit/);
  assert.equal(fs.readFileSync(team, 'utf8'), active);
  await assert.rejects(exec(cli, ['run','--write-path','unrelated','--',process.execPath,'--version'],
    {cwd, env:{...env, AGENTGUARD_TEAM_POLICY:team}}), /exceed team policy/);
  const holder = run({AGENTGUARD_TEAM_POLICY:team}, '-e',
    "const fs=require('fs'); fs.writeFileSync(process.argv[1],'1'); setInterval(()=>{if(fs.existsSync(process.argv[2]))process.exit(0)},100)",
    ready, done);
  const wait = async () => {
    const end = Date.now() + 15000;
    while (!fs.existsSync(ready) && Date.now() < end) await new Promise(resolve => setTimeout(resolve,100));
    assert.ok(fs.existsSync(ready));
  };
  try {
    await Promise.race([wait(), holder]);
    await assert.rejects(run({}, '--version'), /exclusive workspace access/);
  } finally {
    fs.writeFileSync(done,'1');
    await holder;
  }
  await run({}, '--version');
  console.log('Team policy, concurrent launch refusal and lock release passed');
}
test().catch(error => {console.error(error.message); process.exitCode = 1;});
