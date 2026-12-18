const {spawnSync} = require('node:child_process');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'ag-cursor-'));
const cwd = fs.mkdirSync(path.join(root, 'project'), {recursive:true});
const cli = path.resolve(process.argv[2]);
const env = {...process.env, AGENTGUARD_HOME:root, AGENTGUARD_IPC_ENDPOINT:
  process.platform === 'win32' ? '\\\\.\\pipe\\ag-cursor-' + process.pid : path.join(root, 'test.sock')};
function install() {
  return spawnSync(cli, ['hook','install','--target','cursor'], {cwd,env});
}
assert.equal(install().status, 0);
const config = path.join(cwd, '.cursor', 'hooks.json');
const original = fs.readFileSync(config, 'utf8');
assert.equal(JSON.parse(original).hooks.preToolUse[0].command, 'agentguard hook check --format cursor');
assert.notEqual(install().status, 0);
assert.equal(fs.readFileSync(config, 'utf8'), original);
for (const [input, expected] of [
  [{tool_name:'Shell',tool_input:{command:'echo hello'}}, 'allow'],
  [{tool_name:'Shell',tool_input:{command:'cat .env'}}, 'deny'],
  [{}, 'deny']
]) {
  const result = spawnSync(cli, ['hook','check','--format','cursor'], {cwd,env,input:JSON.stringify(input)});
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).permission, expected);
}
console.log('Cursor hook configuration, preservation and decisions passed');
