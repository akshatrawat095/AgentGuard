const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execute = promisify(execFile);
const agents = ['claude', 'codex', 'gemini'];

function findBinary(name, search = process.env.PATH || '') {
  const suffixes = process.platform === 'win32'
    ? (name === 'agentguard' ? ['.exe'] : ['.exe', '.cmd', '.bat'])
    : [''];
  for (const directory of search.split(path.delimiter)) {
    if (!path.isAbsolute(directory)) continue;
    for (const suffix of suffixes) {
      const filename = path.join(directory, name + suffix);
      try {
        fs.accessSync(filename, fs.constants.X_OK);
        if (fs.statSync(filename).isFile()) return filename;
      } catch {
        // A PATH entry can be missing or inaccessible.
      }
    }
  }
}

function executable(configured) {
  if (configured && !path.isAbsolute(configured)) {
    throw new Error('AgentGuard needs an absolute executable path.');
  }
  const file = configured || findBinary('agentguard');
  if (!file || !fs.existsSync(file)) {
    throw new Error('Install the AgentGuard CLI or set agentguardLocal.executable in User Settings.');
  }
  return file;
}

async function preview(file, cwd, id, relativePath) {
  if (id !== undefined && (!Number.isSafeInteger(id) || id <= 0)) {
    throw new Error('Invalid checkpoint number.');
  }
  const args = ['preview', '--json'];
  if (id !== undefined) args.push(String(id));
  if (relativePath !== undefined) args.push('--file', relativePath);
  try {
    const { stdout } = await execute(file, args, {
      cwd, windowsHide: true, timeout: id ? 60000 : 10000, maxBuffer: 8 * 1024 * 1024
    });
    return JSON.parse(stdout);
  } catch (err) {
    if (err.stderr?.includes("unrecognized subcommand 'preview'")) {
      throw new Error('Preview needs AgentGuard 0.1.4 or later. Set agentguardLocal.executable to the local build.');
    }
    throw err;
  }
}

async function activity(file, cwd) {
  const { stdout } = await execute(file, ['preview', '--activity'], {
    cwd, windowsHide: true, timeout: 30000, maxBuffer: 8 * 1024 * 1024
  });
  return JSON.parse(stdout);
}

function report(plan) {
  const lines = [
    'Rewind preview for checkpoint ' + plan.checkpoint_id,
    'No changes applied. This compares saved files on disk, including your own edits.',
    'Unsaved editor buffers, ignored files and external actions are outside this preview.',
    'Database writes may still fail if a database is busy.',
  ];
  for (const [label, paths] of [
    ['Remove', plan.remove], ['Replace', plan.replace], ['Recreate', plan.recreate],
    ['Restore database', plan.restore_databases], ['Leave database untouched', plan.preserve_databases]
  ]) {
    lines.push('', label + ' (' + paths.length + ')');
    for (const name of paths) lines.push('  ' + JSON.stringify(name));
  }
  return lines.join('\n');
}

module.exports = { agents, executable, findBinary, preview, report, activity };
