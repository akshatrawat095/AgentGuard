const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const exec = require('node:util').promisify(require('node:child_process').execFile);
const { findBinary } = require('./cli');

// Apply the inverse of before -> after to the current file. Never pass a
// workspace file to Git as its writable merge target.
async function reverseInterval(before, after, live) {
  for (const text of [before, after, live]) {
    if (typeof text !== 'string' || text.includes('\0') || Buffer.byteLength(text) > 1048576) {
      throw new Error('Recovery requires UTF-8 text files up to 1 MiB.');
    }
  }
  if (before === after) throw new Error('This file did not change between these checkpoints.');
  if (live === after) return before;
  const git = findBinary('git');
  if (!git) throw new Error('Install Git to preserve later changes during recovery.');
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-merge-'));
  try {
    for (const [name, text] of Object.entries({ before, after, live })) {
      await fs.writeFile(path.join(dir, name), text, { flag: 'wx', mode: 0o600 });
    }
    const { stdout } = await exec(git, ['merge-file', '--stdout', 'live', 'after', 'before'],
      { cwd: dir, windowsHide: true, timeout: 15000, maxBuffer: 4 * 1048576 });
    return stdout;
  } catch (error) {
    if (Number.isInteger(error.code) && error.code > 0 && error.code <= 127) {
      throw new Error('Overlapping changes. Compare the file and resolve it manually. Nothing was applied.');
    }
    throw new Error('Could not merge the three file versions. Nothing was applied.');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

function checkDocument(doc, version, disk) {
  const bytes = Buffer.from(doc.getText(), 'utf8');
  if (doc.isClosed || doc.isDirty || doc.version !== version || !bytes.equals(Buffer.from(disk))) {
    throw new Error('File changed, has unsaved edits or uses another encoding. Review a fresh preview.');
  }
}

function intervals(history, id) {
  const start = history.find(row => row.id === id);
  if (!start) return [];
  return history.filter(row => row.session_id === start.session_id && row.id > id);
}

module.exports = { reverseInterval, checkDocument, intervals };
