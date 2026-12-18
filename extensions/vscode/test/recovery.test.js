const test = require('node:test');
const assert = require('node:assert/strict');
const { reverseInterval, checkDocument, intervals } = require('../recovery');

test('undo one interval while retaining a separate later edit', async () => {
  const old = 'old\nunchanged\nanother line\nfooter\n';
  const after = old.replace('old', 'agent');
  const live = after.replace('footer', 'my words');
  assert.equal(await reverseInterval(old, after, live), old.replace('footer', 'my words'));
  assert.equal(await reverseInterval(old, after, after), old);
});

test('do not guess about overlapping, binary or unchanged edits', async () => {
  await assert.rejects(reverseInterval('before', 'after', 'later'), /Overlapping/);
  await assert.rejects(reverseInterval('a', 'b', '\0'), /UTF-8/);
  await assert.rejects(reverseInterval('a', 'a', 'b'), /did not change/);
});

test('reject stale buffers and changes made on disk', () => {
  const doc = { getText: () => 'a', version: 3 };
  checkDocument(doc, 3, Buffer.from('a'));
  assert.throws(() => checkDocument(doc, 2, Buffer.from('a')));
  assert.throws(() => checkDocument(doc, 3, Buffer.from('b')));
  assert.throws(() => checkDocument({...doc, isDirty: true}, 3, Buffer.from('a')));
});

test('compare only later checkpoints within one session', () => {
  const rows = [3, 2, 1].map(id => ({ id, session_id: id === 2 ? 'other' : 'same' }));
  assert.deepEqual(intervals(rows, 1), [rows[0]]);
  assert.deepEqual(intervals(rows, 3), []);
});
