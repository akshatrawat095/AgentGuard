const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const { once } = require('node:events');
const { approvals } = require('../approvals');

async function open(t, ask) {
  const channel = await approvals(ask);
  t.after(() => channel.dispose());
  const socket = net.connect(channel.port, '127.0.0.1');
  t.after(() => socket.destroy());
  await once(socket, 'connect');
  socket.write(channel.keys.slice(0, 64));
  const [proof] = await once(socket, 'data');
  assert.equal(proof.toString(), channel.keys.slice(64));
  return socket;
}

test('only explicit approval grants the displayed one-time request', async t => {
  const socket = await open(t, request => request.id === 'first' ? true : undefined);
  for (const [id, decision] of [['first', 'allow'], ['next', 'block']]) {
    socket.write(JSON.stringify({id, host:'example.org', method:'GET', hits:0}) + '\n');
    const [data] = await once(socket, 'data');
    assert.equal(data.toString(), id + ' ' + decision + '\n');
  }
});

test('invalid handshake closes without asking for approval', async t => {
  let calls = 0;
  const channel = await approvals(() => { calls++; });
  t.after(() => channel.dispose());
  const socket = net.connect(channel.port, '127.0.0.1');
  socket.write('x'.repeat(64));
  await once(socket, 'close');
  assert.equal(calls, 0);
});

test('a failed prompt blocks', async t => {
  const socket = await open(t, () => { throw new Error('window unavailable'); });
  socket.write(JSON.stringify({id:'one', host:'example.org', method:'GET', hits:0}) + '\n');
  const [data] = await once(socket, 'data');
  assert.equal(data.toString(), 'one block\n');
});
