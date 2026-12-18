const net = require('node:net');
const { randomBytes, timingSafeEqual } = require('node:crypto');
const { once } = require('node:events');

// Each launched task receives one connection. There is no persistent listener
// and the response is valid only for the displayed approval ID.
async function approvals(ask) {
  const keys = randomBytes(64).toString('hex');
  let connected;
  const clients = new Set();
  const server = net.createServer(socket => {
    clients.add(socket);
    socket.setTimeout(5000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('close', () => clients.delete(socket));
    let buffer = Buffer.alloc(0);
    let busy = false;
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 8192 || busy) return socket.destroy();
      if (connected !== socket) {
        if (buffer.length < 64) return;
        if (connected || buffer.length !== 64 ||
            !timingSafeEqual(buffer, Buffer.from(keys.slice(0, 64)))) return socket.destroy();
        connected = socket;
        server.close();
        clearTimeout(expiry);
        for (const client of clients) if (client !== socket) client.destroy();
        socket.setTimeout(0);
        socket.write(keys.slice(64));
        buffer = Buffer.alloc(0);
        return;
      }
      if (!buffer.includes(10)) return;
      let request;
      try {
        request = JSON.parse(buffer.toString());
      } catch {
        return socket.destroy();
      }
      buffer = Buffer.alloc(0);
      if (!request || !/^[a-zA-Z0-9_-]{1,128}$/.test(request.id) ||
          typeof request.host !== 'string' || !/^[a-zA-Z0-9.:\[\]_-]{1,260}$/.test(request.host) ||
          !/^[A-Z]{1,20}$/.test(request.method) || !Number.isSafeInteger(request.hits)) {
        return socket.destroy();
      }
      busy = true;
      const reply = allow => {
        if (!socket.destroyed) socket.write(request.id + (allow === true ? ' allow\n' : ' block\n'));
        busy = false;
      };
      Promise.resolve().then(() => ask(request)).then(reply, () => reply(false));
    });
  });
  function dispose() {
    clearTimeout(expiry);
    if (server.listening) server.close();
    for (const client of clients) client.destroy();
  }
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const expiry = setTimeout(dispose, 60000);
  expiry.unref();
  return { port: server.address().port, keys, dispose };
}

module.exports = { approvals };
