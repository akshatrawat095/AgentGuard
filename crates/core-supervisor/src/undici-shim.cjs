// Preloaded via NODE_OPTIONS to ensure Node.js global fetch() routes through
// AgentGuard's HTTP(S) proxy on Node versions lacking NODE_USE_ENV_PROXY=1.
'use strict';
(function () {
  try {
    const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy ||
      process.env.HTTP_PROXY || process.env.http_proxy;
    if (!proxyUrl) return;

    const sym = Symbol.for('undici.globalDispatcher.1');
    const existing = globalThis[sym];
    if (existing && existing.constructor && existing.constructor.name === 'EnvHttpProxyAgent') {
      return;
    }

    // Node 22.21+ / 24+ natively handles NODE_USE_ENV_PROXY=1 via lazy EnvHttpProxyAgent.
    if (process.env.NODE_USE_ENV_PROXY === '1') {
      const [maj, min] = process.versions.node.split('.').map(Number);
      if (maj > 22 || (maj === 22 && min >= 21)) {
        return;
      }
    }

    // If undici is resolvable from the workspace, prefer its native EnvHttpProxyAgent.
    try {
      const undici = require('undici');
      if (undici && typeof undici.EnvHttpProxyAgent === 'function') {
        globalThis[sym] = new undici.EnvHttpProxyAgent();
        return;
      }
      if (undici && typeof undici.ProxyAgent === 'function') {
        globalThis[sym] = new undici.ProxyAgent(proxyUrl);
        return;
      }
    } catch (_) {}

    // Fallback for Node 18-22 where undici is internal-only: wrap globalThis.fetch
    // using node:http CONNECT + node:tls (inherits NODE_EXTRA_CA_CERTS automatically).
    if (typeof globalThis.fetch !== 'function') return;
    const origFetch = globalThis.fetch;
    const http = require('node:http');
    const https = require('node:https');
    const net = require('node:net');
    const tls = require('node:tls');
    const fs = require('node:fs');
    const { URL } = require('node:url');

    let extraCa;
    if (process.env.NODE_EXTRA_CA_CERTS) {
      try {
        const custom = fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS);
        extraCa = [...tls.rootCertificates, custom];
      } catch (_) {}
    }

    const noProxyList = (process.env.NO_PROXY || process.env.no_proxy || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    function shouldBypass(hostname) {
      const h = hostname.toLowerCase();
      return noProxyList.some((p) => p === '*' || h === p || (p.startsWith('.') && h.endsWith(p)) || h.endsWith('.' + p));
    }

    globalThis.fetch = async function agentguardProxiedFetch(input, init) {
      const req = new Request(input, init);
      let target;
      try {
        target = new URL(req.url);
      } catch (_) {
        return origFetch(input, init);
      }
      if ((target.protocol !== 'http:' && target.protocol !== 'https:') || shouldBypass(target.hostname)) {
        return origFetch(input, init);
      }

      const pUrl = new URL(
        target.protocol === 'https:'
          ? (process.env.HTTPS_PROXY || process.env.https_proxy || proxyUrl)
          : (process.env.HTTP_PROXY || process.env.http_proxy || proxyUrl)
      );

      const headers = {};
      req.headers.forEach((v, k) => { headers[k] = v; });
      const bodyBuf = req.body ? Buffer.from(await req.arrayBuffer()) : null;

      if (target.protocol === 'http:') {
        return new Promise((resolve, reject) => {
          if (req.signal && req.signal.aborted) {
            return reject(req.signal.reason || new DOMException('The operation was aborted.', 'AbortError'));
          }
          const outReq = http.request(
            {
              host: pUrl.hostname,
              port: pUrl.port || 80,
              method: req.method,
              path: target.toString(),
              headers: { ...headers, host: target.host },
            },
            (res) => resolve(toWebResponse(res))
          );
          const onAbort = () => {
            const err = (req.signal && req.signal.reason) || new DOMException('The operation was aborted.', 'AbortError');
            outReq.destroy(err);
            reject(err);
          };
          if (req.signal) req.signal.addEventListener('abort', onAbort, { once: true });
          outReq.on('error', (err) => {
            if (req.signal) req.signal.removeEventListener('abort', onAbort);
            reject(err);
          });
          outReq.on('close', () => {
            if (req.signal) req.signal.removeEventListener('abort', onAbort);
          });
          if (bodyBuf) outReq.write(bodyBuf);
          outReq.end();
        });
      }

      // HTTPS via HTTP CONNECT tunnel.
      return new Promise((resolve, reject) => {
        if (req.signal && req.signal.aborted) {
          return reject(req.signal.reason || new DOMException('The operation was aborted.', 'AbortError'));
        }
        let settled = false;
        let activeSocket = null;
        let activeTls = null;
        let outReq = null;
        const fail = (err) => {
          if (settled) return;
          settled = true;
          if (req.signal) req.signal.removeEventListener('abort', onAbort);
          if (activeTls) activeTls.destroy();
          if (activeSocket) activeSocket.destroy();
          reject(err);
        };
        const onAbort = () => {
          const err = (req.signal && req.signal.reason) || new DOMException('The operation was aborted.', 'AbortError');
          if (outReq) outReq.destroy(err);
          connectReq.destroy(err);
          fail(err);
        };
        if (req.signal) req.signal.addEventListener('abort', onAbort, { once: true });

        const port = target.port || 443;
        const connectReq = http.request({
          host: pUrl.hostname,
          port: pUrl.port || 80,
          method: 'CONNECT',
          path: `${target.hostname}:${port}`,
          headers: { host: `${target.hostname}:${port}` },
        });
        connectReq.on('connect', (res, socket) => {
          activeSocket = socket;
          socket.on('error', fail);
          if (res.statusCode !== 200) {
            return fail(new Error(`proxy CONNECT failed: ${res.statusCode}`));
          }
          const hostNoBrackets = target.hostname.replace(/^\[|\]$/g, '');
          const tlsOpts = { socket, host: hostNoBrackets, port: Number(port), ca: extraCa };
          if (net.isIP(hostNoBrackets) === 0) {
            tlsOpts.servername = hostNoBrackets;
          }
          const tlsSock = tls.connect(tlsOpts);
          activeTls = tlsSock;
          tlsSock.on('error', fail);
          const agent = new https.Agent({ keepAlive: false });
          agent.createConnection = () => tlsSock;
          outReq = https.request(
            {
              host: target.hostname,
              port,
              path: target.pathname + target.search,
              method: req.method,
              headers,
              agent,
            },
            (upstreamRes) => {
              if (settled) return;
              settled = true;
              if (req.signal) req.signal.removeEventListener('abort', onAbort);
              resolve(toWebResponse(upstreamRes));
            }
          );
          outReq.on('error', fail);
          if (bodyBuf) outReq.write(bodyBuf);
          outReq.end();
        });
        connectReq.on('error', fail);
        connectReq.end();
      });
    };

    function toWebResponse(nodeRes) {
      const status = nodeRes.statusCode || 502;
      // Fetch Response throws TypeError if given a body for null-body statuses (1xx, 204, 205, 304).
      const nullBody = status === 204 || status === 205 || status === 304 || (status >= 100 && status < 200);
      if (nullBody) {
        nodeRes.resume();
        return new Response(null, {
          status,
          statusText: nodeRes.statusMessage || '',
          headers: nodeRes.headers,
        });
      }
      const { Readable } = require('node:stream');
      const webStream = Readable.toWeb(nodeRes);
      return new Response(webStream, {
        status,
        statusText: nodeRes.statusMessage || '',
        headers: nodeRes.headers,
      });
    }
  } catch (_) {
    // Never break host Node processes if preloading fails.
  }
})();
