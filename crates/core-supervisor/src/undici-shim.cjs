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
          outReq.on('error', reject);
          if (bodyBuf) outReq.write(bodyBuf);
          outReq.end();
        });
      }

      // HTTPS via HTTP CONNECT tunnel.
      return new Promise((resolve, reject) => {
        const port = target.port || 443;
        const connectReq = http.request({
          host: pUrl.hostname,
          port: pUrl.port || 80,
          method: 'CONNECT',
          path: `${target.hostname}:${port}`,
          headers: { host: `${target.hostname}:${port}` },
        });
        connectReq.on('connect', (res, socket) => {
          if (res.statusCode !== 200) {
            socket.destroy();
            return reject(new Error(`proxy CONNECT failed: ${res.statusCode}`));
          }
          const hostNoBrackets = target.hostname.replace(/^\[|\]$/g, '');
          const tlsOpts = { socket, host: hostNoBrackets, port: Number(port), ca: extraCa };
          if (net.isIP(hostNoBrackets) === 0) {
            tlsOpts.servername = hostNoBrackets;
          }
          const tlsSock = tls.connect(tlsOpts);
          const agent = new https.Agent({ keepAlive: false });
          agent.createConnection = () => tlsSock;
          const outReq = https.request(
            {
              host: target.hostname,
              port,
              path: target.pathname + target.search,
              method: req.method,
              headers,
              agent,
            },
            (upstreamRes) => resolve(toWebResponse(upstreamRes))
          );
          outReq.on('error', reject);
          if (bodyBuf) outReq.write(bodyBuf);
          outReq.end();
        });
        connectReq.on('error', reject);
        connectReq.end();
      });
    };

    function toWebResponse(nodeRes) {
      const { Readable } = require('node:stream');
      const webStream = Readable.toWeb(nodeRes);
      return new Response(webStream, {
        status: nodeRes.statusCode || 502,
        statusText: nodeRes.statusMessage || '',
        headers: nodeRes.headers,
      });
    }
  } catch (_) {
    // Never break host Node processes if preloading fails.
  }
})();
