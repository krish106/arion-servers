'use strict';

const http = require('node:http');

const PORT = Number(process.env.PORT || 3000);
const RELAY_TOKEN = String(process.env.RELAY_TOKEN || '').trim();
const VPNGATE_URL = 'https://www.vpngate.net/api/iphone/';
const UPSTREAM_TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS || 20000);

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0];

  if (req.method === 'HEAD') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end();
    return;
  }

  if (req.method !== 'GET') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
    return;
  }

  if (urlPath === '/health') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(JSON.stringify({ status: 'success', ok: true, service: 'arion-relay' }));
    return;
  }

  if (urlPath !== '/' && urlPath !== '/vpngate') {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }

  if (RELAY_TOKEN) {
    const provided = String(req.headers['x-relay-token'] || '');
    if (provided !== RELAY_TOKEN) {
      res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Unauthorized');
      return;
    }
  }

  try {
    const upstream = await fetch(VPNGATE_URL, {
      headers: {
        'User-Agent': 'ArionVPN-Render-Relay/1.0 (+https://kzovalabs.com)',
        Accept: 'text/csv,text/plain,*/*',
      },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (!upstream.ok) {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(`Upstream ${upstream.status}`);
      return;
    }

    const csv = await upstream.text();
    const headLower = csv.trimStart().slice(0, 64).toLowerCase();
    if (!csv.includes('*vpn_servers') || headLower.startsWith('<!doctype') || headLower.startsWith('<html')) {
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Invalid upstream CSV payload');
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(csv);
  } catch (err) {
    res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(err?.message || 'Relay fetch failed');
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[ArionRelay] Listening on 0.0.0.0:${PORT}`);
});
