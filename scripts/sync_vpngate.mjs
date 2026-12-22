#!/usr/bin/env node
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CSV_OUTPUT_PATH = path.join(ROOT_DIR, 'vpngate_slice.csv');
const JSON_OUTPUT_PATH = path.join(ROOT_DIR, 'servers.json');

const VPNGATE_URL = 'https://www.vpngate.net/api/iphone/';
const REQUEST_TIMEOUT_MS = 25000;
const TCP_PROBE_TIMEOUT_MS = 1200;
const MAX_DEAD_DROP_SERVERS = 60;
const MAX_PER_COUNTRY = 20;
const MAX_PER_SUBNET24 = 4;
const MAX_DEAD_DROP_BYTES = 1800 * 1024;
const MIN_VALID_ROWS = 25;

const BLOCKED_COUNTRIES = new Set([
  'Russian Federation',
  'Viet Nam',
  'Romania',
]);

const FORBIDDEN_OPENVPN_DIRECTIVES = new Set([
  'up',
  'down',
  'route-up',
  'ipchange',
  'client-connect',
  'client-disconnect',
  'learn-address',
  'auth-user-pass-verify',
  'tls-verify',
  'script-security',
  'plugin',
  'management',
  'setenv',
]);

const INLINE_PATH_DIRECTIVES = new Set([
  'ca',
  'cert',
  'key',
  'tls-auth',
  'tls-crypt',
  'tls-crypt-v2',
  'dh',
  'extra-certs',
  'secret',
  'pkcs12',
]);

const ALLOWED_OPENVPN_BLOCKS = new Set([
  'ca',
  'cert',
  'key',
  'tls-auth',
  'tls-crypt',
  'tls-crypt-v2',
  'dh',
  'extra-certs',
  'secret',
  'connection',
]);

function getFlagEmoji(countryCode) {
  if (!countryCode || typeof countryCode !== 'string' || countryCode.length !== 2) {
    return '\u{1F310}';
  }
  const code = countryCode.toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return '\u{1F310}';
  return String.fromCodePoint(
    code.codePointAt(0) + 127397,
    code.codePointAt(1) + 127397,
  );
}

function getSubnet24(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return ip;
  return `${parts[0]}.${parts[1]}.${parts[2]}`;
}

function parseCsvLine(line) {
  const fields = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields;
}

function parseVpnGateCsv(csvText) {
  const lines = csvText.replace(/^\uFEFF/, '').split(/\r?\n/);
  const headerIdx = lines.findIndex((line) => line.startsWith('#HostName,'));
  if (headerIdx < 0) {
    throw new Error('VPNGate CSV header (#HostName,...) not found');
  }

  const headers = parseCsvLine(lines[headerIdx]);
  const records = [];

  for (let i = headerIdx + 1; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line === '*') continue;
    const cols = parseCsvLine(line);
    if (cols.length < headers.length - 1) continue;
    const row = {};
    for (let j = 0; j < headers.length; j += 1) {
      row[headers[j]] = cols[j] ?? '';
    }
    records.push(row);
  }
  return records;
}

function sanitizeOpenVpnConfig(rawConfig) {
  if (typeof rawConfig !== 'string' || !rawConfig.trim() || rawConfig.length > 262144) {
    return null;
  }
  const lines = rawConfig.split(/\r?\n/);
  if (lines.length > 4000) return null;

  const safeLines = [];
  let openBlockTag = null;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (openBlockTag !== null) {
      if (trimmed.toLowerCase() === `</${openBlockTag}>`) {
        openBlockTag = null;
        safeLines.push(line);
        continue;
      }
      if (openBlockTag !== 'connection') {
        safeLines.push(line);
        continue;
      }
    }

    if (trimmed.startsWith('<') && trimmed.endsWith('>') && !trimmed.startsWith('</')) {
      if (openBlockTag !== null) return null;
      const tag = trimmed.slice(1, -1).trim().toLowerCase();
      if (!ALLOWED_OPENVPN_BLOCKS.has(tag)) return null;
      openBlockTag = tag;
      safeLines.push(line);
      continue;
    }

    // Strip verbose comment headers in emergency servers.json to stay compact (< 2 MB)
    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }

    const parts = trimmed.split(/\s+/);
    const directive = parts[0].toLowerCase().replace(/^--/, '');
    if (FORBIDDEN_OPENVPN_DIRECTIVES.has(directive)) {
      continue;
    }
    if (INLINE_PATH_DIRECTIVES.has(directive)) {
      const targetArg = (parts[1] || '').toLowerCase();
      if (targetArg && targetArg !== '[inline]') continue;
    }
    if (directive === 'auth-user-pass' && parts.length > 1) {
      safeLines.push('auth-user-pass');
      continue;
    }
    safeLines.push(line);
  }

  if (openBlockTag !== null) return null;
  return safeLines.join('\n');
}

function calculateReliabilityScore(record) {
  let score = 50;
  const speed = parseInt(record.Speed, 10) || 0;
  const ping = parseInt(record.Ping, 10) || 0;
  const uptime = parseInt(record.Uptime, 10) || 0;
  const sessions = parseInt(record.NumVpnSessions, 10) || 0;

  if (speed >= 50_000_000) score += 20;
  else if (speed >= 20_000_000) score += 15;
  else if (speed >= 5_000_000) score += 10;
  else if (speed < 1_000_000) score -= 15;

  if (ping > 0 && ping < 40) score += 15;
  else if (ping >= 40 && ping < 80) score += 10;
  else if (ping >= 150) score -= 10;

  if (uptime > 86_400_000) score += 10;
  else if (uptime > 3_600_000) score += 5;

  if (sessions > 100 && speed < 10_000_000) score -= 15;
  else if (sessions > 50) score -= 5;

  return Math.max(0, Math.min(100, score));
}

function toServerObject(record) {
  const ip = String(record.IP || '').trim();
  if (!net.isIP(ip) || !record.OpenVPN_ConfigData_Base64) return null;

  let configText = '';
  try {
    configText = Buffer.from(record.OpenVPN_ConfigData_Base64, 'base64').toString('utf-8');
  } catch {
    return null;
  }

  const sanitized = sanitizeOpenVpnConfig(configText);
  if (!sanitized) return null;

  let protocol = 'udp';
  let remotePort = null;
  const protoMatch = sanitized.match(/^proto\s+(tcp|udp)\b/im);
  if (protoMatch) protocol = protoMatch[1].toLowerCase();
  const remoteMatch = sanitized.match(
    /^remote\s+\S+\s+(\d+)(?:\s+(tcp|udp)(?:-[^\s]+)?)?/im,
  );
  if (remoteMatch) {
    remotePort = parseInt(remoteMatch[1], 10);
    if (remoteMatch[2]) protocol = remoteMatch[2].toLowerCase();
  }

  const hostName = record['#HostName'] || '';
  const isPublicVpn = hostName.startsWith('public-vpn');
  const sessions = parseInt(record.NumVpnSessions, 10) || 0;
  const speed = parseInt(record.Speed, 10) || 0;
  const uptime = parseInt(record.Uptime, 10) || 0;
  const pingMs = parseInt(record.Ping, 10) || 0;
  const speedMbps = Math.max(speed / 1_000_000, 1);
  const isVip = speed >= 30_000_000 && uptime >= 86_400_000 && pingMs > 0 && pingMs <= 120;
  const load = Math.min(95, Math.max(5, Math.floor((sessions / Math.max(speedMbps / 5, 1)) * 10)));
  const isGaming = pingMs > 0 && pingMs <= 75;
  const isStreaming = speed >= 20_000_000 && load <= 50;

  const rawCountryCode = String(record.CountryShort || '').toUpperCase();
  let country = String(record.CountryLong || '').trim();
  let city = country;

  if (BLOCKED_COUNTRIES.has(country)) return null;

  if (rawCountryCode === 'JP' || country.toLowerCase().includes('japan')) {
    country = 'Japan';
    city = 'Tokyo';
  } else if (rawCountryCode === 'KR' || country.toLowerCase().includes('korea')) {
    country = 'South Korea';
    city = 'Seoul';
  } else if (rawCountryCode === 'US' || country.toLowerCase().includes('united states')) {
    country = 'United States';
    city = 'Los Angeles';
  } else if (rawCountryCode === 'SG' || country.toLowerCase().includes('singapore')) {
    country = 'Singapore';
    city = 'Singapore';
  } else if (rawCountryCode === 'GB' || country.toLowerCase().includes('united kingdom')) {
    country = 'United Kingdom';
    city = 'London';
  } else if (rawCountryCode === 'DE' || country.toLowerCase().includes('germany')) {
    country = 'Germany';
    city = 'Frankfurt';
  }

  return {
    id: ip,
    source: 'vpngate',
    country,
    city,
    countryCode: rawCountryCode,
    flagEmoji: getFlagEmoji(rawCountryCode),
    ipAddress: ip,
    load,
    pingMs,
    speed,
    uptime,
    reliability: calculateReliabilityScore(record),
    isPremium: isVip,
    isVip,
    isGaming,
    isStreaming,
    isPublicVpn,
    openVpnConfigBase64: Buffer.from(sanitized, 'utf-8').toString('base64'),
    protocol,
    remotePort,
  };
}

function probeTcpAlive(ip, port, timeoutMs = TCP_PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    if (!ip || !port || port < 1 || port > 65535) {
      resolve(false);
      return;
    }
    let settled = false;
    const done = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    const socket = net.createConnection({ host: ip, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

async function fetchVpnGateFeed() {
  let lastErr;
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      const resp = await fetch(VPNGATE_URL, {
        headers: {
          Accept: 'text/plain,text/csv,*/*',
          'User-Agent': 'Mozilla/5.0 (compatible; ArionFeedSync/1.0)',
        },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} ${resp.statusText}`);
      }
      const text = await resp.text();
      if (!text || text.length < 4096) {
        throw new Error(`Response too small (${text?.length || 0} bytes)`);
      }
      const trimmedLower = text.trimStart().slice(0, 64).toLowerCase();
      if (trimmedLower.startsWith('<!doctype') || trimmedLower.startsWith('<html')) {
        throw new Error('Unexpected HTML response instead of CSV');
      }
      return text;
    } catch (err) {
      lastErr = err;
      if (attempt < 2) {
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  }
  throw lastErr;
}

async function selectDeadDropServers(candidates) {
  // Prioritize stealth TCP:443 & diverse high-reliability nodes
  const scored = [...candidates].sort((a, b) => {
    const a443 = a.protocol === 'tcp' && a.remotePort === 443 ? 1 : 0;
    const b443 = b.protocol === 'tcp' && b.remotePort === 443 ? 1 : 0;
    if (a443 !== b443) return b443 - a443;
    if (b.reliability !== a.reliability) return b.reliability - a.reliability;
    return b.speed - a.speed;
  });

  // Deduplicate and apply balanced caps before live TCP probing
  const shortlist = [];
  const seenIps = new Set();
  const countryCounts = new Map();
  const subnetCounts = new Map();

  for (const s of scored) {
    if (seenIps.has(s.ipAddress)) continue;
    const cCount = countryCounts.get(s.countryCode) || 0;
    const sub = getSubnet24(s.ipAddress);
    const sCount = subnetCounts.get(sub) || 0;
    if (cCount >= MAX_PER_COUNTRY + 4 || sCount >= MAX_PER_SUBNET24 + 1) continue;
    seenIps.add(s.ipAddress);
    countryCounts.set(s.countryCode, cCount + 1);
    subnetCounts.set(sub, sCount + 1);
    shortlist.push(s);
    if (shortlist.length >= 120) break;
  }

  // Probe TCP ports in batches of 20 so dead-drop only lists live nodes
  const live = [];
  for (let i = 0; i < shortlist.length; i += 20) {
    const batch = shortlist.slice(i, i + 20);
    const results = await Promise.all(
      batch.map(async (srv) => {
        if (srv.protocol === 'udp' || !srv.remotePort) return { srv, ok: true };
        const ok = await probeTcpAlive(srv.ipAddress, srv.remotePort);
        return { srv, ok };
      }),
    );
    for (const r of results) {
      if (r.ok) live.push(r.srv);
    }
  }

  const finalCountry = new Map();
  const finalSubnet = new Map();
  const selected = [];
  for (const srv of live) {
    const cCount = finalCountry.get(srv.countryCode) || 0;
    const sub = getSubnet24(srv.ipAddress);
    const sCount = finalSubnet.get(sub) || 0;
    if (cCount >= MAX_PER_COUNTRY || sCount >= MAX_PER_SUBNET24) continue;
    finalCountry.set(srv.countryCode, cCount + 1);
    finalSubnet.set(sub, sCount + 1);
    selected.push(srv);
    if (selected.length >= MAX_DEAD_DROP_SERVERS) break;
  }

  return selected;
}

async function main() {
  console.log('[Sync] Fetching VPNGate CSV from', VPNGATE_URL);
  const rawCsv = await fetchVpnGateFeed();
  const records = parseVpnGateCsv(rawCsv);
  const parsed = records.map(toServerObject).filter(Boolean);

  console.log(`[Sync] Parsed ${records.length} CSV rows -> ${parsed.length} valid servers`);
  if (parsed.length < MIN_VALID_ROWS) {
    throw new Error(`Too few valid servers (${parsed.length} < ${MIN_VALID_ROWS}); aborting write`);
  }

  const deadDropServers = await selectDeadDropServers(parsed);
  if (deadDropServers.length < 10) {
    throw new Error(`Too few live dead-drop servers (${deadDropServers.length}); aborting write`);
  }

  // Enforce < 2 MB dead-drop limit required by Android client
  const payloadObj = {
    success: true,
    count: deadDropServers.length,
    updatedAt: new Date().toISOString(),
    data: deadDropServers,
  };
  let jsonText = JSON.stringify(payloadObj, null, 2);
  while (Buffer.byteLength(jsonText, 'utf-8') > MAX_DEAD_DROP_BYTES && payloadObj.data.length > 10) {
    payloadObj.data.pop();
    payloadObj.count = payloadObj.data.length;
    jsonText = JSON.stringify(payloadObj, null, 2);
  }

  const normalizedCsv = rawCsv.replace(/\r\n/g, '\n').trimEnd() + '\n';
  await fs.writeFile(CSV_OUTPUT_PATH, normalizedCsv, 'utf-8');
  await fs.writeFile(JSON_OUTPUT_PATH, jsonText + '\n', 'utf-8');

  console.log(
    `[Sync] Wrote vpngate_slice.csv (${(Buffer.byteLength(normalizedCsv) / 1024).toFixed(1)} KB, ${parsed.length} valid rows) and servers.json (${(Buffer.byteLength(jsonText) / 1024).toFixed(1)} KB, ${payloadObj.count} live servers)`,
  );
}

main().catch((err) => {
  console.error('[Sync] Fatal error:', err.message);
  process.exit(1);
});
