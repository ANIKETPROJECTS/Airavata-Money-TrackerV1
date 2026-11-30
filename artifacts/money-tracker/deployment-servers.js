import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { Client } = require('ssh2');
const connectionTimeoutMs = 10_000;
const maxServers = 25;
const maxProbeOutput = 12_000;
const pendingTestLifetimeMs = 10 * 60 * 1000;
const outgoingIpCacheMs = 5 * 60 * 1000;
const probeScript = [
  'set +e',
  'printf "AMS_HOSTNAME\\t"',
  'hostname 2>/dev/null || uname -n',
  'printf "AMS_OS\\t"',
  'if [ -r /etc/os-release ]; then . /etc/os-release; printf "%s\\n" "${PRETTY_NAME:-Linux}"; else uname -s; fi',
  'for tool in node npm git pm2; do',
  '  if command -v "$tool" >/dev/null 2>&1; then',
  '    version=$("$tool" --version 2>&1 | head -n 1)',
  '    printf "AMS_TOOL_%s\\t%s\\n" "$tool" "$version"',
  '  else',
  '    printf "AMS_TOOL_%s\\tNot installed\\n" "$tool"',
  '  fi',
  'done',
  'exit 0'
].join('\n');

const blockedIpv4Ranges = new BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([address, prefix]) => blockedIpv4Ranges.addSubnet(address, prefix, 'ipv4'));
const blockedIpv6Ranges = new BlockList();
[
  ['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b:1::', 48],
  ['100::', 64], ['2001::', 23], ['2001:db8::', 32], ['2002::', 16],
  ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]
].forEach(([address, prefix]) => blockedIpv6Ranges.addSubnet(address, prefix, 'ipv6'));

const pendingTests = new Map();
const testRequestTimes = new Map();
let outgoingIpCache = { ip: '', expiresAt: 0 };

function validDateTime(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

function validFingerprint(value) {
  return value === '' || (typeof value === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(value));
}

function validSecretEnvelope(value) {
  if (!value || typeof value !== 'object') return false;
  const validEncoded = (part, bytes) => {
    if (typeof part !== 'string' || !part) return false;
    const decoded = Buffer.from(part, 'base64url');
    return decoded.length === bytes && decoded.toString('base64url') === part;
  };
  return validEncoded(value.iv, 12)
    && validEncoded(value.tag, 16)
    && typeof value.ciphertext === 'string'
    && value.ciphertext.length > 0 && value.ciphertext.length <= 50_000;
}

export function validDeploymentServerRecord(server) {
  const test = server?.lastTest;
  const validTest = test === null || Boolean(test && typeof test === 'object'
    && ['connected', 'failed'].includes(test.status)
    && validDateTime(test.testedAt)
    && typeof test.message === 'string' && test.message.length <= 500
    && (test.hostname === null || (typeof test.hostname === 'string' && test.hostname.length <= 255))
    && (test.os === null || (typeof test.os === 'string' && test.os.length <= 255))
    && test.software && typeof test.software === 'object'
    && ['node', 'npm', 'git', 'pm2'].every(name => typeof test.software[name] === 'string' && test.software[name].length <= 120)
    && (test.responseTimeMs === null || (Number.isInteger(test.responseTimeMs) && test.responseTimeMs >= 0 && test.responseTimeMs <= 60_000)));
  return Boolean(server && typeof server === 'object'
    && typeof server.id === 'string' && server.id.length > 0 && server.id.length <= 100
    && typeof server.name === 'string' && server.name.trim() && server.name.length <= 100
    && typeof server.host === 'string' && server.host.length <= 253
    && Number.isInteger(server.port) && server.port >= 1 && server.port <= 65535
    && typeof server.username === 'string' && server.username.length > 0 && server.username.length <= 64
    && ['password', 'privateKey'].includes(server.authType)
    && validSecretEnvelope(server.credential)
    && validFingerprint(server.hostKeyFingerprint)
    && validTest
    && validDateTime(server.createdAt)
    && validDateTime(server.updatedAt)
    && ['password', 'privateKey', 'secret', 'sshPassword', 'sshPrivateKey'].every(field => !(field in server)));
}

function cleanText(value, maxLength) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (trimmed.length > maxLength || /[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  return trimmed;
}

function parseServerFields(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const name = cleanText(body.name, 100);
  const host = cleanText(body.host, 253);
  const username = cleanText(body.username, 64);
  const rawPort = body.port === '' || body.port === undefined || body.port === null ? 22 : body.port;
  const port = typeof rawPort === 'number' ? rawPort
    : typeof rawPort === 'string' && /^\d{1,5}$/.test(rawPort) ? Number(rawPort) : NaN;
  const authType = body.authType;
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!name || !host || host.includes('%') || !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(username)
      || !Number.isInteger(port) || port < 1 || port > 65535
      || !['password', 'privateKey'].includes(authType)
      || secret.length > 32_000) return null;
  return { name, host, port, username, authType, secret };
}

export function isPublicAddress(address, family = isIP(address)) {
  if (family !== 4 && family !== 6) return false;
  return family === 4
    ? !blockedIpv4Ranges.check(address, 'ipv4')
    : !blockedIpv6Ranges.check(address, 'ipv6');
}

async function resolvePublicTarget(host) {
  const family = isIP(host);
  let addresses;
  if (family) {
    addresses = [{ address: host, family }];
  } else {
    if (!/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))+$/.test(host)) {
      const error = new Error('Enter a valid public IP address or DNS hostname.');
      error.code = 'ERR_INVALID_HOST';
      throw error;
    }
    addresses = await lookup(host, { all: true, verbatim: true });
  }
  if (!addresses.length || addresses.some(item => !isPublicAddress(item.address, item.family))) {
    const error = new Error('Only publicly routable VPS addresses can be tested from this page.');
    error.code = 'ERR_NON_PUBLIC_HOST';
    throw error;
  }
  return addresses[0].address;
}

function shellQuote(value) {
  return "'" + value.replace(/'/g, "'\\''") + "'";
}

function parseProbeOutput(output, responseTimeMs, fingerprint) {
  const values = {};
  for (const line of output.split(/\r?\n/)) {
    const separator = line.indexOf('\t');
    if (separator < 0) continue;
    values[line.slice(0, separator)] = line.slice(separator + 1).trim().slice(0, 255);
  }
  const hostname = values.AMS_HOSTNAME || '';
  const os = values.AMS_OS || '';
  if (!hostname || !os) throw new Error('SSH connected, but the VPS did not return its hostname and operating system.');
  return {
    hostname,
    os,
    software: {
      node: values.AMS_TOOL_node || 'Not installed',
      npm: values.AMS_TOOL_npm || 'Not installed',
      git: values.AMS_TOOL_git || 'Not installed',
      pm2: values.AMS_TOOL_pm2 || 'Not installed'
    },
    responseTimeMs,
    fingerprint
  };
}

function runSshProbe(fields, hostKeyFingerprint = '') {
  return resolvePublicTarget(fields.host).then(host => new Promise((resolve, reject) => {
    const client = new Client();
    const startedAt = Date.now();
    let fingerprint = '';
    let hostKeyChanged = false;
    let settled = false;
    let output = '';
    let stderr = '';
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      client.end();
      if (error) {
        if (hostKeyChanged) {
          const changed = new Error('Host key changed. The VPS may have been replaced or the connection may be intercepted; verify the server identity before trusting a new key.');
          changed.code = 'ERR_HOST_KEY_CHANGED';
          reject(changed);
        } else reject(error);
        return;
      }
      try {
        resolve(parseProbeOutput(output, Date.now() - startedAt, fingerprint));
      } catch (parseError) {
        reject(parseError);
      }
    };
    const timer = setTimeout(() => {
      const error = new Error('Connection timed out after 10 seconds.');
      error.code = 'ETIMEDOUT';
      finish(error);
    }, connectionTimeoutMs);
    client.on('error', error => finish(error));
    client.on('ready', () => {
      client.exec(`bash -lc ${shellQuote(probeScript)}`, { pty: false }, (error, stream) => {
        if (error) return finish(error);
        stream.on('data', chunk => {
          output += chunk.toString('utf8');
          if (output.length + stderr.length > maxProbeOutput) {
            const tooMuch = new Error('The VPS returned more information than expected.');
            tooMuch.code = 'ERR_PROBE_OUTPUT';
            finish(tooMuch);
          }
        });
        stream.stderr.on('data', chunk => {
          stderr += chunk.toString('utf8');
          if (output.length + stderr.length > maxProbeOutput) {
            const tooMuch = new Error('The VPS returned more information than expected.');
            tooMuch.code = 'ERR_PROBE_OUTPUT';
            finish(tooMuch);
          }
        });
        stream.once('close', (code) => {
          if (settled) return;
          if (code !== 0) {
            const error = new Error(stderr.trim().slice(0, 300) || `The VPS probe exited with status ${code}.`);
            error.code = 'ERR_PROBE_COMMAND';
            finish(error);
            return;
          }
          finish(null, true);
        });
      });
    });
    try {
      client.connect({
        host,
        port: fields.port,
        username: fields.username,
        ...(fields.authType === 'password' ? { password: fields.secret } : { privateKey: fields.secret }),
        readyTimeout: connectionTimeoutMs,
        keepaliveInterval: 5000,
        keepaliveCountMax: 1,
        hostVerifier: encodedKey => {
          try {
            const key = Buffer.isBuffer(encodedKey) ? encodedKey : Buffer.from(encodedKey, 'base64');
            fingerprint = `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}`;
            if (hostKeyFingerprint && fingerprint !== hostKeyFingerprint) {
              hostKeyChanged = true;
              return false;
            }
            return true;
          } catch {
            return false;
          }
        }
      });
    } catch (error) {
      finish(error);
    }
  }));
}

function mappedConnectionError(error) {
  if (error?.code === 'ERR_HOST_KEY_CHANGED') return error.message;
  if (error?.code === 'ERR_NON_PUBLIC_HOST' || error?.code === 'ERR_INVALID_HOST') return error.message;
  if (error?.code === 'ECONNREFUSED') return 'Connection refused. Check that SSH is running and the port is correct.';
  if (['ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EAI_AGAIN', 'ENOTFOUND', 'EADDRNOTAVAIL'].includes(error?.code)) {
    return 'Connection timed out or the host is unreachable. Check the IP address and VPS firewall.';
  }
  if (/authentication|all configured authentication methods failed|permission denied/i.test(error?.message || '')) {
    return 'Authentication failed. Check the username, password, or private key.';
  }
  return String(error?.message || 'Unknown SSH error.').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 500);
}

function testRecord(status, message, details = null) {
  return {
    status,
    testedAt: new Date().toISOString(),
    message: String(message).slice(0, 500),
    hostname: details?.hostname || null,
    os: details?.os || null,
    software: details?.software || { node: '—', npm: '—', git: '—', pm2: '—' },
    responseTimeMs: Number.isInteger(details?.responseTimeMs) ? details.responseTimeMs : null
  };
}

function publicServer(server) {
  return {
    id: server.id,
    name: server.name,
    host: server.host,
    port: server.port,
    username: server.username,
    authType: server.authType,
    credentialConfigured: Boolean(server.credential),
    hostKeyFingerprint: server.hostKeyFingerprint,
    lastTest: server.lastTest,
    createdAt: server.createdAt,
    updatedAt: server.updatedAt
  };
}

function connectionDigest(fields) {
  return createHash('sha256')
    .update([fields.host, fields.port, fields.username, fields.authType, fields.secret].join('\0'))
    .digest('hex');
}

function rememberSuccessfulTest(sessionId, fields, result) {
  const now = Date.now();
  for (const [token, pending] of pendingTests) {
    if (pending.expiresAt <= now) pendingTests.delete(token);
  }
  const testToken = randomUUID();
  pendingTests.set(testToken, {
    sessionId,
    expiresAt: now + pendingTestLifetimeMs,
    digest: connectionDigest(fields),
    fingerprint: result.fingerprint,
    lastTest: testRecord('connected', 'Connected successfully', result)
  });
  return { testToken, ...pendingTests.get(testToken) };
}

function consumePendingTest(token, sessionId, fields) {
  if (typeof token !== 'string' || !token) return null;
  const pending = pendingTests.get(token);
  if (!pending) return null;
  pendingTests.delete(token);
  if (pending.sessionId !== sessionId || pending.expiresAt <= Date.now()
      || pending.digest !== connectionDigest(fields)) return null;
  return pending;
}

function encryptServerSecret(serverId, secret, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`deployment-server:${serverId}`, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return { iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url'), ciphertext: ciphertext.toString('base64url') };
}

function decryptServerSecret(serverId, envelope, key) {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64url'));
  decipher.setAAD(Buffer.from(`deployment-server:${serverId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64url'));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64url')),
    decipher.final()
  ]).toString('utf8');
}

function deriveServerKey(store, password, deriveKey) {
  if (!store.credentialsVaultSalt) store.credentialsVaultSalt = randomBytes(16).toString('base64url');
  return deriveKey(password, Buffer.from(store.credentialsVaultSalt, 'base64url'));
}

function readServerSecret(server, key) {
  return decryptServerSecret(server.id, server.credential, key);
}

function buildServerRecord(fields, credential, id = randomUUID(), prior = null, fingerprint = '') {
  const now = new Date().toISOString();
  return {
    id,
    name: fields.name,
    host: fields.host,
    port: fields.port,
    username: fields.username,
    authType: fields.authType,
    credential,
    hostKeyFingerprint: prior?.hostKeyFingerprint || fingerprint,
    lastTest: prior?.lastTest || null,
    createdAt: prior?.createdAt || now,
    updatedAt: now
  };
}

function checkTestRateLimit(sessionId) {
  const now = Date.now();
  const recent = (testRequestTimes.get(sessionId) || []).filter(time => now - time < 5 * 60 * 1000);
  if (recent.length >= 20) return false;
  recent.push(now);
  testRequestTimes.set(sessionId, recent);
  return true;
}

function sessionIdFor(req, readSession) {
  return readSession(req)?.id || '';
}

async function outgoingPublicIp() {
  if (outgoingIpCache.ip && outgoingIpCache.expiresAt > Date.now()) return outgoingIpCache.ip;
  const response = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error('The public IP lookup service did not respond.');
  const ip = (await response.text()).trim();
  if (!isIP(ip)) throw new Error('The public IP lookup service returned an invalid address.');
  outgoingIpCache = { ip, expiresAt: Date.now() + outgoingIpCacheMs };
  return ip;
}

export function registerDeploymentServerRoutes(app, dependencies) {
  const { requireLogin, readStore, save, credentialsVaultPassword, deriveKey, readSession } = dependencies;
  app.use('/api/deployment-servers', requireLogin);

  app.get('/api/deployment-servers/outgoing-ip', async (_req, res) => {
    try {
      res.json({ ip: await outgoingPublicIp() });
    } catch (error) {
      res.status(503).json({ error: error.message || 'Could not determine the backend public IP.' });
    }
  });

  app.get('/api/deployment-servers', (_req, res) => {
    res.json(readStore().deploymentServers.map(publicServer));
  });

  app.post('/api/deployment-servers/test-connection', async (req, res) => {
    const fields = parseServerFields(req.body);
    if (!fields) return res.status(400).json({ error: 'Check the server name, public host, username, SSH port, authentication type, and credential.' });
    const sessionId = sessionIdFor(req, readSession);
    if (!checkTestRateLimit(sessionId)) return res.status(429).json({ error: 'Too many connection tests. Wait five minutes and try again.' });
    const store = readStore();
    const existing = req.body.serverId
      ? store.deploymentServers.find(server => server.id === req.body.serverId)
      : null;
    if (req.body.serverId && !existing) return res.status(404).json({ error: 'Server not found.' });

    let key;
    let recordsSavedConnection = false;
    try {
      let secret = fields.secret;
      if (!secret && existing && fields.authType === existing.authType) {
        key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
        secret = readServerSecret(existing, key);
      }
      if (!secret) return res.status(400).json({ error: 'Enter a password or private key to test this connection.' });
      recordsSavedConnection = Boolean(existing && !fields.secret
        && fields.host === existing.host && fields.port === existing.port
        && fields.username === existing.username && fields.authType === existing.authType);
      const result = await runSshProbe({ ...fields, secret }, existing?.hostKeyFingerprint || '');
      const message = 'Connected successfully';
      const lastTest = testRecord('connected', message, result);
      if (recordsSavedConnection) {
        existing.hostKeyFingerprint ||= result.fingerprint;
        existing.lastTest = lastTest;
        existing.updatedAt = new Date().toISOString();
        await save(store);
        return res.json({ ...lastTest, hostKeyFingerprint: existing.hostKeyFingerprint });
      }
      const pending = rememberSuccessfulTest(sessionId, { ...fields, secret }, result);
      return res.json({ ...lastTest, hostKeyFingerprint: result.fingerprint, testToken: pending.testToken });
    } catch (error) {
      if (recordsSavedConnection) {
        existing.lastTest = testRecord('failed', mappedConnectionError(error));
        existing.updatedAt = new Date().toISOString();
        await save(store);
      }
      res.status(400).json({ error: mappedConnectionError(error) });
    } finally {
      if (key) key.fill(0);
    }
  });

  app.post('/api/deployment-servers/test-all', async (req, res) => {
    const store = readStore();
    if (store.deploymentServers.length > maxServers) {
      return res.status(400).json({ error: `Test all is limited to ${maxServers} servers at a time.` });
    }
    const sessionId = sessionIdFor(req, readSession);
    if (!checkTestRateLimit(sessionId)) return res.status(429).json({ error: 'Too many connection tests. Wait five minutes and try again.' });
    const servers = store.deploymentServers.slice();
    const results = new Array(servers.length);
    const testOneServer = async (server, index) => {
      let key;
      try {
        key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
        const secret = readServerSecret(server, key);
        const result = await runSshProbe({ ...server, secret }, server.hostKeyFingerprint);
        server.hostKeyFingerprint ||= result.fingerprint;
        server.lastTest = testRecord('connected', 'Connected successfully', result);
      } catch (error) {
        server.lastTest = testRecord('failed', mappedConnectionError(error));
      } finally {
        if (key) key.fill(0);
      }
      server.updatedAt = new Date().toISOString();
      await save(store);
      results[index] = publicServer(server);
    };
    for (let index = 0; index < servers.length; index += 3) {
      await Promise.all(servers.slice(index, index + 3).map((server, offset) => testOneServer(server, index + offset)));
    }
    res.json({ results });
  });

  app.post('/api/deployment-servers', async (req, res) => {
    const fields = parseServerFields(req.body);
    if (!fields || !fields.secret) return res.status(400).json({ error: 'Complete all server fields and provide a password or private key.' });
    const store = readStore();
    if (store.deploymentServers.length >= maxServers) return res.status(400).json({ error: `You can save up to ${maxServers} servers.` });
    if (store.deploymentServers.some(server => server.name.toLocaleLowerCase() === fields.name.toLocaleLowerCase())) {
      return res.status(409).json({ error: 'A server with this display name already exists.' });
    }
    let fingerprint = '';
    let lastTest = null;
    if (req.body.testToken) {
      const sessionId = sessionIdFor(req, readSession);
      const pending = consumePendingTest(req.body.testToken, sessionId, fields);
      if (!pending) {
        return res.status(400).json({ error: 'Connection details changed or the test expired. Test the connection again before saving.' });
      }
      fingerprint = pending.fingerprint;
      lastTest = pending.lastTest;
      pendingTests.delete(req.body.testToken);
    }
    const id = randomUUID();
    const key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
    let credential;
    try { credential = encryptServerSecret(id, fields.secret, key); } finally { key.fill(0); }
    const server = buildServerRecord(fields, credential, id, null, fingerprint);
    server.lastTest = lastTest;
    store.deploymentServers.unshift(server);
    await save(store);
    res.status(201).json(publicServer(server));
  });

  app.put('/api/deployment-servers/:id', async (req, res) => {
    const fields = parseServerFields(req.body);
    if (!fields) return res.status(400).json({ error: 'Check the server name, public host, username, SSH port, and authentication type.' });
    const store = readStore();
    const server = store.deploymentServers.find(item => item.id === req.params.id);
    if (!server) return res.status(404).json({ error: 'Server not found.' });
    if (store.deploymentServers.some(item => item.id !== server.id && item.name.toLocaleLowerCase() === fields.name.toLocaleLowerCase())) {
      return res.status(409).json({ error: 'A server with this display name already exists.' });
    }
    const changedHost = fields.host !== server.host || fields.port !== server.port;
    if (changedHost && server.hostKeyFingerprint) {
      return res.status(409).json({ error: 'This server already has a trusted host key. Delete it and add the new server to trust a replacement host.' });
    }
    let trustedTest = null;
    if (req.body.testToken) {
      let testSecret = fields.secret;
      let key;
      try {
        if (!testSecret && fields.authType === server.authType) {
          key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
          testSecret = readServerSecret(server, key);
        }
      } finally {
        if (key) key.fill(0);
      }
      trustedTest = consumePendingTest(req.body.testToken, sessionIdFor(req, readSession), { ...fields, secret: testSecret });
      if (!trustedTest) return res.status(400).json({ error: 'Connection details changed or the test expired. Test the connection again before saving.' });
    }
    let credential = server.credential;
    if (fields.secret) {
      const key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
      try { credential = encryptServerSecret(server.id, fields.secret, key); } finally { key.fill(0); }
    } else if (fields.authType !== server.authType) {
      return res.status(400).json({ error: 'Enter a new credential when changing the authentication type.' });
    }
    const updated = buildServerRecord(fields, credential, server.id, server, trustedTest?.fingerprint || (changedHost ? '' : server.hostKeyFingerprint));
    if (changedHost || fields.username !== server.username || fields.authType !== server.authType || fields.secret) {
      updated.lastTest = trustedTest?.lastTest || null;
    }
    store.deploymentServers[store.deploymentServers.indexOf(server)] = updated;
    await save(store);
    res.json(publicServer(updated));
  });

  app.post('/api/deployment-servers/:id/test', async (req, res) => {
    const store = readStore();
    const server = store.deploymentServers.find(item => item.id === req.params.id);
    if (!server) return res.status(404).json({ error: 'Server not found.' });
    const sessionId = sessionIdFor(req, readSession);
    if (!checkTestRateLimit(sessionId)) return res.status(429).json({ error: 'Too many connection tests. Wait five minutes and try again.' });
    let key;
    try {
      key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
      const secret = readServerSecret(server, key);
      const result = await runSshProbe({ ...server, secret }, server.hostKeyFingerprint);
      server.hostKeyFingerprint ||= result.fingerprint;
      server.lastTest = testRecord('connected', 'Connected successfully', result);
      server.updatedAt = new Date().toISOString();
      await save(store);
      res.json({ ...server.lastTest, hostKeyFingerprint: server.hostKeyFingerprint });
    } catch (error) {
      server.lastTest = testRecord('failed', mappedConnectionError(error));
      server.updatedAt = new Date().toISOString();
      await save(store);
      res.status(400).json({ error: mappedConnectionError(error), lastTest: server.lastTest });
    } finally {
      if (key) key.fill(0);
    }
  });

  app.delete('/api/deployment-servers/:id', async (req, res) => {
    const store = readStore();
    const index = store.deploymentServers.findIndex(item => item.id === req.params.id);
    if (index < 0) return res.status(404).json({ error: 'Server not found.' });
    const [server] = store.deploymentServers.splice(index, 1);
    store.recordDeletionLog.unshift({
      id: randomUUID(),
      deletedAt: new Date().toISOString(),
      recordType: 'deploymentServer',
      recordId: server.id,
      summary: `Deployment server ${server.name} deleted`,
      amount: null,
      details: `${server.host}:${server.port}`
    });
    await save(store);
    res.status(204).end();
  });
}
