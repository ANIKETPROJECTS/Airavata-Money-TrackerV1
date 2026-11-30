import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { Client } = require('ssh2');
const connectionTimeoutMs = 10_000;
const maxServers = 25;
const maxProjects = 250;
const maxProbeOutput = 12_000;
const maxPm2Output = 1_000_000;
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

function validProjectPath(value) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 500
      || !value.startsWith('/') || value.includes('\\')
      || !/^[A-Za-z0-9_ .@+-/]+$/.test(value)) return false;
  const parts = value.split('/');
  return parts.every(part => part !== '.' && part !== '..')
    && value !== '/' && value.replace(/\/+/g, '/') === value;
}

function validGitBranch(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 200
      || !/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(value)
      || value.includes('..') || value.includes('//') || value.endsWith('/')
      || value.endsWith('.') || value.startsWith('-')) return false;
  return value.split('/').every(part => part && !part.startsWith('.') && !part.endsWith('.lock'));
}

function validPackageScriptCommand(value, allowStartAlias = false) {
  const script = '[A-Za-z0-9][A-Za-z0-9:_-]{0,79}';
  const patterns = [
    new RegExp(`^(?:npm|pnpm) run ${script}$`),
    new RegExp(`^yarn (?:run )?${script}$`)
  ];
  if (allowStartAlias) patterns.push(/^(?:npm|pnpm|yarn) start$/);
  return patterns.some(pattern => pattern.test(value));
}

function validInstallCommand(value) {
  return ['npm install', 'npm ci', 'pnpm install', 'pnpm install --frozen-lockfile', 'yarn install', 'yarn install --frozen-lockfile'].includes(value);
}

export function validDeploymentProjectRecord(project) {
  const lastDeploy = project?.lastDeploy;
  return Boolean(project && typeof project === 'object'
    && typeof project.id === 'string' && project.id.length > 0 && project.id.length <= 100
    && typeof project.serverId === 'string' && project.serverId.length > 0 && project.serverId.length <= 100
    && typeof project.name === 'string' && project.name.trim() && project.name.length <= 120
    && validProjectPath(project.folderPath)
    && validGitBranch(project.gitBranch)
    && typeof project.pm2Name === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$/.test(project.pm2Name)
    && typeof project.installCommand === 'string' && validInstallCommand(project.installCommand)
    && typeof project.buildCommand === 'string' && validPackageScriptCommand(project.buildCommand)
    && typeof project.startCommand === 'string' && validPackageScriptCommand(project.startCommand, true)
    && lastDeploy && typeof lastDeploy === 'object'
    && ['never', 'success', 'failed'].includes(lastDeploy.status)
    && (lastDeploy.completedAt === null || validDateTime(lastDeploy.completedAt))
    && typeof lastDeploy.message === 'string' && lastDeploy.message.length <= 500
    && validDateTime(project.createdAt) && validDateTime(project.updatedAt)
    && !['password', 'privateKey', 'secret'].some(field => field in project));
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

function runSshCommand(fields, hostKeyFingerprint, script, outputLimit = maxProbeOutput) {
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
        resolve({ output, responseTimeMs: Date.now() - startedAt, fingerprint });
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
      client.exec(`bash -lc ${shellQuote(script)}`, { pty: false }, (error, stream) => {
        if (error) return finish(error);
        stream.on('data', chunk => {
          output += chunk.toString('utf8');
          if (output.length + stderr.length > outputLimit) {
            const tooMuch = new Error('The VPS returned more information than expected.');
            tooMuch.code = 'ERR_PROBE_OUTPUT';
            finish(tooMuch);
          }
        });
        stream.stderr.on('data', chunk => {
          stderr += chunk.toString('utf8');
          if (output.length + stderr.length > outputLimit) {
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

async function runSshProbe(fields, hostKeyFingerprint = '') {
  const result = await runSshCommand(fields, hostKeyFingerprint, probeScript);
  return parseProbeOutput(result.output, result.responseTimeMs, result.fingerprint);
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

function parseDeploymentProjectFields(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const fields = {
    name: cleanText(body.name, 120),
    serverId: cleanText(body.serverId, 100),
    folderPath: cleanText(body.folderPath, 500),
    gitBranch: cleanText(body.gitBranch ?? 'main', 200),
    pm2Name: cleanText(body.pm2Name, 101),
    installCommand: cleanText(body.installCommand ?? 'npm install', 200),
    buildCommand: cleanText(body.buildCommand ?? 'npm run build', 200),
    startCommand: cleanText(body.startCommand ?? 'npm start', 200)
  };
  if (!fields.name || !fields.serverId || !validProjectPath(fields.folderPath)
      || !validGitBranch(fields.gitBranch)
      || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$/.test(fields.pm2Name || '')
      || !validInstallCommand(fields.installCommand)
      || !validPackageScriptCommand(fields.buildCommand)
      || !validPackageScriptCommand(fields.startCommand, true)) return null;
  return fields;
}

function publicDeploymentProject(project) {
  return {
    id: project.id,
    serverId: project.serverId,
    name: project.name,
    folderPath: project.folderPath,
    gitBranch: project.gitBranch,
    pm2Name: project.pm2Name,
    installCommand: project.installCommand,
    buildCommand: project.buildCommand,
    startCommand: project.startCommand,
    lastDeploy: project.lastDeploy,
    createdAt: project.createdAt,
    updatedAt: project.updatedAt
  };
}

function buildDeploymentProject(fields, id = randomUUID(), prior = null) {
  const now = new Date().toISOString();
  return {
    id,
    ...fields,
    lastDeploy: prior?.lastDeploy || { status: 'never', completedAt: null, message: 'Not deployed yet.' },
    createdAt: prior?.createdAt || now,
    updatedAt: now
  };
}

function parsePm2Processes(output) {
  const match = output.match(/\[\s*(?:\{|\])/);
  const start = match ? match.index : -1;
  if (start < 0) throw new Error('PM2 returned invalid status data.');
  let depth = 0;
  let inString = false;
  let escaped = false;
  let end = -1;
  for (let index = start; index < output.length; index += 1) {
    const character = output[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') inString = false;
      continue;
    }
    if (character === '"') inString = true;
    else if (character === '[' || character === '{') depth += 1;
    else if (character === ']' || character === '}') {
      depth -= 1;
      if (depth === 0) {
        end = index;
        break;
      }
    }
  }
  if (end < start) throw new Error('PM2 returned invalid status data.');
  let processes;
  try {
    processes = JSON.parse(output.slice(start, end + 1));
  } catch {
    throw new Error('PM2 returned invalid status data.');
  }
  if (!Array.isArray(processes) || processes.length > 500) throw new Error('PM2 returned an unexpected process list.');
  return processes.map(process => ({
    name: typeof process?.pm2_env?.name === 'string' ? process.pm2_env.name : (typeof process?.name === 'string' ? process.name : ''),
    status: typeof process?.pm2_env?.status === 'string' ? process.pm2_env.status.toLowerCase() : 'unknown',
    uptime: Number(process?.pm2_env?.pm_uptime)
  }));
}

function projectRuntimeStatus(project, processes) {
  const matches = processes.filter(process => process.name === project.pm2Name);
  if (!matches.length) return { projectId: project.id, status: 'missing', uptimeMs: null };
  const states = matches.map(process => process.status);
  const status = states.includes('errored') ? 'errored'
    : states.includes('online') ? 'online'
      : states.every(value => value === 'stopped') ? 'stopped' : 'stopped';
  const activeProcess = matches.find(process => process.status === 'online' && Number.isFinite(process.uptime) && process.uptime > 0);
  return {
    projectId: project.id,
    status,
    uptimeMs: activeProcess ? Math.max(0, Date.now() - activeProcess.uptime) : null
  };
}

async function queryProjectServerStatus(server, projects, store, credentialsVaultPassword, deriveKey) {
  let key;
  try {
    key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
    const secret = readServerSecret(server, key);
    const result = await runSshCommand({ ...server, secret }, server.hostKeyFingerprint, 'pm2 jlist', maxPm2Output);
    const processes = parsePm2Processes(result.output);
    return {
      serverId: server.id,
      refreshedAt: new Date().toISOString(),
      error: null,
      fingerprint: result.fingerprint,
      projects: projects.map(project => projectRuntimeStatus(project, processes))
    };
  } catch (error) {
    return {
      serverId: server.id,
      refreshedAt: new Date().toISOString(),
      error: mappedConnectionError(error),
      fingerprint: '',
      projects: projects.map(project => ({ projectId: project.id, status: 'unavailable', uptimeMs: null }))
    };
  } finally {
    if (key) key.fill(0);
  }
}

export function registerDeploymentServerRoutes(app, dependencies) {
  const { requireLogin, readStore, save, credentialsVaultPassword, deriveKey, readSession } = dependencies;
  app.use('/api/deployment-servers', requireLogin);
  app.use('/api/deployment-projects', requireLogin);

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
    if (store.deploymentProjects.some(project => project.serverId === req.params.id)) {
      return res.status(409).json({ error: 'Move or delete this server’s projects before deleting the server.' });
    }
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

  app.get('/api/deployment-projects', (_req, res) => {
    res.json(readStore().deploymentProjects.map(publicDeploymentProject));
  });

  app.post('/api/deployment-projects/status', async (req, res) => {
    const store = readStore();
    const requestedServerId = req.body?.serverId;
    const server = requestedServerId
      ? store.deploymentServers.find(item => item.id === requestedServerId)
      : null;
    if (requestedServerId && !server) return res.status(404).json({ error: 'Server not found.' });
    if (!checkTestRateLimit(sessionIdFor(req, readSession))) {
      return res.status(429).json({ error: 'Too many SSH status checks. Wait five minutes and try again.' });
    }
    const targets = server
      ? [server]
      : store.deploymentServers.filter(item => store.deploymentProjects.some(project => project.serverId === item.id));
    const groups = [];
    let fingerprintChanged = false;
    for (let index = 0; index < targets.length; index += 3) {
      const batch = await Promise.all(targets.slice(index, index + 3).map(async target => {
        const projects = store.deploymentProjects.filter(project => project.serverId === target.id);
        if (!projects.length) {
          return { serverId: target.id, refreshedAt: new Date().toISOString(), error: null, projects: [] };
        }
        const result = await queryProjectServerStatus(target, projects, store, credentialsVaultPassword, deriveKey);
        if (!result.error && !target.hostKeyFingerprint) {
          target.hostKeyFingerprint = result.fingerprint;
          target.updatedAt = new Date().toISOString();
          fingerprintChanged = true;
        }
        delete result.fingerprint;
        return result;
      }));
      groups.push(...batch);
    }
    if (fingerprintChanged) await save(store);
    res.json({ groups });
  });

  app.post('/api/deployment-projects', async (req, res) => {
    const fields = parseDeploymentProjectFields(req.body);
    if (!fields) return res.status(400).json({ error: 'Check the project details, absolute folder path, Git branch, and supported package-manager commands.' });
    const store = readStore();
    if (store.deploymentProjects.length >= maxProjects) return res.status(400).json({ error: `You can save up to ${maxProjects} projects.` });
    if (!store.deploymentServers.some(server => server.id === fields.serverId)) return res.status(404).json({ error: 'Selected server not found.' });
    const duplicate = store.deploymentProjects.some(project => project.serverId === fields.serverId
      && (project.name.toLocaleLowerCase() === fields.name.toLocaleLowerCase()
        || project.folderPath === fields.folderPath
        || project.pm2Name.toLocaleLowerCase() === fields.pm2Name.toLocaleLowerCase()));
    if (duplicate) return res.status(409).json({ error: 'This server already has a project with the same name, folder path, or PM2 process name.' });
    const project = buildDeploymentProject(fields);
    store.deploymentProjects.unshift(project);
    await save(store);
    res.status(201).json(publicDeploymentProject(project));
  });

  app.put('/api/deployment-projects/:id', async (req, res) => {
    const fields = parseDeploymentProjectFields(req.body);
    if (!fields) return res.status(400).json({ error: 'Check the project details, absolute folder path, Git branch, and supported package-manager commands.' });
    const store = readStore();
    const project = store.deploymentProjects.find(item => item.id === req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    if (!store.deploymentServers.some(server => server.id === fields.serverId)) return res.status(404).json({ error: 'Selected server not found.' });
    const duplicate = store.deploymentProjects.some(item => item.id !== project.id && item.serverId === fields.serverId
      && (item.name.toLocaleLowerCase() === fields.name.toLocaleLowerCase()
        || item.folderPath === fields.folderPath
        || item.pm2Name.toLocaleLowerCase() === fields.pm2Name.toLocaleLowerCase()));
    if (duplicate) return res.status(409).json({ error: 'This server already has a project with the same name, folder path, or PM2 process name.' });
    const updated = buildDeploymentProject(fields, project.id, project);
    store.deploymentProjects[store.deploymentProjects.indexOf(project)] = updated;
    await save(store);
    res.json(publicDeploymentProject(updated));
  });

  app.delete('/api/deployment-projects/:id', async (req, res) => {
    const store = readStore();
    const index = store.deploymentProjects.findIndex(item => item.id === req.params.id);
    if (index < 0) return res.status(404).json({ error: 'Project not found.' });
    const [project] = store.deploymentProjects.splice(index, 1);
    const server = store.deploymentServers.find(item => item.id === project.serverId);
    store.recordDeletionLog.unshift({
      id: randomUUID(),
      deletedAt: new Date().toISOString(),
      recordType: 'deploymentProject',
      recordId: project.id,
      summary: `Deployment project ${project.name} deleted`,
      amount: null,
      details: `${server?.name || 'Unknown server'} · ${project.folderPath}`.slice(0, 500)
    });
    await save(store);
    res.status(204).end();
  });
}
