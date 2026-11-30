import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { Client } = require('ssh2');
const { WebSocketServer, WebSocket } = require('ws');
const connectionTimeoutMs = 10_000;
const maxServers = 25;
const maxProjects = 250;
const maxProbeOutput = 12_000;
const maxPm2Output = 1_000_000;
const pendingTestLifetimeMs = 10 * 60 * 1000;
const outgoingIpCacheMs = 5 * 60 * 1000;
const deploymentActionTimeoutMs = 15 * 60 * 1000;
const deploymentRollbackTimeoutMs = 2 * 60 * 1000;
const maxActionEvents = 1_000;
const maxDeploymentTerminalSessions = 3;
const deploymentTerminalIdleMs = 15 * 60 * 1000;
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
const deploymentActions = new Map();
const activeDeploymentActions = new Map();
const latestDeploymentActionByProject = new Map();
const deploymentTerminalSessions = new Map();
const deploymentTerminalsByServer = new Map();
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

function validActionProjectPath(value) {
  return validProjectPath(value) && /^[A-Za-z0-9._/-]+$/.test(value);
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
  if (allowStartAlias) {
    patterns.push(/^(?:npm|pnpm|yarn) start$/);
    patterns.push(/^pm2 start ecosystem\.config\.cjs$/);
    patterns.push(/^pm2 startOrRestart ecosystem\.config\.cjs$/);
  }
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
    && ['never', 'success', 'failed', 'failed_rolled_back', 'failed_rollback_failed'].includes(lastDeploy.status)
    && (lastDeploy.completedAt === null || validDateTime(lastDeploy.completedAt))
    && typeof lastDeploy.message === 'string' && lastDeploy.message.length <= 500
    && (lastDeploy.commitBefore === undefined || lastDeploy.commitBefore === null || /^[a-f0-9]{40,64}$/.test(lastDeploy.commitBefore))
    && (lastDeploy.commitAfter === undefined || lastDeploy.commitAfter === null || /^[a-f0-9]{40,64}$/.test(lastDeploy.commitAfter))
    && (lastDeploy.failedStep === undefined || lastDeploy.failedStep === null || (typeof lastDeploy.failedStep === 'string' && lastDeploy.failedStep.length <= 100))
    && (lastDeploy.rollbackSucceeded === undefined || lastDeploy.rollbackSucceeded === null || typeof lastDeploy.rollbackSucceeded === 'boolean')
    && (lastDeploy.durationMs === undefined || lastDeploy.durationMs === null || (Number.isInteger(lastDeploy.durationMs) && lastDeploy.durationMs >= 0 && lastDeploy.durationMs <= 1_020_000))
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
    uptime: Number(process?.pm2_env?.pm_uptime),
    restartCount: Number(process?.pm2_env?.restart_time),
    pid: Number(process?.pid || process?.pm2_env?.pm_pid)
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
    uptimeMs: activeProcess ? Math.max(0, Date.now() - activeProcess.uptime) : null,
    pid: activeProcess?.pid || null,
    restartCount: Math.max(0, ...matches.map(process => Number.isInteger(process.restartCount) ? process.restartCount : 0))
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

function actionError(step, message, output = '') {
  const error = new Error(cleanActionOutput(message || 'The remote action failed.').slice(0, 1000));
  error.step = step;
  error.output = cleanActionOutput(String(output || '').slice(-20_000));
  return error;
}

function cleanActionOutput(value, maxLength = 1_000) {
  return String(value || '')
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/https?:\/\/[^/\s:@]+:[^/\s@]+@/gi, match => `${match.match(/^https?:\/\//i)?.[0] || 'https://'}[redacted]@`)
    .replace(/mongodb(?:\+srv)?:\/\/[^@\s]+@/gi, 'mongodb://[redacted]@')
    .replace(/\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|MONGODB_URI|AUTHORIZATION))\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1$2[redacted]')
    .replace(/\r/g, '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .slice(0, maxLength);
}

function sendDeploymentActionEvent(action, payload) {
  const event = { id: action.nextEventId++, payload };
  action.events.push(event);
  if (action.events.length > maxActionEvents) action.events.splice(0, action.events.length - maxActionEvents);
  const frame = `id: ${event.id}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const response of action.subscribers) {
    if (!response.writableEnded) response.write(frame);
  }
}

function sendDeploymentActionOutput(action, step, streamName, value) {
  const text = cleanActionOutput(value);
  if (!text) return;
  action.outputLines.push(text);
  if (action.outputLines.length > 1_000) action.outputLines.splice(0, action.outputLines.length - 1_000);
  sendDeploymentActionEvent(action, { type: 'output', step, stream: streamName, text });
}

function sendDeploymentTerminalEvent(session, payload) {
  const event = { id: session.nextEventId++, payload };
  session.events.push(event);
  if (session.events.length > 500) session.events.splice(0, session.events.length - 500);
  const frame = `id: ${event.id}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const response of session.subscribers) {
    if (!response.writableEnded) response.write(frame);
  }
  if (session.ws?.readyState === WebSocket.OPEN) {
    try { session.ws.send(JSON.stringify(payload)); } catch {}
  }
}

function writeDeploymentTerminalOutput(session, value) {
  const output = String(value || '');
  for (let offset = 0; offset < output.length; offset += 4_000) {
    const text = output.slice(offset, offset + 4_000);
    if (text) sendDeploymentTerminalEvent(session, { type: 'output', text });
  }
}

function touchDeploymentTerminal(session) {
  clearTimeout(session.idleTimer);
  session.idleTimer = setTimeout(() => {
    closeDeploymentTerminal(session, 'Terminal closed after 15 minutes of inactivity.');
  }, deploymentTerminalIdleMs);
  session.idleTimer.unref();
}

function closeDeploymentTerminal(session, message = 'Terminal disconnected.') {
  if (!session || session.closed) return;
  session.closed = true;
  clearTimeout(session.idleTimer);
  sendDeploymentTerminalEvent(session, { type: 'closed', text: message });
  for (const response of session.subscribers) {
    if (!response.writableEnded) response.end();
  }
  session.subscribers.clear();
  if (session.ws?.readyState === WebSocket.OPEN) {
    try { session.ws.close(1000, String(message).slice(0, 120)); } catch {}
  }
  if (deploymentTerminalSessions.get(session.id) === session) deploymentTerminalSessions.delete(session.id);
  if (deploymentTerminalsByServer.get(session.serverId) === session.id) {
    deploymentTerminalsByServer.delete(session.serverId);
  }
  try { session.stream?.end(); } catch {}
  try { session.client?.end(); } catch {}
}

export function closeDeploymentTerminalsForSession(ownerSessionId) {
  if (!ownerSessionId) return;
  for (const session of deploymentTerminalSessions.values()) {
    if (session.ownerSessionId === ownerSessionId) closeDeploymentTerminal(session, 'Terminal closed because you signed out.');
  }
}

function connectDeploymentTerminal(fields, expectedFingerprint, session) {
  return resolvePublicTarget(fields.host).then(host => new Promise((resolve, reject) => {
    const client = new Client();
    session.client = client;
    let fingerprint = '';
    let hostKeyChanged = false;
    let shellReady = false;
    let settled = false;
    const finish = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) {
        client.end();
        if (hostKeyChanged) {
          const changed = new Error('Host key changed. Verify the VPS identity before reconnecting.');
          changed.code = 'ERR_HOST_KEY_CHANGED';
          reject(changed);
        } else reject(error);
      } else resolve({ fingerprint });
    };
    const timer = setTimeout(() => {
      const timeout = new Error('SSH connection timed out.');
      timeout.code = 'ETIMEDOUT';
      finish(timeout);
    }, connectionTimeoutMs);
    client.on('error', error => {
      if (!shellReady) finish(error);
      else closeDeploymentTerminal(session, mappedConnectionError(error));
    });
    client.once('close', () => {
      if (!session.closed) closeDeploymentTerminal(session, 'SSH connection closed.');
    });
    client.once('ready', () => {
      client.shell({ term: 'xterm-256color', cols: 100, rows: 30 }, (error, stream) => {
        if (error) return finish(error);
        shellReady = true;
        session.stream = stream;
        stream.on('data', chunk => {
          touchDeploymentTerminal(session);
          writeDeploymentTerminalOutput(session, chunk.toString('utf8'));
        });
        stream.stderr?.on('data', chunk => writeDeploymentTerminalOutput(session, chunk.toString('utf8')));
        stream.on('error', streamError => closeDeploymentTerminal(session, mappedConnectionError(streamError)));
        stream.once('close', code => {
          closeDeploymentTerminal(session, Number.isInteger(code) ? `Remote shell closed (exit ${code}).` : 'Remote shell closed.');
        });
        sendDeploymentTerminalEvent(session, { type: 'status', text: 'Connected to the VPS shell.' });
        touchDeploymentTerminal(session);
        finish(null);
      });
    });
    try {
      client.connect({
        host,
        port: fields.port,
        username: fields.username,
        ...(fields.authType === 'password' ? { password: fields.secret } : { privateKey: fields.secret }),
        readyTimeout: connectionTimeoutMs,
        keepaliveInterval: 10_000,
        keepaliveCountMax: 6,
        hostVerifier: encodedKey => {
          try {
            const key = Buffer.isBuffer(encodedKey) ? encodedKey : Buffer.from(encodedKey, 'base64');
            fingerprint = `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}`;
            if (expectedFingerprint && fingerprint !== expectedFingerprint) {
              hostKeyChanged = true;
              return false;
            }
            return Boolean(expectedFingerprint);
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

function sendActionStep(action, name) {
  action.currentStep = name;
  sendDeploymentActionEvent(action, { type: 'step', step: name, startedAt: new Date().toISOString() });
}

function publicDeploymentAction(action, includeEvents = false) {
  const result = {
    actionId: action.id,
    projectId: action.projectId,
    serverId: action.serverId,
    action: action.action,
    status: action.status,
    startedAt: action.startedAt,
    completedAt: action.completedAt || null,
    startedBy: action.startedBy,
    currentStep: action.currentStep,
    failedStep: action.failedStep || null,
    rollbackSucceeded: action.rollbackSucceeded ?? null,
    cancelling: action.cancelRequested || false,
    restartingSelf: action.restartingSelf || false,
    selfPm2PidBefore: action.selfPm2PidBefore || null,
    selfRestartCountBefore: Number.isInteger(action.selfRestartCountBefore) ? action.selfRestartCountBefore : null,
    durationMs: action.durationMs || null,
    message: action.message || '',
    lastLines: action.outputLines.slice(-20)
  };
  if (includeEvents) result.events = action.events.map(event => ({ id: event.id, ...event.payload }));
  return result;
}

function interruptDeploymentCommand(action) {
  const stream = action.currentStream;
  if (stream && !stream.destroyed) {
    try { stream.write('\u0003'); } catch {}
    try { stream.signal('INT'); } catch {}
    const terminateTimer = setTimeout(() => {
      if (action.currentStream !== stream || stream.destroyed) return;
      try { stream.signal('TERM'); } catch {}
      const killTimer = setTimeout(() => {
        if (action.currentStream !== stream || stream.destroyed) return;
        try { stream.signal('KILL'); } catch {}
      }, 5_000);
      killTimer.unref();
    }, 5_000);
    terminateTimer.unref();
  } else if (action.client && !action.clientClosed
      && (action.action !== 'update' || action.currentStep === 'Connecting to VPS' || action.recoveryMode)) {
    action.client.end();
  }
}

function connectDeploymentActionSsh(fields, expectedFingerprint, action) {
  return resolvePublicTarget(fields.host).then(host => new Promise((resolve, reject) => {
    const client = new Client();
    action.client = client;
    let fingerprint = '';
    let hostKeyChanged = false;
    let settled = false;
    let ready = false;
    const finish = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) {
        client.end();
        if (hostKeyChanged) {
          const changed = new Error('Host key changed. The VPS may have been replaced or the connection may be intercepted; verify the server identity before trusting a new key.');
          changed.code = 'ERR_HOST_KEY_CHANGED';
          reject(changed);
        } else reject(error);
      } else resolve({ client, fingerprint });
    };
    const timer = setTimeout(() => {
      const timeout = new Error('SSH connection timed out.');
      timeout.code = 'ETIMEDOUT';
      finish(timeout);
    }, connectionTimeoutMs);
    client.on('error', error => {
      if (!ready) finish(error);
      else {
        action.connectionError = error;
        if (action.currentStream && !action.currentStream.destroyed) {
          try { action.currentStream.signal('TERM'); } catch {}
        }
      }
    });
    client.once('close', () => { action.clientClosed = true; });
    client.once('ready', () => {
      ready = true;
      if (action.cancelRequested) {
        const cancelled = new Error('Action cancelled while connecting.');
        cancelled.code = 'ERR_ACTION_CANCELLED';
        finish(cancelled);
      } else finish(null);
    });
    try {
      client.connect({
        host,
        port: fields.port,
        username: fields.username,
        ...(fields.authType === 'password' ? { password: fields.secret } : { privateKey: fields.secret }),
        readyTimeout: connectionTimeoutMs,
        keepaliveInterval: 10_000,
        keepaliveCountMax: 6,
        hostVerifier: encodedKey => {
          try {
            const key = Buffer.isBuffer(encodedKey) ? encodedKey : Buffer.from(encodedKey, 'base64');
            fingerprint = `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}`;
            if (expectedFingerprint && fingerprint !== expectedFingerprint) {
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

export function attachDeploymentTerminalWebSockets(httpServer, { readSession, hasValidSession }) {
  const webSocketServer = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024, perMessageDeflate: false });
  httpServer.on('upgrade', (req, socket, head) => {
    let url;
    try { url = new URL(req.url || '/', 'http://localhost'); }
    catch { socket.destroy(); return; }
    if (url.pathname !== '/ws/deployment-terminal') {
      socket.destroy();
      return;
    }
    const serverId = url.searchParams.get('serverId') || '';
    const sessionId = url.searchParams.get('sessionId') || '';
    Promise.resolve(hasValidSession(req)).then(valid => {
      const session = deploymentTerminalSessions.get(sessionId);
      const authSession = readSession(req);
      if (!valid || !authSession || !session || session.serverId !== serverId
          || session.ownerSessionId !== authSession.id || session.closed) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }
      if (session.ws?.readyState === WebSocket.OPEN) {
        socket.write('HTTP/1.1 409 Conflict\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }
      webSocketServer.handleUpgrade(req, socket, head, webSocket => {
        webSocketServer.emit('connection', webSocket, req, session);
      });
    }).catch(() => {
      if (!socket.destroyed) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
      }
    });
  });

  webSocketServer.on('connection', (webSocket, _req, session) => {
    session.ws = webSocket;
    session.events.forEach(event => {
      if (webSocket.readyState === WebSocket.OPEN) webSocket.send(JSON.stringify(event.payload));
    });
    webSocket.on('message', (raw, isBinary) => {
      if (isBinary || session.closed || !session.stream || session.stream.destroyed) {
        if (isBinary) webSocket.close(1003, 'Text terminal messages only.');
        return;
      }
      const now = Date.now();
      session.inputTimes = session.inputTimes.filter(time => now - time < 10_000);
      if (session.inputTimes.length >= 1_000) {
        webSocket.close(1008, 'Terminal input rate exceeded.');
        closeDeploymentTerminal(session, 'Terminal closed because the input rate limit was reached.');
        return;
      }
      let message;
      try { message = JSON.parse(raw.toString('utf8')); }
      catch { return webSocket.close(1003, 'Invalid terminal message.'); }
      if (message.type === 'input' && typeof message.data === 'string'
          && Buffer.byteLength(message.data, 'utf8') <= 8_000) {
        try {
          session.stream.write(message.data);
          session.inputTimes.push(now);
          touchDeploymentTerminal(session);
        } catch {
          closeDeploymentTerminal(session, 'Could not send input to the VPS shell.');
        }
      } else if (message.type === 'resize'
          && Number.isInteger(message.cols) && message.cols >= 20 && message.cols <= 400
          && Number.isInteger(message.rows) && message.rows >= 5 && message.rows <= 120) {
        try {
          session.stream.setWindow(message.rows, message.cols, 0, 0);
          touchDeploymentTerminal(session);
        } catch {}
      } else {
        webSocket.close(1008, 'Invalid terminal input.');
      }
    });
    webSocket.on('close', () => {
      if (session.ws === webSocket) {
        session.ws = null;
        if (!session.closed) closeDeploymentTerminal(session, 'Terminal connection closed.');
      }
    });
    webSocket.on('error', () => {
      if (!session.closed) closeDeploymentTerminal(session, 'Terminal connection failed.');
    });
  });

  httpServer.on('close', () => webSocketServer.close());
  return webSocketServer;
}

function runDeploymentCommand(action, project, command, step, { suppressOutput = false } = {}) {
  if (action.cancelRequested && !action.recoveryMode) return Promise.reject(actionError(step, 'Action cancelled.'));
  if (action.timedOut && !action.recoveryMode) return Promise.reject(actionError(step, 'Action timed out after 15 minutes.'));
  if (action.recoveryMode && (action.recoveryTimedOut || Date.now() >= action.recoveryDeadline)) {
    return Promise.reject(actionError(step, 'Rollback timed out.'));
  }
  const directory = shellQuote(project.folderPath);
  const remoteScript = `cd -- ${directory} && ${command}`;
  sendDeploymentActionEvent(action, { type: 'command', step, text: remoteScript });
  return new Promise((resolve, reject) => {
    const client = action.client;
    if (!client || action.clientClosed) return reject(actionError(step, 'SSH connection closed before the command could run.'));
    let settled = false;
    let stdout = '';
    let stderr = '';
    const buffers = { stdout: '', stderr: '' };
    const settle = (error, result) => {
      if (settled) return;
      settled = true;
      if (action.currentStream === stream) action.currentStream = null;
      if (error) reject(error);
      else resolve(result);
    };
    const append = (streamName, chunk) => {
      const text = chunk.toString('utf8');
      if (streamName === 'stdout') stdout = (stdout + text).slice(-maxPm2Output);
      else stderr = (stderr + text).slice(-maxPm2Output);
      if (suppressOutput) return;
      const combined = buffers[streamName] + text;
      const lines = combined.split(/\r?\n/);
      buffers[streamName] = lines.pop() || '';
      lines.forEach(line => sendDeploymentActionOutput(action, step, streamName, line));
      while (buffers[streamName].length > 1_000) {
        sendDeploymentActionOutput(action, step, streamName, buffers[streamName].slice(0, 1_000));
        buffers[streamName] = buffers[streamName].slice(1_000);
      }
    };
    let stream;
    try {
      client.exec(`bash -lc ${shellQuote(remoteScript)}`, { pty: true }, (error, channel) => {
        if (error) return settle(actionError(step, error.message));
        stream = channel;
        action.currentStream = stream;
        stream.on('data', chunk => append('stdout', chunk));
        stream.stderr.on('data', chunk => append('stderr', chunk));
        stream.on('error', error => settle(actionError(step, error.message, stderr || stdout)));
        stream.once('close', code => {
          if (buffers.stdout) sendDeploymentActionOutput(action, step, 'stdout', buffers.stdout);
          if (buffers.stderr) sendDeploymentActionOutput(action, step, 'stderr', buffers.stderr);
          if (action.connectionError) return settle(actionError(step, mappedConnectionError(action.connectionError), stderr || stdout));
          if (action.recoveryMode && action.recoveryTimedOut) return settle(actionError(step, 'Rollback timed out.', stderr || stdout));
          if (!action.recoveryMode && action.timedOut) return settle(actionError(step, 'Action timed out after 15 minutes.', stderr || stdout));
          if (!action.recoveryMode && action.cancelRequested) return settle(actionError(step, 'Action cancelled.', stderr || stdout));
          if (code !== 0) return settle(actionError(step, (stderr || stdout).trim().slice(-1_000) || `Remote command exited with status ${code}.`, stderr || stdout));
          settle(null, { stdout, stderr });
        });
        if (action.cancelRequested && !action.recoveryMode) interruptDeploymentCommand(action);
      });
    } catch (error) {
      settle(actionError(step, error.message, stderr || stdout));
    }
  });
}

function pm2HealthStatus(output, project) {
  const processes = parsePm2Processes(output);
  const matches = processes.filter(process => process.name === project.pm2Name);
  if (!matches.length) throw new Error(`PM2 does not have a process named "${project.pm2Name}".`);
  if (matches.some(process => process.status !== 'online')) {
    throw new Error(`PM2 process "${project.pm2Name}" is not online.`);
  }
  return Math.max(0, ...matches.map(process => Number.isInteger(process.restartCount) ? process.restartCount : 0));
}

async function waitForDeploymentAction(action, milliseconds) {
  const deadline = Date.now() + milliseconds;
  while (Date.now() < deadline) {
    if (action.cancelRequested && !action.recoveryMode) throw actionError(action.currentStep, 'Action cancelled.');
    if (!action.recoveryMode && action.timedOut) throw actionError(action.currentStep, 'Action timed out after 15 minutes.');
    if (action.recoveryMode && action.recoveryTimedOut) throw actionError(action.currentStep, 'Rollback timed out.');
    await new Promise(resolve => setTimeout(resolve, 100));
  }
}

function gitFailureHint(error) {
  const message = String(error?.message || error?.output || '');
  if (/authentication failed|permission denied.*publickey|could not read from remote|repository not found|access denied/i.test(message)) {
    return `${message} Check that this VPS can access the private Git repository.`;
  }
  if (/could not resolve|failed to connect|network is unreachable|connection timed out|temporary failure/i.test(message)) {
    return `${message} Check the VPS internet connection and Git host availability.`;
  }
  if (/pathspec|invalid ref|unknown revision|not a valid object name|couldn't find remote ref/i.test(message)) {
    return `${message} Check that the configured branch exists on origin.`;
  }
  if (/local changes|would be overwritten|not up to date/i.test(message)) {
    return `${message} The update resets tracked local changes; save any needed work before retrying.`;
  }
  return message;
}

async function checkDeploymentHealth(action, project, step) {
  const result = await runDeploymentCommand(
    action,
    project,
    "printf '\\n__AMS_PM2_JSON_BEGIN__\\n'; pm2 jlist",
    step,
    { suppressOutput: true }
  );
  const jsonOutput = result.stdout.split('__AMS_PM2_JSON_BEGIN__').pop() || '';
  return pm2HealthStatus(jsonOutput, project);
}

async function checkDeploymentStopped(action, project, step) {
  const result = await runDeploymentCommand(
    action,
    project,
    "printf '\\n__AMS_PM2_JSON_BEGIN__\\n'; pm2 jlist",
    step,
    { suppressOutput: true }
  );
  const jsonOutput = result.stdout.split('__AMS_PM2_JSON_BEGIN__').pop() || '';
  const matches = parsePm2Processes(jsonOutput).filter(entry => entry.name === project.pm2Name);
  if (!matches.length) throw actionError(step, `PM2 does not list a process named "${project.pm2Name}".`);
  if (matches.some(entry => entry.status !== 'stopped')) {
    throw actionError(step, `PM2 process "${project.pm2Name}" is not stopped.`);
  }
  return true;
}

async function getCurrentPm2Target(action, project) {
  const projectPath = project.folderPath.replace(/\/+$/, '');
  const processPath = String(process.env.pm_exec_path || process.argv[1] || '');
  const processCwd = String(process.env.pm_cwd || process.cwd()).replace(/\/+$/, '');
  const pm2Managed = /^\d+$/.test(String(process.env.pm_id || '')) || Boolean(process.env.pm_exec_path);
  const sameProjectPath = processCwd === projectPath || processPath.startsWith(`${projectPath}/`);
  if (!pm2Managed && !sameProjectPath) return null;
  const result = await runDeploymentCommand(
    action,
    project,
    "printf '\\n__AMS_PM2_JSON_BEGIN__\\n'; pm2 jlist",
    'Safety check',
    { suppressOutput: true }
  );
  const jsonOutput = result.stdout.split('__AMS_PM2_JSON_BEGIN__').pop() || '';
  const target = parsePm2Processes(jsonOutput).find(entry => entry.name === project.pm2Name);
  return target?.pid === process.pid ? target : null;
}

function notifySelfRestart(action, processInfo) {
  action.restartingSelf = true;
  action.selfPm2PidBefore = processInfo.pid;
  action.selfRestartCountBefore = processInfo.restartCount;
  sendDeploymentActionEvent(action, {
    type: 'notice',
    text: 'This action is restarting the CRM process serving this page. The live stream will pause briefly while the app comes back and PM2 is checked.',
    restartingSelf: true,
    pm2PidBefore: processInfo.pid,
    restartCountBefore: processInfo.restartCount
  });
  for (const response of action.subscribers) {
    if (!response.writableEnded) response.end();
  }
  action.subscribers.clear();
}

async function performProjectUpdate(action, project, store, save) {
  let commitBefore = null;
  let commitAfter = null;
  let primaryError = null;
  let failedStep = '';
  try {
    sendActionStep(action, 'Pulling code');
    const before = await runDeploymentCommand(action, project, 'git rev-parse --verify HEAD', 'Pulling code');
    commitBefore = before.stdout.match(/\b[a-f0-9]{40,64}\b/)?.[0] || null;
    if (!commitBefore || !/^[a-f0-9]{40,64}$/.test(commitBefore)) {
      throw actionError('Pulling code', 'Could not read the current Git commit for rollback.', before.stdout);
    }
    await runDeploymentCommand(action, project, 'git fetch origin', 'Pulling code');
    await runDeploymentCommand(action, project, `git reset --hard ${shellQuote(`origin/${project.gitBranch}`)}`, 'Pulling code');
    const after = await runDeploymentCommand(action, project, 'git rev-parse --verify HEAD', 'Pulling code');
    commitAfter = after.stdout.match(/\b[a-f0-9]{40,64}\b/)?.[0] || null;
    if (!commitAfter || !/^[a-f0-9]{40,64}$/.test(commitAfter)) {
      throw actionError('Pulling code', 'Git updated the folder, but the new commit could not be verified.', after.stdout);
    }

    sendActionStep(action, 'Installing dependencies');
    await runDeploymentCommand(action, project, project.installCommand, 'Installing dependencies');

    sendActionStep(action, 'Building');
    await runDeploymentCommand(action, project, project.buildCommand, 'Building');

    sendActionStep(action, 'Restarting');
    await runDeploymentCommand(action, project, `pm2 restart ${shellQuote(project.pm2Name)} && pm2 save`, 'Restarting');

    sendActionStep(action, 'Health check');
    const initialRestartCount = await checkDeploymentHealth(action, project, 'Health check');
    await waitForDeploymentAction(action, 5_000);
    const stableRestartCount = await checkDeploymentHealth(action, project, 'Health check');
    if (stableRestartCount !== initialRestartCount) {
      throw actionError('Health check', `PM2 restart count increased from ${initialRestartCount} to ${stableRestartCount} during the health check.`);
    }
    return {
      status: 'success',
      message: `Update succeeded. Commit ${commitBefore.slice(0, 8)} → ${commitAfter.slice(0, 8)}.`,
      commitBefore,
      commitAfter,
      failedStep: null,
      rollbackSucceeded: null
    };
  } catch (error) {
    primaryError = error;
    failedStep = error.step || action.currentStep || 'Update';
    if (failedStep === 'Pulling code') primaryError.message = gitFailureHint(error);
  }

  clearTimeout(action.timeoutTimer);
  action.recoveryMode = true;
  action.cancelRequested = false;
  action.timedOut = false;
  action.recoveryDeadline = Date.now() + deploymentRollbackTimeoutMs;
  action.recoveryTimer = setTimeout(() => {
    action.recoveryTimedOut = true;
    interruptDeploymentCommand(action);
  }, deploymentRollbackTimeoutMs);
  sendDeploymentActionEvent(action, { type: 'notice', text: 'Update failed. Restoring the previous commit and rebuilding the project.' });
  try {
    if (!commitBefore) throw actionError('Rollback', 'The previous commit could not be saved, so an automatic rollback is not possible.');
    sendActionStep(action, 'Rollback · restore previous commit');
    await runDeploymentCommand(action, project, `git reset --hard ${shellQuote(commitBefore)}`, 'Rollback · restore previous commit');
    sendActionStep(action, 'Rollback · install dependencies');
    await runDeploymentCommand(action, project, project.installCommand, 'Rollback · install dependencies');
    sendActionStep(action, 'Rollback · build');
    await runDeploymentCommand(action, project, project.buildCommand, 'Rollback · build');
    sendActionStep(action, 'Rollback · restart');
    await runDeploymentCommand(action, project, `pm2 restart ${shellQuote(project.pm2Name)} && pm2 save`, 'Rollback · restart');
    sendActionStep(action, 'Rollback · health check');
    const initialRestartCount = await checkDeploymentHealth(action, project, 'Rollback · health check');
    await waitForDeploymentAction(action, 5_000);
    const stableRestartCount = await checkDeploymentHealth(action, project, 'Rollback · health check');
    if (stableRestartCount !== initialRestartCount) throw actionError('Rollback · health check', 'The previous version restarted repeatedly during its health check.');
    return {
      status: 'failed_rolled_back',
      message: `${primaryError.message} Previous commit ${commitBefore.slice(0, 8)} was restored successfully.`,
      commitBefore,
      commitAfter: commitBefore,
      failedStep,
      rollbackSucceeded: true
    };
  } catch (rollbackError) {
    try {
      const current = await runDeploymentCommand(action, project, 'git rev-parse --verify HEAD', 'Rollback · read current commit');
      const hash = current.stdout.match(/\b[a-f0-9]{40,64}\b/)?.[0];
      if (/^[a-f0-9]{40,64}$/.test(hash)) commitAfter = hash;
    } catch {}
    return {
      status: 'failed_rollback_failed',
      message: `${primaryError.message} Rollback failed: ${rollbackError.message}`,
      commitBefore,
      commitAfter,
      failedStep,
      rollbackSucceeded: false
    };
  } finally {
    clearTimeout(action.recoveryTimer);
    action.recoveryMode = false;
  }
}

function retainRecentDeploymentActions() {
  for (const action of deploymentActions.values()) {
    if (action.status !== 'running' && latestDeploymentActionByProject.get(action.projectId) !== action.id) {
      deploymentActions.delete(action.id);
    }
  }
}

function setLastDeployResult(project, result, durationMs) {
  project.lastDeploy = {
    status: result.status,
    completedAt: new Date().toISOString(),
    message: cleanActionOutput(result.message).slice(0, 500),
    commitBefore: result.commitBefore || null,
    commitAfter: result.commitAfter || null,
    failedStep: result.failedStep || null,
    rollbackSucceeded: result.rollbackSucceeded ?? null,
    durationMs: Math.min(1_020_000, Math.max(0, Math.round(durationMs)))
  };
  project.updatedAt = new Date().toISOString();
}

function addDeploymentFailureNotification(store, project, message) {
  const createdAt = new Date().toISOString();
  store.notifications.unshift({
    id: randomUUID(),
    reminderId: `deployment:${project.id}:${createdAt}`,
    deploymentProjectId: project.id,
    title: `Update failed: ${project.name}`.slice(0, 160),
    type: 'deployment',
    message: cleanActionOutput(message).slice(0, 500),
    date: createdAt.slice(0, 10),
    time: null,
    createdAt,
    acknowledgedAt: null
  });
  store.notifications = store.notifications.slice(0, 500);
}

function finishDeploymentAction(action, result) {
  action.status = result.status;
  action.message = cleanActionOutput(result.message || '').slice(0, 1_000);
  action.failedStep = result.failedStep || null;
  action.rollbackSucceeded = result.rollbackSucceeded ?? null;
  action.commitBefore = result.commitBefore || null;
  action.commitAfter = result.commitAfter || null;
  action.completedAt = new Date().toISOString();
  clearTimeout(action.timeoutTimer);
  clearTimeout(action.recoveryTimer);
  activeDeploymentActions.delete(action.projectId);
  sendDeploymentActionEvent(action, {
    type: 'finished',
    status: action.status,
    message: action.message,
    failedStep: action.failedStep,
    rollbackSucceeded: action.rollbackSucceeded,
    commitBefore: action.commitBefore,
    commitAfter: action.commitAfter,
    durationMs: action.durationMs = Date.parse(action.completedAt) - Date.parse(action.startedAt),
    lastLines: action.outputLines.slice(-20)
  });
  for (const response of action.subscribers) {
    if (!response.writableEnded) response.end();
  }
  action.subscribers.clear();
  retainRecentDeploymentActions();
}

async function executeDeploymentAction(action, store, project, server, credentialsVaultPassword, deriveKey, save) {
  let key;
  let result;
  try {
    key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
    const secret = readServerSecret(server, key);
    const session = await connectDeploymentActionSsh({ ...server, secret }, server.hostKeyFingerprint, action);
    action.client = session.client;
    if (!server.hostKeyFingerprint) {
      server.hostKeyFingerprint = session.fingerprint;
      server.updatedAt = new Date().toISOString();
      await save(store, false);
    }
    sendActionStep(action, 'Safety check');
    const currentPm2Target = await getCurrentPm2Target(action, project);
    if (action.action === 'update') {
      if (currentPm2Target) {
        result = {
          status: 'failed',
          message: 'Safety stop: this project is the process serving the Deployment Manager. Update it from a separate controller or the VPS shell so the updater can remain available to verify health and rollback.',
          failedStep: 'Safety check',
          rollbackSucceeded: null
        };
      } else {
        result = await performProjectUpdate(action, project, store, save);
      }
      setLastDeployResult(project, result, Date.now() - Date.parse(action.startedAt));
      if (result.status !== 'success') addDeploymentFailureNotification(store, project, result.message);
      try {
        await save(store, false);
      } catch (error) {
        result.message = `${result.message} The VPS action finished, but its result could not be saved: ${cleanActionOutput(error.message)}`;
        setLastDeployResult(project, result, Date.now() - Date.parse(action.startedAt));
      }
    } else if (action.action === 'logs') {
      sendActionStep(action, 'Reading project logs');
      const logResult = await runDeploymentCommand(
        action,
        project,
        `pm2 logs ${shellQuote(project.pm2Name)} --lines 100`,
        'Reading project logs'
      );
      const lineCount = logResult.stdout.split(/\r?\n/).filter(Boolean).length
        + logResult.stderr.split(/\r?\n/).filter(Boolean).length;
      result = { status: 'success', message: `Retrieved ${lineCount} recent log lines for ${project.pm2Name}.` };
    } else if (action.action === 'stop') {
      if (currentPm2Target) {
        result = {
          status: 'failed',
          message: 'Safety stop: this project is the process serving the Deployment Manager. Stopping it here would take the control panel offline; use the VPS shell instead.',
          failedStep: 'Safety check'
        };
      } else {
        sendActionStep(action, 'Stopping');
        await runDeploymentCommand(action, project, `pm2 stop ${shellQuote(project.pm2Name)} && pm2 save`, 'Stopping');
        sendActionStep(action, 'Verifying stopped status');
        await checkDeploymentStopped(action, project, 'Verifying stopped status');
        result = { status: 'success', message: `Stopped ${project.pm2Name} and saved the PM2 process list.` };
      }
    } else {
      const isResume = action.action === 'resume';
      const restartStep = isResume ? 'Resuming' : 'Restarting';
      sendActionStep(action, restartStep);
      if (currentPm2Target) {
        notifySelfRestart(action, currentPm2Target);
        await new Promise(resolve => setTimeout(resolve, 1_000));
      }
      await runDeploymentCommand(action, project, `pm2 restart ${shellQuote(project.pm2Name)} && pm2 save`, restartStep);
      sendActionStep(action, 'Health check');
      const initialRestartCount = await checkDeploymentHealth(action, project, 'Health check');
      await waitForDeploymentAction(action, 5_000);
      const stableRestartCount = await checkDeploymentHealth(action, project, 'Health check');
      if (stableRestartCount !== initialRestartCount) {
        throw actionError('Health check', `PM2 restart count increased from ${initialRestartCount} to ${stableRestartCount} during the health check.`);
      }
      result = {
        status: 'success',
        message: `${isResume ? 'Resumed' : 'Restarted'} ${project.pm2Name}; PM2 reports it online and stable.`
      };
    }
  } catch (error) {
    const cancelled = action.cancelRequested && !action.timedOut;
    const message = mappedConnectionError(error);
    result = {
      status: cancelled ? 'cancelled' : 'failed',
      message: action.timedOut ? 'Action timed out after 15 minutes.' : message,
      failedStep: error.step || action.currentStep || 'Connecting'
    };
    if (action.action === 'update') {
      if (action.currentStep === 'Connecting to VPS' || action.currentStep === 'Safety check') {
        result.status = 'failed';
        result.rollbackSucceeded = null;
        result.message = `${result.message} No project commands ran, so no rollback was needed.`;
      } else {
        result.status = 'failed_rollback_failed';
        result.rollbackSucceeded = false;
        result.message = `${result.message} The previous commit could not be restored because the SSH action did not complete safely.`;
      }
      setLastDeployResult(project, result, Date.now() - Date.parse(action.startedAt));
      addDeploymentFailureNotification(store, project, result.message);
      try { await save(store, false); } catch {}
    }
  } finally {
    if (key) key.fill(0);
    if (action.client && !action.clientClosed) action.client.end();
    action.durationMs = Date.now() - Date.parse(action.startedAt);
  }
  finishDeploymentAction(action, result || { status: 'failed', message: 'The action ended without a result.' });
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

  app.post('/api/deployment-servers/:id/terminal', async (req, res) => {
    const store = readStore();
    const server = store.deploymentServers.find(item => item.id === req.params.id);
    if (!server) return res.status(404).json({ error: 'Server not found.' });
    const ownerSessionId = sessionIdFor(req, readSession);
    if (!ownerSessionId) return res.status(401).json({ error: 'Sign in again before opening a VPS terminal.' });
    const existingId = deploymentTerminalsByServer.get(server.id);
    const existing = existingId && deploymentTerminalSessions.get(existingId);
    if (existing && !existing.closed) {
      if (existing.ownerSessionId !== ownerSessionId) return res.status(409).json({ error: 'This VPS already has an active terminal session.' });
      return res.json({ sessionId: existing.id, reused: true });
    }
    if (!server.hostKeyFingerprint) {
      return res.status(409).json({ error: 'Test this VPS connection first so its SSH host identity is trusted.' });
    }
    if (deploymentTerminalSessions.size >= maxDeploymentTerminalSessions) {
      return res.status(429).json({ error: `Only ${maxDeploymentTerminalSessions} VPS terminal sessions can be open at once.` });
    }
    if (!checkTestRateLimit(ownerSessionId)) {
      return res.status(429).json({ error: 'Too many SSH connections. Wait five minutes and try again.' });
    }

    const session = {
      id: randomUUID(),
      serverId: server.id,
      ownerSessionId,
      events: [],
      nextEventId: 1,
      subscribers: new Set(),
      inputTimes: [],
      closed: false,
      client: null,
      stream: null,
      ws: null,
      idleTimer: null
    };
    deploymentTerminalSessions.set(session.id, session);
    deploymentTerminalsByServer.set(server.id, session.id);
    sendDeploymentTerminalEvent(session, { type: 'status', text: `Connecting to ${server.username}@${server.host}:${server.port}…` });

    let key;
    try {
      key = deriveServerKey(store, credentialsVaultPassword, deriveKey);
      const secret = readServerSecret(server, key);
      await connectDeploymentTerminal({ ...server, secret }, server.hostKeyFingerprint, session);
      res.status(201).json({ sessionId: session.id });
    } catch (error) {
      const message = mappedConnectionError(error);
      closeDeploymentTerminal(session, message);
      res.status(error.code === 'ERR_HOST_KEY_CHANGED' ? 409 : 502).json({ error: message });
    } finally {
      if (key) key.fill(0);
    }
  });

  app.get('/api/deployment-servers/:id/terminal/:sessionId/stream', (req, res) => {
    const session = deploymentTerminalSessions.get(req.params.sessionId);
    const ownerSessionId = sessionIdFor(req, readSession);
    if (!session || session.serverId !== req.params.id || session.ownerSessionId !== ownerSessionId) {
      return res.status(404).json({ error: 'Terminal session not found.' });
    }
    if (session.subscribers.size >= 3) return res.status(429).json({ error: 'Too many terminal viewers are connected.' });
    const cursorValue = Number(req.get('Last-Event-ID') || req.query.since || 0);
    const cursor = Number.isSafeInteger(cursorValue) && cursorValue > 0 ? cursorValue : 0;
    res.status(200);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write('retry: 30000\n\n');
    const writeEvent = event => {
      if (!res.writableEnded) res.write(`id: ${event.id}\ndata: ${JSON.stringify(event.payload)}\n\n`);
    };
    session.events.filter(event => event.id > cursor).forEach(writeEvent);
    if (session.closed) return res.end();
    session.subscribers.add(res);
    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': keep-alive\n\n');
    }, 15_000);
    req.on('close', () => {
      clearInterval(heartbeat);
      session.subscribers.delete(res);
    });
  });

  app.post('/api/deployment-servers/:id/terminal/:sessionId/input', (req, res) => {
    const session = deploymentTerminalSessions.get(req.params.sessionId);
    const ownerSessionId = sessionIdFor(req, readSession);
    if (!session || session.serverId !== req.params.id || session.ownerSessionId !== ownerSessionId) {
      return res.status(404).json({ error: 'Terminal session not found.' });
    }
    if (session.closed || !session.stream || session.stream.destroyed) {
      return res.status(409).json({ error: 'The remote terminal is no longer connected.' });
    }
    const now = Date.now();
    session.inputTimes = session.inputTimes.filter(time => now - time < 10_000);
    if (session.inputTimes.length >= 30) {
      return res.status(429).json({ error: 'Terminal input is arriving too quickly. Wait a few seconds and try again.' });
    }
    const text = req.body?.text;
    if (typeof text !== 'string' || text.length > 2_000 || /[\u0000\r\n]/.test(text)) {
      return res.status(400).json({ error: 'Send one line of terminal input, up to 2,000 characters.' });
    }
    try {
      session.stream.write(`${text}\r`);
      session.inputTimes.push(now);
      touchDeploymentTerminal(session);
      res.json({ sent: true });
    } catch {
      res.status(502).json({ error: 'Could not send input to the remote terminal.' });
    }
  });

  app.post('/api/deployment-servers/:id/terminal/:sessionId/interrupt', (req, res) => {
    const session = deploymentTerminalSessions.get(req.params.sessionId);
    const ownerSessionId = sessionIdFor(req, readSession);
    if (!session || session.serverId !== req.params.id || session.ownerSessionId !== ownerSessionId) {
      return res.status(404).json({ error: 'Terminal session not found.' });
    }
    if (session.closed || !session.stream || session.stream.destroyed) {
      return res.status(409).json({ error: 'The remote terminal is no longer connected.' });
    }
    try {
      session.stream.write('\u0003');
      touchDeploymentTerminal(session);
      res.json({ sent: true });
    } catch {
      res.status(502).json({ error: 'Could not interrupt the remote command.' });
    }
  });

  app.post('/api/deployment-servers/:id/terminal/:sessionId/close', (req, res) => {
    const session = deploymentTerminalSessions.get(req.params.sessionId);
    const ownerSessionId = sessionIdFor(req, readSession);
    if (!session || session.serverId !== req.params.id || session.ownerSessionId !== ownerSessionId) {
      return res.status(404).json({ error: 'Terminal session not found.' });
    }
    closeDeploymentTerminal(session, 'Manual terminal disconnected.');
    res.json({ closed: true });
  });

  app.post('/api/deployment-projects/:id/terminal-command', async (req, res) => {
    const store = readStore();
    const project = store.deploymentProjects.find(item => item.id === req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    const ownerSessionId = sessionIdFor(req, readSession);
    const terminal = deploymentTerminalSessions.get(req.body?.terminalSessionId);
    if (!terminal || terminal.closed || terminal.serverId !== project.serverId
        || terminal.ownerSessionId !== ownerSessionId || !terminal.ws
        || terminal.ws.readyState !== WebSocket.OPEN || !terminal.stream || terminal.stream.destroyed) {
      return res.status(409).json({ error: 'Open the VPS terminal for this project before running its shortcut.' });
    }
    const actionName = req.body?.action;
    if (!['logs', 'restart', 'resume', 'stop'].includes(actionName)) {
      return res.status(400).json({ error: 'Unsupported terminal shortcut.' });
    }
    if (activeDeploymentActions.has(project.id)) {
      return res.status(409).json({ error: 'Wait for the current deployment action to finish before running a terminal shortcut.' });
    }
    const server = store.deploymentServers.find(item => item.id === project.serverId);
    if (!server) return res.status(404).json({ error: 'Project VPS not found.' });
    if (actionName !== 'logs') {
      const projectPath = project.folderPath.replace(/\/+$/, '');
      const processPath = String(process.env.pm_exec_path || process.argv[1] || '');
      const processCwd = String(process.env.pm_cwd || process.cwd()).replace(/\/+$/, '');
      const pm2Managed = /^\d+$/.test(String(process.env.pm_id || '')) || Boolean(process.env.pm_exec_path);
      const localAppCouldBeOnTarget = pm2Managed || processCwd === projectPath || processPath.startsWith(`${projectPath}/`);
      if (localAppCouldBeOnTarget) {
        try {
          const status = await queryProjectServerStatus(server, [project], store, credentialsVaultPassword, deriveKey);
          if (status.error) return res.status(503).json({ error: `Could not verify the PM2 process before running this shortcut: ${status.error}` });
          const target = status.projects.find(item => item.projectId === project.id);
          if (target?.pid === process.pid) {
            if (actionName === 'stop') {
              return res.status(409).json({ error: 'Safety stop: this project is serving the Deployment Manager. Stopping it would take this control panel offline.' });
            }
            return res.json({ accepted: false, fallbackAction: true });
          }
        } catch (error) {
          return res.status(503).json({ error: mappedConnectionError(error) });
        }
      }
    }
    const quotedName = shellQuote(project.pm2Name);
    const command = actionName === 'logs' ? `pm2 logs ${quotedName} --lines 100`
      : actionName === 'stop' ? `pm2 stop ${quotedName} && pm2 save`
        : `pm2 restart ${quotedName} && pm2 save`;
    try {
      terminal.stream.write(`${command}\r`);
      touchDeploymentTerminal(terminal);
      res.json({ accepted: true, command, action: actionName });
    } catch {
      res.status(502).json({ error: 'Could not send the log command to the VPS terminal.' });
    }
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
    if ([...activeDeploymentActions.values()].some(action => action.serverId === server.id)) {
      return res.status(409).json({ error: 'This server has a deployment action running. Wait for it to finish before changing its connection settings.' });
    }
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
    const terminalSessionId = deploymentTerminalsByServer.get(server.id);
    if (terminalSessionId) {
      closeDeploymentTerminal(deploymentTerminalSessions.get(terminalSessionId), 'Terminal closed because the VPS connection settings changed.');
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
    const terminalSessionId = deploymentTerminalsByServer.get(req.params.id);
    if (terminalSessionId) {
      closeDeploymentTerminal(deploymentTerminalSessions.get(terminalSessionId), 'Terminal closed because the VPS was deleted.');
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

  app.get('/api/deployment-projects/actions/active', (_req, res) => {
    res.json([...activeDeploymentActions.values()].map(action => publicDeploymentAction(action)));
  });

  app.get('/api/deployment-projects/:id/action', (req, res) => {
    if (!readStore().deploymentProjects.some(project => project.id === req.params.id)) {
      return res.status(404).json({ error: 'Project not found.' });
    }
    const actionId = latestDeploymentActionByProject.get(req.params.id);
    const action = actionId ? deploymentActions.get(actionId) : null;
    res.json({ action: action ? publicDeploymentAction(action, true) : null });
  });

  app.post('/api/deployment-projects/:id/actions', async (req, res) => {
    const actionName = req.body?.action;
    if (!['update', 'restart', 'stop', 'resume', 'logs'].includes(actionName)) {
      return res.status(400).json({ error: 'Choose one of the available project actions.' });
    }
    const store = readStore();
    const project = store.deploymentProjects.find(item => item.id === req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    if (!validActionProjectPath(project.folderPath)) {
      return res.status(400).json({ error: 'The project folder must use only letters, numbers, dots, hyphens, underscores, and slashes before remote actions can run.' });
    }
    const server = store.deploymentServers.find(item => item.id === project.serverId);
    if (!server) return res.status(409).json({ error: 'This project has no saved VPS connection.' });
    if (activeDeploymentActions.has(project.id)) {
      const current = activeDeploymentActions.get(project.id);
      return res.status(409).json({ error: `An action is already running for this project.`, action: publicDeploymentAction(current) });
    }
    const previousActionId = latestDeploymentActionByProject.get(project.id);
    const previousAction = previousActionId ? deploymentActions.get(previousActionId) : null;
    if (previousAction && previousAction.status !== 'running') deploymentActions.delete(previousActionId);
    if (!checkTestRateLimit(sessionIdFor(req, readSession))) {
      return res.status(429).json({ error: 'Too many deployment requests. Wait five minutes and try again.' });
    }
    const now = new Date().toISOString();
    const action = {
      id: randomUUID(),
      projectId: project.id,
      serverId: server.id,
      action: actionName,
      status: 'running',
      startedAt: now,
      startedBy: 'Administrator',
      currentStep: 'Connecting to VPS',
      failedStep: null,
      rollbackSucceeded: null,
      message: '',
      events: [],
      outputLines: [],
      subscribers: new Set(),
      nextEventId: 1,
      timeoutTimer: null,
      recoveryTimer: null,
      currentStream: null,
      client: null,
      clientClosed: false,
      cancelRequested: false,
      cancelledByUser: false,
      timedOut: false,
      recoveryMode: false,
      recoveryTimedOut: false,
      connectionError: null
    };
    deploymentActions.set(action.id, action);
    activeDeploymentActions.set(project.id, action);
    latestDeploymentActionByProject.set(project.id, action.id);
    sendDeploymentActionEvent(action, {
      type: 'started',
      action: action.action,
      projectId: project.id,
      serverId: server.id,
      startedBy: action.startedBy,
      startedAt: now
    });
    action.timeoutTimer = setTimeout(() => {
      action.timedOut = true;
      action.cancelRequested = true;
      sendDeploymentActionEvent(action, { type: 'notice', text: 'The 15-minute action limit was reached. Stopping the current step and restoring the previous commit if needed.' });
      interruptDeploymentCommand(action);
    }, deploymentActionTimeoutMs);
    action.timeoutTimer.unref();
    void executeDeploymentAction(action, store, project, server, credentialsVaultPassword, deriveKey, save)
      .catch(error => finishDeploymentAction(action, { status: 'failed', message: error.message || 'The deployment action failed.' }));
    res.status(202).json({ actionId: action.id, projectId: project.id, status: action.status });
  });

  app.get('/api/deployment-projects/actions/:actionId/stream', (req, res) => {
    const action = deploymentActions.get(req.params.actionId);
    if (!action) return res.status(404).json({ error: 'Action output is no longer available. Refresh the project and try again.' });
    const cursorValue = Number(req.get('Last-Event-ID') || req.query.since || 0);
    const cursor = Number.isSafeInteger(cursorValue) && cursorValue > 0 ? cursorValue : 0;
    res.status(200);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write('retry: 30000\n\n');
    const writeEvent = event => {
      if (!res.writableEnded) res.write(`id: ${event.id}\ndata: ${JSON.stringify(event.payload)}\n\n`);
    };
    action.events.filter(event => event.id > cursor).forEach(writeEvent);
    if (action.status !== 'running' || action.restartingSelf) return res.end();
    action.subscribers.add(res);
    const heartbeat = setInterval(() => {
      if (!res.writableEnded) res.write(': keep-alive\n\n');
    }, 15_000);
    req.on('close', () => {
      clearInterval(heartbeat);
      action.subscribers.delete(res);
    });
  });

  app.post('/api/deployment-projects/actions/:actionId/cancel', (req, res) => {
    const action = deploymentActions.get(req.params.actionId);
    if (!action || action.status !== 'running') return res.status(404).json({ error: 'No running action was found.' });
    if (action.recoveryMode) return res.status(409).json({ error: 'Rollback is restoring the previous version and cannot be cancelled safely.' });
    action.cancelRequested = true;
    action.cancelledByUser = true;
    sendDeploymentActionEvent(action, { type: 'notice', text: action.action === 'update'
      ? 'Cancellation requested. The previous commit will be restored before the action finishes.'
      : 'Cancellation requested. Stopping the current remote command.' });
    interruptDeploymentCommand(action);
    res.json({ actionId: action.id, status: 'cancelling' });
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
    const busyAction = [...activeDeploymentActions.values()].find(action => targets.some(target => target.id === action.serverId));
    if (busyAction) {
      return res.status(409).json({ error: `PM2 status is paused while ${busyAction.action} is running for ${store.deploymentProjects.find(project => project.id === busyAction.projectId)?.name || 'a project'}.` });
    }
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
    if (activeDeploymentActions.has(project.id)) return res.status(409).json({ error: 'This project has an action running. Wait for it to finish before editing the project.' });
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
    if (activeDeploymentActions.has(req.params.id)) return res.status(409).json({ error: 'This project has an action running. Wait for it to finish before deleting the project.' });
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
