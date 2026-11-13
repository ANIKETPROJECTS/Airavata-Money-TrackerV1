import express from 'express';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const folder = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(folder, 'data.json');
const app = express();
const trackerUserId = process.env.TRACKER_USER_ID;
const trackerPassword = process.env.TRACKER_PASSWORD;
const sessionSecret = process.env.SESSION_SECRET;
for (const key of ['TRACKER_USER_ID', 'TRACKER_PASSWORD', 'SESSION_SECRET']) {
  if (!process.env[key]) throw new Error(`Required Replit Secret ${key} is missing.`);
}
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const sessionCookie = 'airavata_tracker_session';
const activeSessions = new Map();
const loginAttempts = new Map();
const loginWindowMs = 15 * 60 * 1000;
const maxLoginAttempts = 10;
app.disable('x-powered-by');
app.use(express.json({ limit: '16kb' }));
app.use((_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  res.set('X-Content-Type-Options', 'nosniff');
  next();
});

function valid(entry) {
  if (!entry || !['deposit', 'expense'].includes(entry.type)) return false;
  if (typeof entry.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(entry.date)) return false;
  const date = new Date(`${entry.date}T00:00:00Z`);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== entry.date) return false;
  return typeof entry.amount === 'number' && Number.isFinite(entry.amount)
    && entry.amount > 0 && entry.amount <= 1e10
    && Math.abs(entry.amount * 100 - Math.round(entry.amount * 100)) < 0.0001
    && typeof entry.note === 'string' && entry.note.length <= 500;
}

function readStore() {
  const data = JSON.parse(readFileSync(file, 'utf8'));
  // Keep current users' existing array-format file readable. It is converted
  // to the combined format on the next add/delete without losing entries.
  const store = Array.isArray(data) ? { entries: data, deletionLog: [] } : data;
  if (!store || !Array.isArray(store.entries) || !Array.isArray(store.deletionLog)
      || store.entries.some(e => !valid(e) || typeof e.id !== 'string')
      || new Set(store.entries.map(e => e.id)).size !== store.entries.length
      || store.deletionLog.some(item => !item || typeof item.id !== 'string'
        || typeof item.deletedAt !== 'string' || !Number.isFinite(Date.parse(item.deletedAt))
        || (item.restoredAt !== undefined && (typeof item.restoredAt !== 'string' || !Number.isFinite(Date.parse(item.restoredAt))))
        || (item.position !== undefined && (!Number.isInteger(item.position) || item.position < 0))
        || !item.entry || !valid(item.entry) || typeof item.entry.id !== 'string')) {
    throw new Error('data.json must contain valid entries and deletion history.');
  }
  return store;
}

// Synchronous read-modify-write avoids lost updates within this single server.
// Atomic replacement leaves the previous file intact if writing fails.
function save(store) {
  writeFileSync(`${file}.tmp`, JSON.stringify(store, null, 2) + '\n', { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
}

try {
  writeFileSync(file, '{"entries":[],"deletionLog":[]}\n', { flag: 'wx', mode: 0o600 });
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
}
readStore(); // Refuse to silently overwrite a damaged file.

function constantTimeTextEqual(left, right) {
  const leftHash = createHash('sha256').update(String(left)).digest();
  const rightHash = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(leftHash, rightHash);
}

function signSession(payload) {
  return createHmac('sha256', sessionSecret).update(payload).digest('base64url');
}

function getCookie(req, name) {
  const cookies = req.headers.cookie || '';
  for (const part of cookies.split(';')) {
    const index = part.indexOf('=');
    if (index !== -1 && part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return '';
}

function readSession(req) {
  const token = getCookie(req, sessionCookie);
  const separator = token.lastIndexOf('.');
  if (separator < 1) return null;
  const payload = token.slice(0, separator);
  const suppliedSignature = Buffer.from(token.slice(separator + 1), 'base64url');
  const expectedSignature = Buffer.from(signSession(payload), 'base64url');
  if (suppliedSignature.length !== expectedSignature.length
      || !timingSafeEqual(suppliedSignature, expectedSignature)) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const remaining = session.expiresAt - Date.now();
    if (typeof session.id !== 'string' || !Number.isSafeInteger(session.expiresAt)
        || remaining <= 0 || remaining > sessionLifetimeMs) return null;
    return session;
  } catch {
    return null;
  }
}

function hasValidSession(req) {
  const session = readSession(req);
  return Boolean(session && activeSessions.get(session.id) === session.expiresAt);
}

function isSecureRequest(req) {
  const forwardedProtocol = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return process.env.NODE_ENV === 'production' || req.secure || forwardedProtocol === 'https';
}

function setSessionCookie(req, res, token) {
  const secure = isSecureRequest(req);
  res.setHeader('Set-Cookie', `${sessionCookie}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionLifetimeMs / 1000)}${secure ? '; Secure' : ''}`);
}

function requireLogin(req, res, next) {
  if (!hasValidSession(req)) return res.status(401).json({ error: 'Please sign in to continue.' });
  next();
}

app.get('/api/auth/session', (req, res) => {
  res.json({ authenticated: hasValidSession(req) });
});

app.post('/api/auth/login', (req, res) => {
  const now = Date.now();
  const key = req.socket.remoteAddress || 'unknown';
  let attempts = loginAttempts.get(key);
  if (!attempts || now - attempts.startedAt >= loginWindowMs) {
    attempts = { startedAt: now, count: 0 };
    loginAttempts.set(key, attempts);
  }
  if (attempts.count >= maxLoginAttempts) {
    res.setHeader('Retry-After', String(Math.ceil((attempts.startedAt + loginWindowMs - now) / 1000)));
    return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  }

  const suppliedUserId = typeof req.body?.userId === 'string' && req.body.userId.length <= 256
    ? req.body.userId.trim().toLowerCase()
    : '';
  const suppliedPassword = typeof req.body?.password === 'string' && req.body.password.length <= 1024
    ? req.body.password
    : '';
  const userMatches = constantTimeTextEqual(suppliedUserId, trackerUserId.trim().toLowerCase());
  const passwordMatches = constantTimeTextEqual(suppliedPassword, trackerPassword);
  if (!userMatches || !passwordMatches) {
    attempts.count += 1;
    return res.status(401).json({ error: 'Invalid user ID or password.' });
  }

  loginAttempts.delete(key);
  for (const [id, expiresAt] of activeSessions) {
    if (expiresAt <= now) activeSessions.delete(id);
  }
  const session = { id: randomUUID(), expiresAt: now + sessionLifetimeMs };
  activeSessions.set(session.id, session.expiresAt);
  const payload = Buffer.from(JSON.stringify(session)).toString('base64url');
  setSessionCookie(req, res, `${payload}.${signSession(payload)}`);
  res.json({ authenticated: true });
});

app.post('/api/auth/logout', (req, res) => {
  const session = readSession(req);
  if (session) activeSessions.delete(session.id);
  const secure = isSecureRequest(req);
  res.setHeader('Set-Cookie', `${sessionCookie}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure ? '; Secure' : ''}`);
  res.status(204).end();
});

app.use('/api/entries', requireLogin);
app.get('/api/entries', (_req, res) => res.json(readStore().entries));
app.get('/api/entries/deletions', (_req, res) => res.json(readStore().deletionLog));
app.post('/api/entries', (req, res) => {
  if (!valid(req.body)) {
    return res.status(400).json({ error: 'Use deposit or expense, a valid date, a positive amount (up to ₹10,00,00,00,000, max 2 decimals), and a note up to 500 characters.' });
  }
  const { type, date, amount, note } = req.body;
  const entry = { id: randomUUID(), type, date, amount, note: note.trim() };
  const store = readStore();
  store.entries.push(entry);
  save(store);
  res.status(201).json(entry);
});
app.post('/api/entries/deletions/:id/restore', (req, res) => {
  const store = readStore();
  const deletion = store.deletionLog.find(item => item.id === req.params.id);
  if (!deletion) return res.status(404).json({ error: 'Deletion record not found.' });
  if (deletion.restoredAt) return res.status(409).json({ error: 'This entry has already been restored.' });
  if (store.entries.some(entry => entry.id === deletion.entry.id)) {
    return res.status(409).json({ error: 'An active entry with this ID already exists.' });
  }
  const position = Number.isInteger(deletion.position)
    ? Math.min(deletion.position, store.entries.length)
    : store.entries.length;
  store.entries.splice(position, 0, deletion.entry);
  deletion.restoredAt = new Date().toISOString();
  save(store);
  res.status(201).json(deletion.entry);
});
app.delete('/api/entries/:id', (req, res) => {
  const store = readStore();
  const index = store.entries.findIndex(entry => entry.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Entry not found.' });
  const [entry] = store.entries.splice(index, 1);
  store.deletionLog.unshift({ id: randomUUID(), deletedAt: new Date().toISOString(), position: index, entry });
  save(store);
  res.status(204).end();
});
app.use('/api', (_req, res) => res.status(404).json({ error: 'Endpoint not found.' }));
app.use(express.static(path.join(folder, 'public')));
app.use((error, _req, res, _next) => {
  const status = error.type === 'entity.parse.failed' ? 400 : error.status === 413 ? 413 : 500;
  if (status === 500) process.stderr.write(`Airavata Money Tracker: ${error.message}\n`);
  res.status(status).json({ error: status === 400 ? 'Invalid JSON.' : status === 413 ? 'Request too large.' : 'Could not read or save data. Check data.json and server logs.' });
});
const port = Number(process.env.PORT || 5000);
app.listen(port, '0.0.0.0', () => process.stdout.write(`Airavata Money Tracker listening on port ${port}\n`));
