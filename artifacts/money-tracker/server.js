import express from 'express';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const folder = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(folder, 'data.json');
const app = express();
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

function readEntries() {
  const entries = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(entries) || entries.some(e => !valid(e) || typeof e.id !== 'string')
      || new Set(entries.map(e => e.id)).size !== entries.length) {
    throw new Error('data.json must contain an array of valid entries with unique string IDs.');
  }
  return entries;
}

// Synchronous read-modify-write avoids lost updates within this single server.
// Atomic replacement leaves the previous file intact if writing fails.
function save(entries) {
  writeFileSync(`${file}.tmp`, JSON.stringify(entries, null, 2) + '\n', { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
}

try {
  writeFileSync(file, '[]\n', { flag: 'wx', mode: 0o600 });
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
}
readEntries(); // Refuse to silently overwrite a damaged file.

app.get('/api/entries', (_req, res) => res.json(readEntries()));
app.post('/api/entries', (req, res) => {
  if (!valid(req.body)) {
    return res.status(400).json({ error: 'Use deposit or expense, a valid date, a positive amount (up to ₹10,00,00,00,000, max 2 decimals), and a note up to 500 characters.' });
  }
  const { type, date, amount, note } = req.body;
  const entry = { id: randomUUID(), type, date, amount, note: note.trim() };
  const entries = readEntries();
  entries.push(entry);
  save(entries);
  res.status(201).json(entry);
});
app.delete('/api/entries/:id', (req, res) => {
  const entries = readEntries();
  const index = entries.findIndex(entry => entry.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: 'Entry not found.' });
  entries.splice(index, 1);
  save(entries);
  res.status(204).end();
});
app.use('/api', (_req, res) => res.status(404).json({ error: 'Endpoint not found.' }));
app.use(express.static(path.join(folder, 'public')));
app.use((error, _req, res, _next) => {
  const status = error.type === 'entity.parse.failed' ? 400 : error.status === 413 ? 413 : 500;
  if (status === 500) process.stderr.write(`Money tracker: ${error.message}\n`);
  res.status(status).json({ error: status === 400 ? 'Invalid JSON.' : status === 413 ? 'Request too large.' : 'Could not read or save data. Check data.json and server logs.' });
});
const port = Number(process.env.PORT || 5000);
app.listen(port, '0.0.0.0', () => process.stdout.write(`Money Tracker listening on port ${port}\n`));
