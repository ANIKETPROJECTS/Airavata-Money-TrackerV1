import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

// Edit this list, then run `node seed.js` from this folder.
// WARNING: running this script REPLACES all existing data.json entries.
// Use positive amounts (max 2 decimal places), YYYY-MM-DD dates and string IDs.
const entries = [
  { id: randomUUID(), type: 'deposit', date: '2026-11-01', amount: 10000, note: 'Starting deposit' },
  { id: randomUUID(), type: 'expense', date: '2026-11-02', amount: 1500, note: 'Supplies' },
];

const file = fileURLToPath(new URL('./data.json', import.meta.url));
let deletionLog = [];
try {
  const previous = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(previous)) {
    if (!Array.isArray(previous.deletionLog)) throw new Error('Existing deletion log is invalid; refusing to replace data.json.');
    deletionLog = previous.deletionLog;
  }
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
writeFileSync(`${file}.tmp`, JSON.stringify({ entries, deletionLog }, null, 2) + '\n', { mode: 0o600 });
renameSync(`${file}.tmp`, file);
process.stdout.write(`Wrote ${entries.length} entries to data.json (previous entries replaced; ${deletionLog.length} deletion log records retained).\n`);
