import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

// Edit this list, then run `node seed.js` from this folder.
// WARNING: running this script REPLACES all money entries in data.json.
// Client, document, reminder, notification, browser subscription, task-note, and encrypted credential records are preserved.
const entries = [
  { id: randomUUID(), type: 'deposit', date: '2026-11-01', amount: 10000, note: 'Starting deposit' },
  { id: randomUUID(), type: 'expense', date: '2026-11-02', amount: 1500, note: 'Supplies' },
];

const file = fileURLToPath(new URL('./data.json', import.meta.url));
let deletionLog = [];
let recordDeletionLog = [];
let clients = [];
let documents = [];
let reminders = [];
let notifications = [];
let pushSubscriptions = [];
let notes;
let credentialsVaultSalt = '';
let credentials = [];
try {
  const previous = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(previous)) {
    if (!Array.isArray(previous.deletionLog)) throw new Error('Existing deletion log is invalid; refusing to replace data.json.');
    deletionLog = previous.deletionLog;
    if (previous.recordDeletionLog !== undefined && !Array.isArray(previous.recordDeletionLog)) throw new Error('Existing permanent deletion log is invalid; refusing to replace data.json.');
    recordDeletionLog = previous.recordDeletionLog || [];
    if (previous.clients !== undefined && !Array.isArray(previous.clients)) throw new Error('Existing client records are invalid; refusing to replace data.json.');
    if (previous.documents !== undefined && !Array.isArray(previous.documents)) throw new Error('Existing document records are invalid; refusing to replace data.json.');
    if (previous.reminders !== undefined && !Array.isArray(previous.reminders)) throw new Error('Existing reminders are invalid; refusing to replace data.json.');
    if (previous.notifications !== undefined && !Array.isArray(previous.notifications)) throw new Error('Existing notifications are invalid; refusing to replace data.json.');
    if (previous.pushSubscriptions !== undefined && !Array.isArray(previous.pushSubscriptions)) throw new Error('Existing push subscriptions are invalid; refusing to replace data.json.');
    if (previous.notes !== undefined && !Array.isArray(previous.notes)) throw new Error('Existing task notes are invalid; refusing to replace data.json.');
    if (previous.credentials !== undefined && !Array.isArray(previous.credentials)) throw new Error('Existing encrypted credentials are invalid; refusing to replace data.json.');
    if (previous.credentialsVaultSalt !== undefined && typeof previous.credentialsVaultSalt !== 'string') throw new Error('Existing vault salt is invalid; refusing to replace data.json.');
    clients = previous.clients || [];
    documents = previous.documents || [];
    reminders = previous.reminders || [];
    notifications = previous.notifications || [];
    pushSubscriptions = previous.pushSubscriptions || [];
    notes = previous.notes;
    credentials = previous.credentials || [];
    credentialsVaultSalt = previous.credentialsVaultSalt || '';
  }
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
writeFileSync(`${file}.tmp`, JSON.stringify({ entries, deletionLog, recordDeletionLog, clients, documents, reminders, notifications, pushSubscriptions, notes, credentialsVaultSalt, credentials }, null, 2) + '\n', { mode: 0o600 });
renameSync(`${file}.tmp`, file);
process.stdout.write(`Wrote ${entries.length} entries to data.json (previous entries replaced; deletion logs, ${clients.length} clients, ${documents.length} documents, ${reminders.length} reminders, ${notifications.length} notifications, ${pushSubscriptions.length} browser subscriptions, ${notes?.length || 0} task notes, and ${credentials.length} encrypted credential entries retained).\n`);
