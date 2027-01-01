import express from 'express';
import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { AsyncLocalStorage } from 'node:async_hooks';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import path from 'node:path';
import { AlignmentType, Document as WordDocument, Packer, Paragraph, Table, TableCell, TableRow, TextRun, WidthType } from 'docx';
import Docxtemplater from 'docxtemplater';
import multer from 'multer';
import dotenv from 'dotenv';
import { GridFSBucket, MongoClient, ObjectId } from 'mongodb';
import PizZip from 'pizzip';
import {
  registerDeploymentServerRoutes,
  validDeploymentProjectRecord,
  validDeploymentServerRecord
} from './deployment-servers.js';
const require = createRequire(import.meta.url);
const webPush = require('web-push');

const folder = path.dirname(fileURLToPath(import.meta.url));
const invoiceTemplateFile = path.join(folder, 'templates', 'airavata-invoice-template.docx');
const invoiceTemplateVersion = 'airavata-invoice-v1';
dotenv.config({ path: path.join(folder, '.env') });
const app = express();
const trackerUserId = process.env.TRACKER_USER_ID;
const trackerPassword = process.env.TRACKER_PASSWORD;
const sessionSecret = process.env.SESSION_SECRET;
const credentialsVaultPassword = process.env.CREDENTIALS_VAULT_PASSWORD;
const mongoUri = process.env.MONGODB_URI;
for (const key of ['TRACKER_USER_ID', 'TRACKER_PASSWORD', 'SESSION_SECRET', 'CREDENTIALS_VAULT_PASSWORD', 'MONGODB_URI']) {
  if (!process.env[key]) throw new Error(`Required environment variable ${key} is missing.`);
}
if (Buffer.byteLength(credentialsVaultPassword) < 16) {
  throw new Error('Required environment variable CREDENTIALS_VAULT_PASSWORD must be at least 16 characters.');
}
const mongoClient = new MongoClient(mongoUri, { serverSelectionTimeoutMS: 10000 });
const requestStorage = new AsyncLocalStorage();
const stateDocumentId = 'primary';
const stateCollectionName = 'airavata_money_tracker_state';
const documentBucketName = 'airavata_documents';
let stateCollection;
let documentBucket;
let currentStore;
let databaseHealthy = true;
let databaseWriteQueue = Promise.resolve();
const vapidSubjectValue = process.env.VAPID_SUBJECT?.trim() || '';
const vapidPublicKey = process.env.VAPID_PUBLIC_KEY?.trim() || '';
const vapidPrivateKey = process.env.VAPID_PRIVATE_KEY?.trim() || '';
const pushEnabled = configureVapid();
const sessionLifetimeMs = 3 * 24 * 60 * 60 * 1000;
const sessionCookie = 'airavata_tracker_session';
const activeSessions = new Map();
const sessionCollectionName = 'airavata_money_tracker_sessions';
let sessionCollection;
const loginAttempts = new Map();
const credentialsVaultUnlocks = new Map();
const credentialsVaultAttempts = new Map();
const credentialsVaultLifetimeMs = 30 * 60 * 1000;
const loginWindowMs = 15 * 60 * 1000;
const maxLoginAttempts = 10;
const maxClientHistoryBatchSize = 240;
app.disable('x-powered-by');
app.use(express.json({ limit: '96kb' }));
app.use((_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  res.set('X-Content-Type-Options', 'nosniff');
  next();
});
app.use((req, res, next) => {
  const context = { pendingWrites: [] };
  const originalEnd = res.end;
  res.end = function (...args) {
    const writes = context.pendingWrites.splice(0);
    if (writes.length === 0) return originalEnd.apply(this, args);
    Promise.all(writes)
      .then(() => originalEnd.apply(res, args))
      .catch(next);
    return this;
  };
  requestStorage.run(context, next);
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

const cycles = ['monthly', 'quarterly', 'yearly'];
const clientDateTimeZone = 'Asia/Kolkata';
const clientNearDays = 7;
function validDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validMonth(value) {
  return typeof value === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(value);
}

function validAmount(value, allowZero = false) {
  return typeof value === 'number' && Number.isFinite(value)
    && value >= (allowZero ? 0 : 0.01) && value <= 1e10
    && Math.abs(value * 100 - Math.round(value * 100)) < 0.0001;
}

function normalizeClient(client) {
  if (!client || typeof client !== 'object') return client;
  return {
    ...client,
    productService: client.productService ?? '',
    durationMonths: client.durationMonths ?? null,
    expiryDate: client.expiryDate ?? null,
    paymentStatusNote: client.paymentStatusNote ?? '',
    payments: Array.isArray(client.payments) ? client.payments.map(payment => ({
      ...payment,
      reason: payment.reason ?? '',
      adjustments: payment.adjustments ?? []
    })) : client.payments
  };
}

function validClient(client) {
  if (!client || typeof client.id !== 'string' || !client.id
      || typeof client.name !== 'string' || !client.name.trim() || client.name.length > 120
      || typeof client.email !== 'string' || client.email.length > 200
      || typeof client.phone !== 'string' || client.phone.length > 60
      || typeof client.details !== 'string' || client.details.length > 1000
      || typeof client.productService !== 'string' || client.productService.length > 180
      || (client.durationMonths !== null && (!Number.isInteger(client.durationMonths) || client.durationMonths < 1 || client.durationMonths > 120))
      || (client.expiryDate !== null && !validDate(client.expiryDate))
      || typeof client.paymentStatusNote !== 'string' || client.paymentStatusNote.length > 300
      || !cycles.includes(client.paymentCycle) || !validDate(client.startedOn)
      || !validAmount(client.expectedAmount, true)
      || !Array.isArray(client.payments) || !Array.isArray(client.invoices)) return false;
  if (client.payments.some(payment => !payment || typeof payment.id !== 'string'
      || !validDate(payment.date) || !validMonth(payment.periodStart) || !validMonth(payment.periodEnd)
      || payment.periodStart > payment.periodEnd || !validAmount(payment.amount)
      || typeof payment.note !== 'string' || payment.note.length > 300
      || typeof payment.reason !== 'string' || payment.reason.length > 500
      || !Array.isArray(payment.adjustments)
      || payment.adjustments.some(change => !change || typeof change.reason !== 'string' || !change.reason.trim() || change.reason.length > 500
        || typeof change.changedAt !== 'string' || !Number.isFinite(Date.parse(change.changedAt))
        || !validAmount(change.amountBefore) || !validAmount(change.amountAfter)
        || !validDate(change.dateBefore) || !validDate(change.dateAfter)
        || !validMonth(change.periodStartBefore) || !validMonth(change.periodEndBefore)
        || !validMonth(change.periodStartAfter) || !validMonth(change.periodEndAfter)))) return false;
  if (client.invoices.some(invoice => !invoice || typeof invoice.id !== 'string'
      || !validDate(invoice.issuedOn) || !validMonth(invoice.periodStart) || !validMonth(invoice.periodEnd)
      || invoice.periodStart > invoice.periodEnd || !validAmount(invoice.amount)
      || typeof invoice.reference !== 'string' || invoice.reference.length > 100
      || typeof invoice.sent !== 'boolean' || typeof invoice.cleared !== 'boolean'
      || (invoice.cleared && !invoice.sent)
      || (invoice.sentAt !== null && !validDate(invoice.sentAt))
      || (invoice.clearedAt !== null && !validDate(invoice.clearedAt)))) return false;
  return new Set(client.payments.map(payment => payment.id)).size === client.payments.length
    && new Set(client.invoices.map(invoice => invoice.id)).size === client.invoices.length;
}

function clientFields(body) {
  if (!body || typeof body !== 'object') return null;
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
  const details = typeof body.details === 'string' ? body.details.trim() : '';
  const productService = typeof body.productService === 'string' ? body.productService.trim() : '';
  const paymentStatusNote = typeof body.paymentStatusNote === 'string' ? body.paymentStatusNote.trim() : '';
  const durationMonths = body.durationMonths === '' || body.durationMonths == null ? null : Number(body.durationMonths);
  const expiryDate = body.expiryDate === '' || body.expiryDate == null ? null : body.expiryDate;
  if (!name || name.length > 120 || email.length > 200 || phone.length > 60 || details.length > 1000
      || productService.length > 180 || paymentStatusNote.length > 300
      || (durationMonths !== null && (!Number.isInteger(durationMonths) || durationMonths < 1 || durationMonths > 120))
      || (expiryDate !== null && !validDate(expiryDate))
      || !cycles.includes(body.paymentCycle) || !validDate(body.startedOn)
      || !validAmount(body.expectedAmount, true)) return null;
  return { name, email, phone, details, productService, durationMonths, expiryDate, paymentStatusNote,
    paymentCycle: body.paymentCycle, startedOn: body.startedOn, expectedAmount: body.expectedAmount };
}

function clientMonthOrdinal(value) {
  const [year, month] = value.split('-').map(Number);
  return year * 12 + month - 1;
}

function clientMonthAfter(value, count) {
  const ordinal = clientMonthOrdinal(value) + count;
  const year = Math.floor(ordinal / 12);
  return `${String(year).padStart(4, '0')}-${String(ordinal - year * 12 + 1).padStart(2, '0')}`;
}

function clientDateInMonth(month, day) {
  const [year, monthNumber] = month.split('-').map(Number);
  const lastDay = new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
  return `${month}-${String(Math.min(day, lastDay)).padStart(2, '0')}`;
}

function clientDaysUntil(from, to) {
  const [fromYear, fromMonth, fromDay] = from.split('-').map(Number);
  const [toYear, toMonth, toDay] = to.split('-').map(Number);
  return Math.round((Date.UTC(toYear, toMonth - 1, toDay) - Date.UTC(fromYear, fromMonth - 1, fromDay)) / 86_400_000);
}

function nextClientPaymentDate(client, asOf) {
  const months = client.paymentCycle === 'yearly' ? 12 : client.paymentCycle === 'quarterly' ? 3 : 1;
  const latest = client.payments.slice().sort((a, b) =>
    b.periodEnd.localeCompare(a.periodEnd) || b.date.localeCompare(a.date))[0] || null;
  const anchorDate = latest ? latest.date : client.startedOn;
  const anchorDay = Number(anchorDate.slice(8, 10));
  let dueMonth;
  if (latest) {
    dueMonth = clientMonthAfter(latest.periodEnd, 1);
  } else {
    const elapsedMonths = Math.max(0, clientMonthOrdinal(asOf.slice(0, 7)) - clientMonthOrdinal(client.startedOn.slice(0, 7)));
    dueMonth = clientMonthAfter(client.startedOn.slice(0, 7), Math.floor(elapsedMonths / months) * months);
  }
  let dueDate = clientDateInMonth(dueMonth, anchorDay);
  let attempts = 0;
  while (dueDate < asOf && attempts < 240) {
    dueMonth = clientMonthAfter(dueMonth, months);
    dueDate = clientDateInMonth(dueMonth, anchorDay);
    attempts += 1;
  }
  return dueDate;
}

function clientTimeline(client, asOf) {
  const paymentDate = nextClientPaymentDate(client, asOf);
  const paymentDays = clientDaysUntil(asOf, paymentDate);
  const expiryDays = client.expiryDate ? clientDaysUntil(asOf, client.expiryDate) : null;
  const nearDates = [];
  if (paymentDays >= 0 && paymentDays <= clientNearDays) {
    nearDates.push({ type: 'payment', date: paymentDate, days: paymentDays });
  }
  if (expiryDays !== null && expiryDays >= 0 && expiryDays <= clientNearDays) {
    nearDates.push({ type: 'expiry', date: client.expiryDate, days: expiryDays });
  }
  return {
    paymentDate,
    paymentStatus: paymentDays <= clientNearDays ? 'near' : 'upcoming',
    paymentDays,
    expiryDate: client.expiryDate,
    expiryStatus: expiryDays === null ? null : expiryDays < 0 ? 'expired' : expiryDays <= clientNearDays ? 'near' : 'upcoming',
    expiryDays,
    nearDates
  };
}

function validPeriod(body) {
  return validMonth(body.periodStart) && validMonth(body.periodEnd) && body.periodStart <= body.periodEnd;
}

function periodsOverlap(a, b) {
  return a.periodStart <= b.periodEnd && a.periodEnd >= b.periodStart;
}

const documentTypes = ['invoice', 'quotation', 'srs', 'other'];
const reminderTypes = ['meeting', 'event', 'task', 'other'];
const reminderStatuses = ['scheduled', 'completed', 'canceled'];
function validDocument(record) {
  return Boolean(record && typeof record.id === 'string' && record.id
    && documentTypes.includes(record.type)
    && typeof record.title === 'string' && record.title.length > 0 && record.title.length <= 180
    && typeof record.number === 'string' && record.number.length <= 100
    && (record.clientId === null || typeof record.clientId === 'string')
    && typeof record.clientName === 'string' && record.clientName.length <= 180
    && (record.issueDate === null || validDate(record.issueDate))
    && (record.amount === null || validAmount(record.amount, true))
    && typeof record.note === 'string' && record.note.length <= 1000
    && ['generated', 'uploaded'].includes(record.source)
    && (record.demo === undefined || typeof record.demo === 'boolean')
    && (record.sourceData === undefined || (record.source === 'generated'
      && record.sourceData && typeof record.sourceData === 'object'
      && record.sourceData.type === record.type))
    && (record.fileType === undefined || ['pdf', 'docx'].includes(record.fileType))
    && (record.templateVersion === undefined || record.templateVersion === invoiceTemplateVersion)
    && typeof record.originalName === 'string' && record.originalName.length <= 255
    && (record.fileId === undefined || (typeof record.fileId === 'string' && ObjectId.isValid(record.fileId)))
    && typeof record.createdAt === 'string' && Number.isFinite(Date.parse(record.createdAt)));
}

function validTime(value) {
  return typeof value === 'string' && /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value);
}

function validTimeZone(value) {
  if (typeof value !== 'string' || !value || value.length > 80) return false;
  try { new Intl.DateTimeFormat('en-US', { timeZone: value }); return true; } catch { return false; }
}

function validReminder(reminder) {
  return Boolean(reminder && typeof reminder.id === 'string' && reminder.id
    && reminderTypes.includes(reminder.type)
    && typeof reminder.title === 'string' && reminder.title.trim() && reminder.title.length <= 160
    && typeof reminder.description === 'string' && reminder.description.length <= 2000
    && validDate(reminder.date)
    && (reminder.time === null || validTime(reminder.time))
    && validTimeZone(reminder.timeZone)
    && reminderStatuses.includes(reminder.status)
    && typeof reminder.cancelReason === 'string' && reminder.cancelReason.length <= 500
    && (reminder.status !== 'canceled' || reminder.cancelReason.trim())
    && (reminder.completedAt === null || (typeof reminder.completedAt === 'string' && Number.isFinite(Date.parse(reminder.completedAt))))
    && (reminder.notifiedAt === null || (typeof reminder.notifiedAt === 'string' && Number.isFinite(Date.parse(reminder.notifiedAt))))
    && typeof reminder.createdAt === 'string' && Number.isFinite(Date.parse(reminder.createdAt))
    && typeof reminder.updatedAt === 'string' && Number.isFinite(Date.parse(reminder.updatedAt)));
}

function validReminderNotification(notification) {
  const deploymentFailure = notification?.type === 'deployment';
  const clientDateAlert = notification?.type === 'client';
  return Boolean(notification && typeof notification.id === 'string' && notification.id
    && typeof notification.reminderId === 'string' && notification.reminderId
    && typeof notification.title === 'string' && notification.title.length <= 160
    && (deploymentFailure
      ? typeof notification.deploymentProjectId === 'string' && notification.deploymentProjectId.length <= 100
        && typeof notification.message === 'string' && notification.message.length <= 500
      : clientDateAlert
        ? typeof notification.clientId === 'string' && notification.clientId.length <= 100
          && ['payment', 'expiry'].includes(notification.clientDateType)
          && typeof notification.message === 'string' && notification.message.length <= 500
        : reminderTypes.includes(notification.type))
    && validDate(notification.date)
    && (notification.time === null || validTime(notification.time))
    && typeof notification.createdAt === 'string' && Number.isFinite(Date.parse(notification.createdAt))
    && (notification.acknowledgedAt === null || (typeof notification.acknowledgedAt === 'string' && Number.isFinite(Date.parse(notification.acknowledgedAt)))));
}

function validPushSubscription(subscription) {
  return Boolean(subscription && typeof subscription.id === 'string' && subscription.id
    && typeof subscription.endpoint === 'string' && subscription.endpoint.length <= 2048
    && subscription.endpoint.startsWith('https://')
    && subscription.keys && typeof subscription.keys.p256dh === 'string' && subscription.keys.p256dh.length <= 256
    && typeof subscription.keys.auth === 'string' && subscription.keys.auth.length <= 256
    && typeof subscription.createdAt === 'string' && Number.isFinite(Date.parse(subscription.createdAt)));
}

function isValidVapidSubject(subject) {
  if (typeof subject !== 'string' || !subject.trim()) return false;
  if (/^mailto:/i.test(subject)) return /^mailto:[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/i.test(subject);
  try {
    const url = new URL(subject);
    const hostname = url.hostname.toLowerCase();
    return url.protocol === 'https:'
      && !url.username && !url.password
      && hostname.includes('.')
      && hostname !== 'localhost'
      && !hostname.endsWith('.localhost')
      && !hostname.endsWith('.local')
      && !hostname.endsWith('.internal')
      && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)
      && !hostname.includes(':');
  } catch {
    return false;
  }
}

function configureVapid() {
  const variables = {
    VAPID_SUBJECT: vapidSubjectValue,
    VAPID_PUBLIC_KEY: vapidPublicKey,
    VAPID_PRIVATE_KEY: vapidPrivateKey
  };
  const missing = Object.entries(variables).filter(([, value]) => !value).map(([name]) => name);
  const validSubject = isValidVapidSubject(vapidSubjectValue);

  if (!validSubject) {
    process.stderr.write('VAPID_SUBJECT is missing or invalid. Set it to a mailto: address or a public https:// URL, not localhost or http://. Browser push is disabled.\n');
  }
  if (missing.length) {
    process.stderr.write(`VAPID setup skipped; missing environment variable(s): ${missing.join(', ')}.\n`);
    return false;
  }
  if (!validSubject) return false;

  try {
    webPush.setVapidDetails(vapidSubjectValue, vapidPublicKey, vapidPrivateKey);
    return true;
  } catch {
    process.stderr.write('VAPID setup failed. Check VAPID_SUBJECT, VAPID_PUBLIC_KEY, and VAPID_PRIVATE_KEY; browser push is disabled.\n');
    return false;
  }
}

function localDateForZone(value, timeZone) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {
    timeZone, year: 'numeric', month: '2-digit', day: '2-digit'
  }).formatToParts(value).map(part => [part.type, part.value]));
  return `${parts.year}-${parts.month}-${parts.day}`;
}

function zonedDateTimeToMs(date, time, timeZone) {
  const [year, month, day] = date.split('-').map(Number);
  const [hour, minute] = time.split(':').map(Number);
  const desired = Date.UTC(year, month - 1, day, hour, minute);
  let guess = desired;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {
      timeZone, year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
    }).formatToParts(new Date(guess)).map(part => [part.type, part.value]));
    const observed = Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day),
      Number(parts.hour), Number(parts.minute), Number(parts.second));
    const correction = desired - observed;
    if (!correction) break;
    guess += correction;
  }
  return guess;
}

function reminderFields(body) {
  if (!body || typeof body !== 'object') return null;
  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  const time = body.time === '' || body.time === undefined || body.time === null ? null : body.time;
  if (!title || title.length > 160 || description.length > 2000
      || !reminderTypes.includes(body.type) || !validDate(body.date)
      || (time !== null && !validTime(time)) || !validTimeZone(body.timeZone)) return null;
  return { title, type: body.type, description, date: body.date, time, timeZone: body.timeZone };
}

function validTaskNote(note) {
  return Boolean(note && typeof note.id === 'string' && note.id
    && typeof note.content === 'string' && note.content.trim() && note.content.length <= 3000
    && ['pending', 'completed'].includes(note.status)
    && typeof note.assignedTo === 'string' && note.assignedTo.length > 0
    && typeof note.createdAt === 'string' && Number.isFinite(Date.parse(note.createdAt))
    && typeof note.updatedAt === 'string' && Number.isFinite(Date.parse(note.updatedAt)));
}

const initialTaskUserNames = ['Aniket', 'Abhijeet', 'Sairaj', 'Sejal'];
function createInitialTaskUsers() {
  const now = new Date().toISOString();
  return initialTaskUserNames.map(name => ({ id: randomUUID(), name, createdAt: now, updatedAt: now }));
}

function validTaskUser(user) {
  return Boolean(user && typeof user.id === 'string' && user.id
    && typeof user.name === 'string' && user.name.trim() && user.name.length <= 80
    && typeof user.createdAt === 'string' && Number.isFinite(Date.parse(user.createdAt))
    && typeof user.updatedAt === 'string' && Number.isFinite(Date.parse(user.updatedAt)));
}

function taskUserFields(body) {
  if (!body || typeof body !== 'object' || typeof body.name !== 'string') return null;
  const name = body.name.trim();
  return name && name.length <= 80 ? { name } : null;
}

function taskNoteFields(body, existingStatus = 'pending', existingAssignee = 'all') {
  if (!body || typeof body !== 'object') return null;
  const content = typeof body.content === 'string' ? body.content.trim() : '';
  const status = body.status === undefined ? existingStatus : body.status;
  const assignedTo = body.assignedTo === undefined ? existingAssignee : body.assignedTo;
  if (!content || content.length > 3000 || !['pending', 'completed'].includes(status)
      || typeof assignedTo !== 'string' || !assignedTo) return null;
  return { content, status, assignedTo };
}

const credentialCategories = ['account', 'server', 'database', 'network', 'other'];
function credentialFields(body) {
  if (!body || typeof body !== 'object') return null;
  const text = (key, maxLength, trim = true) => {
    if (body[key] === undefined || body[key] === null) return '';
    if (typeof body[key] !== 'string' || body[key].length > maxLength) return null;
    return trim ? body[key].trim() : body[key];
  };
  const label = text('label', 120);
  const category = body.category;
  const username = text('username', 200);
  const host = text('host', 250);
  const port = text('port', 20);
  const database = text('database', 200);
  const url = text('url', 1000);
  const connectionString = text('connectionString', 3000, false);
  const secret = text('secret', 3000, false);
  const notes = text('notes', 2000, false);
  if (!label || !credentialCategories.includes(category)
      || [username, host, port, database, url, connectionString, secret, notes].some(value => value === null)) return null;
  return { label, category, username, host, port, database, url, connectionString, secret, notes };
}

function validCredentialPayload(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const fields = credentialFields(value);
  return Boolean(fields && Object.keys(fields).every(key => fields[key] === value[key]));
}

function validBase64Url(value, expectedBytes) {
  if (typeof value !== 'string' || !value) return false;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.length === expectedBytes && decoded.toString('base64url') === value;
}

function validCredentialEnvelope(record) {
  return Boolean(record && typeof record === 'object'
    && typeof record.id === 'string' && record.id.length > 0 && record.id.length <= 100
    && validBase64Url(record.iv, 12)
    && validBase64Url(record.tag, 16)
    && typeof record.ciphertext === 'string' && record.ciphertext.length > 0 && record.ciphertext.length <= 100000
    && typeof record.createdAt === 'string' && Number.isFinite(Date.parse(record.createdAt))
    && typeof record.updatedAt === 'string' && Number.isFinite(Date.parse(record.updatedAt)));
}

function validVaultSalt(value) {
  return validBase64Url(value, 16);
}

function deriveCredentialsVaultKey(password, salt) {
  return scryptSync(password, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

function encryptCredential(fields, key, id = randomUUID(), createdAt = new Date().toISOString()) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(id, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(fields), 'utf8'), cipher.final()]);
  return {
    id, iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url'),
    ciphertext: ciphertext.toString('base64url'), createdAt, updatedAt: new Date().toISOString()
  };
}

function decryptCredential(record, key) {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(record.iv, 'base64url'));
  decipher.setAAD(Buffer.from(record.id, 'utf8'));
  decipher.setAuthTag(Buffer.from(record.tag, 'base64url'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, 'base64url')),
    decipher.final()
  ]).toString('utf8');
  const payload = JSON.parse(plaintext);
  if (!validCredentialPayload(payload)) throw new Error('Invalid vault entry.');
  return { id: record.id, ...payload, createdAt: record.createdAt, updatedAt: record.updatedAt };
}

const permanentDeletionTypes = ['entry', 'client', 'payment', 'clientInvoice', 'document', 'reminder', 'note', 'taskUser', 'credential', 'deploymentServer', 'deploymentProject'];
function validPermanentDeletion(record) {
  return Boolean(record && typeof record.id === 'string' && record.id
    && permanentDeletionTypes.includes(record.recordType)
    && typeof record.recordId === 'string' && record.recordId.length <= 100
    && typeof record.summary === 'string' && record.summary.length > 0 && record.summary.length <= 300
    && typeof record.details === 'string' && record.details.length <= 500
    && (record.amount === null || validAmount(record.amount, true))
    && typeof record.deletedAt === 'string' && Number.isFinite(Date.parse(record.deletedAt)));
}

function safeOriginalName(value) {
  return path.basename(String(value || 'document.pdf'))
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/:"*?<>|]/g, '_')
    .slice(0, 180) || 'document.pdf';
}

function normalizeStore(data) {
  const store = Array.isArray(data) ? {
    entries: data, deletionLog: [], recordDeletionLog: [], clients: [], documents: [],
    reminders: [], notifications: [], pushSubscriptions: [], notes: [], taskUsers: createInitialTaskUsers(), credentialsVaultSalt: '', credentials: [],
    deploymentServers: [],
    deploymentProjects: []
  } : {
    ...data,
    recordDeletionLog: data.recordDeletionLog || [],
    clients: (data.clients || []).map(normalizeClient),
    documents: data.documents || [],
    reminders: data.reminders || [],
    notifications: data.notifications || [],
    pushSubscriptions: data.pushSubscriptions || [],
    notes: (data.notes || []).map(note => ({ ...note, status: note.status || 'pending', assignedTo: note.assignedTo || 'all' })),
    taskUsers: data.taskUsers === undefined ? createInitialTaskUsers() : data.taskUsers,
    credentialsVaultSalt: data.credentialsVaultSalt || '',
    credentials: data.credentials || [],
    deploymentServers: data.deploymentServers || [],
    deploymentProjects: data.deploymentProjects || []
  };
  if (!store || !Array.isArray(store.entries) || !Array.isArray(store.deletionLog)
      || !Array.isArray(store.recordDeletionLog)
      || !Array.isArray(store.clients) || !Array.isArray(store.documents)
      || !Array.isArray(store.reminders) || !Array.isArray(store.notifications) || !Array.isArray(store.pushSubscriptions)
      || !Array.isArray(store.notes) || !Array.isArray(store.taskUsers) || !Array.isArray(store.credentials) || !Array.isArray(store.deploymentServers)
      || !Array.isArray(store.deploymentProjects)
      || (store.credentialsVaultSalt !== '' && !validVaultSalt(store.credentialsVaultSalt))
      || (store.credentials.length > 0 && !validVaultSalt(store.credentialsVaultSalt))
      || (store.deploymentServers.length > 0 && !validVaultSalt(store.credentialsVaultSalt))
      || store.credentials.some(item => !validCredentialEnvelope(item))
      || new Set(store.credentials.map(item => item.id)).size !== store.credentials.length
      || store.deploymentServers.some(item => !validDeploymentServerRecord(item))
      || new Set(store.deploymentServers.map(item => item.id)).size !== store.deploymentServers.length
      || store.deploymentProjects.some(item => !validDeploymentProjectRecord(item)
        || !store.deploymentServers.some(server => server.id === item.serverId))
      || new Set(store.deploymentProjects.map(item => item.id)).size !== store.deploymentProjects.length
      || store.entries.some(e => !valid(e) || typeof e.id !== 'string')
      || new Set(store.entries.map(e => e.id)).size !== store.entries.length
      || store.deletionLog.some(item => !item || typeof item.id !== 'string'
        || typeof item.deletedAt !== 'string' || !Number.isFinite(Date.parse(item.deletedAt))
        || (item.restoredAt !== undefined && (typeof item.restoredAt !== 'string' || !Number.isFinite(Date.parse(item.restoredAt))))
        || (item.position !== undefined && (!Number.isInteger(item.position) || item.position < 0))
        || !item.entry || !valid(item.entry) || typeof item.entry.id !== 'string')
      || store.clients.some(client => !validClient(client))
      || new Set(store.clients.map(client => client.id)).size !== store.clients.length
      || store.recordDeletionLog.some(item => !validPermanentDeletion(item))
      || new Set(store.recordDeletionLog.map(item => item.id)).size !== store.recordDeletionLog.length
      || store.documents.some(document => !validDocument(document))
      || new Set(store.documents.map(document => document.id)).size !== store.documents.length
      || store.reminders.some(reminder => !validReminder(reminder))
      || new Set(store.reminders.map(reminder => reminder.id)).size !== store.reminders.length
      || store.notifications.some(notification => !validReminderNotification(notification))
      || new Set(store.notifications.map(notification => notification.id)).size !== store.notifications.length
      || store.taskUsers.some(user => !validTaskUser(user))
      || new Set(store.taskUsers.map(user => user.id)).size !== store.taskUsers.length
      || new Set(store.taskUsers.map(user => user.name.trim().toLocaleLowerCase('en-IN'))).size !== store.taskUsers.length
      || store.pushSubscriptions.some(subscription => !validPushSubscription(subscription))
      || new Set(store.pushSubscriptions.map(subscription => subscription.endpoint)).size !== store.pushSubscriptions.length
      || store.notes.some(note => !validTaskNote(note)
        || (note.assignedTo !== 'all' && !store.taskUsers.some(user => user.id === note.assignedTo)))
      || new Set(store.notes.map(note => note.id)).size !== store.notes.length) {
    throw new Error('MongoDB contains invalid tracker records or encrypted credentials.');
  }
  return store;
}

function readStore() {
  if (!databaseHealthy) throw new Error('MongoDB storage is unavailable. Restore connectivity and restart the server.');
  if (!currentStore) throw new Error('MongoDB tracker state has not been loaded.');
  return currentStore;
}

function save(store, waitForResponse = true) {
  if (!databaseHealthy || !stateCollection) throw new Error('MongoDB storage is unavailable.');
  const context = requestStorage.getStore();
  const snapshot = structuredClone(store);
  const write = databaseWriteQueue.then(() => {
    if (!databaseHealthy) throw new Error('MongoDB storage unavailable.');
    return stateCollection.replaceOne(
      { _id: stateDocumentId },
      { _id: stateDocumentId, state: snapshot, updatedAt: new Date().toISOString() },
      { upsert: true }
    );
  }).catch(() => {
    databaseHealthy = false;
    process.stderr.write(`MongoDB write failed; tracker requests are paused until the server is restarted.\n`);
    throw new Error('MongoDB write failed.');
  });
  databaseWriteQueue = write.catch(() => {});
  if (context && waitForResponse) context.pendingWrites.push(write);
  return write;
}

function uploadPdf(documentId, content) {
  return new Promise((resolve, reject) => {
    const upload = documentBucket.openUploadStream(`${documentId}.pdf`, {
      metadata: { documentId }
    });
    upload.once('error', reject);
    upload.once('finish', () => resolve(upload.id));
    upload.end(content);
  });
}

function uploadDocx(documentId, content) {
  return new Promise((resolve, reject) => {
    const upload = documentBucket.openUploadStream(`${documentId}.docx`, {
      metadata: { documentId, contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' }
    });
    upload.once('error', reject);
    upload.once('finish', () => resolve(upload.id));
    upload.end(content);
  });
}

function documentIsDocx(record) {
  return record.fileType === 'docx' || /\.docx$/i.test(record.originalName || '');
}

function generatedDocumentHasSource(record) {
  return record.source === 'generated' && record.sourceData && typeof record.sourceData === 'object';
}

function documentDownloadName(record, extension) {
  const base = String(record.number || record.title || 'document').replace(/\.[^.]+$/, '');
  return safeOriginalName(`${base}.${extension}`);
}

async function findDocumentFile(record) {
  if (record.fileId && ObjectId.isValid(record.fileId)) {
    const stored = await documentBucket.find({ _id: new ObjectId(record.fileId) }).limit(1).next();
    if (stored) return stored;
  }
  const extension = documentIsDocx(record) ? 'docx' : 'pdf';
  return documentBucket.find({ filename: `${record.id}.${extension}` })
    .sort({ uploadDate: -1 })
    .limit(1)
    .next();
}

async function deletePdfFile(fileId) {
  if (fileId && ObjectId.isValid(String(fileId))) {
    await documentBucket.delete(new ObjectId(String(fileId))).catch(error => {
      if (error.codeName !== 'FileNotFound') throw error;
    });
  }
}

function logPermanentDeletion(store, recordType, recordId, summary, amount = null, details = '') {
  store.recordDeletionLog.unshift({
    id: randomUUID(), deletedAt: new Date().toISOString(), recordType, recordId,
    summary: String(summary).slice(0, 300), amount, details: String(details).slice(0, 500)
  });
}

function notificationForReminder(reminder, createdAt = new Date().toISOString()) {
  return {
    id: randomUUID(), reminderId: reminder.id, title: reminder.title, type: reminder.type,
    date: reminder.date, time: reminder.time, createdAt, acknowledgedAt: null
  };
}

function reconcileClientDateNotifications(store, now = new Date()) {
  const asOf = localDateForZone(now, clientDateTimeZone);
  const createdAt = now.toISOString();
  const timelines = new Map(store.clients.map(client => [client.id, clientTimeline(client, asOf)]));
  let changed = false;
  const created = [];

  store.notifications.forEach(notification => {
    if (notification.type !== 'client' || notification.acknowledgedAt) return;
    const client = store.clients.find(item => item.id === notification.clientId);
    if (!client) {
      notification.acknowledgedAt = createdAt;
      changed = true;
      return;
    }
    const timeline = timelines.get(client.id);
    const currentDate = notification.clientDateType === 'payment' ? timeline.paymentDate : timeline.expiryDate;
    if (notification.date >= asOf && currentDate !== notification.date) {
      notification.acknowledgedAt = createdAt;
      changed = true;
    }
  });

  store.clients.forEach(client => {
    const timeline = timelines.get(client.id);
    timeline.nearDates.forEach(item => {
      const reminderId = `client:${client.id}:${item.type}:${item.date}`;
      if (store.notifications.some(notification => notification.reminderId === reminderId)) return;
      const label = item.type === 'payment' ? 'payment or renewal' : 'expiry';
      const when = item.days === 0 ? 'today' : `in ${item.days} day${item.days === 1 ? '' : 's'}`;
      const notification = {
        id: randomUUID(),
        reminderId,
        clientId: client.id,
        clientDateType: item.type,
        title: `${client.name}: ${item.type === 'payment' ? 'payment' : 'expiry'} near`.slice(0, 160),
        type: 'client',
        message: `${client.name}'s ${label} date is ${item.date} (${when}).`,
        date: item.date,
        time: null,
        createdAt,
        acknowledgedAt: null
      };
      store.notifications.unshift(notification);
      created.push(notification);
      changed = true;
    });
  });

  if (changed) store.notifications = store.notifications.slice(0, 500);
  return { changed, created };
}

function acknowledgeReminderNotifications(store, reminderId, timestamp = new Date().toISOString()) {
  store.notifications.forEach(notification => {
    if (notification.reminderId === reminderId && !notification.acknowledgedAt) notification.acknowledgedAt = timestamp;
  });
}

async function sendReminderPushes(notifications, subscriptions) {
  if (!pushEnabled || !notifications.length || !subscriptions.length) return;
  const staleEndpoints = new Set();
  const payload = JSON.stringify({
    title: 'Airavata Management Software',
    body: notifications.length === 1 ? 'A reminder is due. Open the tracker to view it.' : `${notifications.length} reminders are due. Open the tracker to view them.`,
    url: '/#notifications'
  });
  await Promise.all(notifications.flatMap(notification => subscriptions.map(async subscription => {
    try {
      await webPush.sendNotification(subscription, payload, { TTL: 86400, topic: notification.id.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32) });
    } catch (error) {
      if (error.statusCode === 404 || error.statusCode === 410) staleEndpoints.add(subscription.endpoint);
      else process.stderr.write(`Reminder push delivery failed (${error.statusCode || 'network error'}).\n`);
    }
  })));
  if (staleEndpoints.size) {
    const latest = readStore();
    latest.pushSubscriptions = latest.pushSubscriptions.filter(item => !staleEndpoints.has(item.endpoint));
    await save(latest);
  }
}

let reminderSchedulerRunning = false;
async function dispatchTimedReminders() {
  if (reminderSchedulerRunning) return;
  reminderSchedulerRunning = true;
  try {
    const store = readStore();
    const now = Date.now();
    const nowDate = new Date(now);
    const dueNotifications = [];
    store.reminders.forEach(reminder => {
      if (reminder.status !== 'scheduled' || !reminder.time || reminder.notifiedAt) return;
      if (zonedDateTimeToMs(reminder.date, reminder.time, reminder.timeZone) > now) return;
      const notifiedAt = new Date(now).toISOString();
      reminder.notifiedAt = notifiedAt;
      reminder.updatedAt = notifiedAt;
      const notification = notificationForReminder(reminder, notifiedAt);
      store.notifications.unshift(notification);
      dueNotifications.push(notification);
    });
    const clientDispatch = reconcileClientDateNotifications(store, nowDate);
    if (dueNotifications.length || clientDispatch.changed) {
      store.notifications = store.notifications.slice(0, 500);
      await save(store);
      await sendReminderPushes(dueNotifications, store.pushSubscriptions);
    }
  } catch (error) {
    process.stderr.write(`Reminder scheduler failed: ${error.message}\n`);
  } finally {
    reminderSchedulerRunning = false;
  }
}

function documentDate(value) {
  if (!value) return '—';
  return new Date(`${value}T12:00:00Z`).toLocaleDateString('en-IN', {
    day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC'
  });
}

function documentMoney(value) {
  return new Intl.NumberFormat('en-IN', {
    style: 'currency', currency: 'INR', minimumFractionDigits: 2, maximumFractionDigits: 2
  }).format(value);
}

function cleanDocumentText(value, limit) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, limit);
}

function buildDocumentData(body, store) {
  if (!body || typeof body !== 'object' || !documentTypes.includes(body.type)) return { error: 'Choose a supported document type.' };
  const type = body.type;
  const title = cleanDocumentText(body.title, 180);
  const number = cleanDocumentText(body.number, 100);
  const issueDate = body.issueDate;
  if (!title || !validDate(issueDate)) return { error: 'Enter a document title and a valid date.' };

  const clientId = typeof body.clientId === 'string' && body.clientId ? body.clientId : null;
  const client = clientId ? store.clients.find(item => item.id === clientId) : null;
  if (clientId && !client) return { error: 'The selected client no longer exists. Refresh and choose again.' };
  const clientName = client ? client.name : cleanDocumentText(body.clientName, 180);
  const clientAddress = typeof body.clientAddress === 'string'
    ? cleanDocumentText(body.clientAddress, 500)
    : client ? cleanDocumentText(client.details, 500) : '';
  if ((type === 'invoice' || type === 'quotation') && !clientName) return { error: 'Enter the client or recipient name.' };

  const dueDate = body.dueDate === '' || body.dueDate == null ? null : body.dueDate;
  if (dueDate && !validDate(dueDate)) return { error: 'Enter a valid due date or quotation expiry date.' };
  const result = {
    type, title, number, issueDate, dueDate, clientId, clientName, clientAddress,
    clientEmail: client?.email || '',
    clientPhone: client?.phone || '',
    amount: null
  };

  if (type === 'invoice' || type === 'quotation') {
    if (!Array.isArray(body.items) || !body.items.length || body.items.length > 200) {
      return { error: 'Add between 1 and 200 line items.' };
    }
    const items = [];
    let subtotalPaise = 0;
    for (const item of body.items) {
      const description = cleanDocumentText(item?.description, 300);
      const quantity = Number(item?.quantity);
      const rate = item?.rate;
      if (!description || !Number.isFinite(quantity) || quantity <= 0 || quantity > 100000
          || !validAmount(rate, true)) return { error: 'Each line item needs a description, positive quantity, and valid rate.' };
      const lineTotal = Math.round(quantity * rate * 100) / 100;
      if (!validAmount(lineTotal, true)) return { error: 'A line item total exceeds the supported amount.' };
      subtotalPaise += Math.round(lineTotal * 100);
      items.push({ description, quantity, rate, lineTotal });
    }
    const subtotal = subtotalPaise / 100;
    const taxRate = body.taxRate === '' || body.taxRate == null ? null : Number(body.taxRate);
    if (taxRate !== null && (!Number.isFinite(taxRate) || taxRate < 0 || taxRate > 100
        || Math.abs(taxRate * 100 - Math.round(taxRate * 100)) > 0.0001)) {
      return { error: 'Tax rate must be between 0 and 100 with up to two decimal places.' };
    }
    const taxAmount = taxRate === null ? 0 : Math.round(subtotalPaise * taxRate / 100) / 100;
    const total = subtotal + taxAmount;
    if (!validAmount(total, true)) return { error: 'The document total exceeds the supported amount.' };
    Object.assign(result, {
      items, subtotal, taxRate, taxAmount, total,
      terms: cleanDocumentText(body.terms, 5000),
      amount: total
    });
  } else if (type === 'srs') {
    Object.assign(result, {
      projectName: cleanDocumentText(body.projectName, 180) || title,
      version: cleanDocumentText(body.version, 50),
      summary: cleanDocumentText(body.summary, 8000),
      scope: cleanDocumentText(body.scope, 8000),
      requirements: cleanDocumentText(body.requirements, 16000),
      acceptanceCriteria: cleanDocumentText(body.acceptanceCriteria, 8000)
    });
  } else {
    const bodyText = cleanDocumentText(body.body, 30000);
    if (!bodyText) return { error: 'Enter the document content.' };
    result.body = bodyText;
  }
  return { data: result };
}

function documentSourceData(data) {
  const common = {
    type: data.type, title: data.title, number: data.number,
    clientId: data.clientId, clientName: data.clientName, clientAddress: data.clientAddress || '',
    issueDate: data.issueDate, dueDate: data.dueDate
  };
  if (data.type === 'invoice' || data.type === 'quotation') {
    return { ...common, items: data.items.map(item => ({ description: item.description, quantity: item.quantity, rate: item.rate })),
      taxRate: data.taxRate, terms: data.terms };
  }
  if (data.type === 'srs') {
    return { ...common, projectName: data.projectName, version: data.version, summary: data.summary,
      scope: data.scope, requirements: data.requirements, acceptanceCriteria: data.acceptanceCriteria };
  }
  return { ...common, body: data.body };
}

function invoiceDate(value) {
  if (!value) return '—';
  const [year, month, day] = value.split('-');
  return `${day}/${month}/${year}`;
}

function invoiceAmountNumber(value) {
  const hasPaise = Math.round(Number(value) * 100) % 100 !== 0;
  return new Intl.NumberFormat('en-IN', {
    minimumFractionDigits: hasPaise ? 2 : 0,
    maximumFractionDigits: 2
  }).format(value);
}

function numberWordsUnderThousand(value) {
  const ones = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine',
    'Ten', 'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen', 'Seventeen', 'Eighteen', 'Nineteen'];
  const tens = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];
  if (value < 20) return ones[value];
  if (value < 100) return `${tens[Math.floor(value / 10)]}${value % 10 ? ` ${ones[value % 10]}` : ''}`;
  return `${ones[Math.floor(value / 100)]} Hundred${value % 100 ? ` ${numberWordsUnderThousand(value % 100)}` : ''}`;
}

function numberWordsBelowTenThousand(value) {
  if (value < 1000) return numberWordsUnderThousand(value);
  return `One Thousand${value % 1000 ? ` ${numberWordsUnderThousand(value % 1000)}` : ''}`;
}

function rupeesInWords(value) {
  const roundedPaise = Math.round(value * 100);
  const rupees = Math.floor(roundedPaise / 100);
  const paise = roundedPaise % 100;
  let remainder = rupees;
  const parts = [];
  for (const [unit, label] of [[10000000, 'Crore'], [100000, 'Lakh'], [1000, 'Thousand'], [100, 'Hundred']]) {
    const quantity = Math.floor(remainder / unit);
    if (quantity) {
      parts.push(`${numberWordsBelowTenThousand(quantity)} ${label}`);
      remainder %= unit;
    }
  }
  if (remainder) parts.push(numberWordsUnderThousand(remainder));
  if (!parts.length) parts.push('Zero');
  return `${parts.join(' ')}${paise ? ` and ${numberWordsUnderThousand(paise)} Paise` : ''} Only`;
}

async function generateInvoiceTemplateDocx(data) {
  const zip = new PizZip(readFileSync(invoiceTemplateFile));
  const document = new Docxtemplater(zip, { paragraphLoop: true, linebreaks: true });
  const hasTax = data.taxRate !== null && data.taxRate > 0;
  document.render({
    items: data.items.map((item, index) => ({
      lineNumber: String(index + 1),
      description: item.description,
      amount: invoiceAmountNumber(item.lineTotal)
    })),
    amountWords: rupeesInWords(data.total),
    total: invoiceAmountNumber(data.total),
    amountLabel: hasTax ? 'Subtotal' : 'Amount',
    amountValue: invoiceAmountNumber(hasTax ? data.subtotal : data.total),
    taxLabel: hasTax ? `Tax (${invoiceAmountNumber(data.taxRate)}%)` : 'Subtotal',
    taxAmount: invoiceAmountNumber(hasTax ? data.taxAmount : data.subtotal),
    documentDate: invoiceDate(data.issueDate),
    dueDate: invoiceDate(data.dueDate),
    clientName: data.clientName || '—',
    clientAddress: data.clientAddress || '—',
    number: data.number || '—',
    notes: data.terms || 'Thank you for your Business'
  });
  return document.getZip().generate({ type: 'nodebuffer', compression: 'DEFLATE' });
}

function wordTextParagraph(value, options = {}) {
  return new Paragraph({
    children: [new TextRun({
      text: String(value ?? ''),
      bold: Boolean(options.bold),
      color: options.color || '233247',
      size: options.size || 21
    })],
    alignment: options.alignment,
    spacing: { after: options.after ?? 120 }
  });
}

function wordMetaParagraph(label, value) {
  if (!value) return null;
  return new Paragraph({
    children: [
      new TextRun({ text: `${label}: `, bold: true, color: '53657A', size: 19 }),
      new TextRun({ text: String(value), color: '233247', size: 19 })
    ],
    spacing: { after: 80 }
  });
}

function wordSectionHeading(value) {
  return new Paragraph({
    children: [new TextRun({ text: value, bold: true, color: '245A92', size: 23 })],
    spacing: { before: 220, after: 90 }
  });
}

function wordTableCell(value, options = {}) {
  return new TableCell({
    children: [new Paragraph({
      children: [new TextRun({
        text: String(value ?? ''),
        bold: Boolean(options.bold),
        color: options.bold ? '173F72' : '233247',
        size: 18
      })],
      alignment: options.alignment,
      spacing: { after: 0 }
    })]
  });
}

function wordLineItemsTable(data) {
  const header = ['Description', 'Qty', 'Rate (INR)', 'Amount (INR)'];
  const rows = [new TableRow({ children: header.map((text, index) => wordTableCell(text, {
    bold: true,
    alignment: index === 0 ? AlignmentType.LEFT : AlignmentType.RIGHT
  })) })];
  data.items.forEach(item => {
    const lineTotal = Math.round(item.quantity * item.rate * 100) / 100;
    rows.push(new TableRow({ children: [
      wordTableCell(item.description),
      wordTableCell(String(item.quantity), { alignment: AlignmentType.RIGHT }),
      wordTableCell(documentMoney(item.rate), { alignment: AlignmentType.RIGHT }),
      wordTableCell(documentMoney(lineTotal), { alignment: AlignmentType.RIGHT })
    ] }));
  });
  return new Table({ rows, width: { size: 100, type: WidthType.PERCENTAGE } });
}

async function generateDocumentDocx(data) {
  const children = [
    wordTextParagraph('AIRAVATA TECHNOLOGIES', { bold: true, color: '18814A', size: 22, after: 70 }),
    wordTextParagraph('We Create · Innovate · Elevate', { color: '6B7788', size: 16, after: 300 }),
    wordTextParagraph(data.type === 'invoice' ? 'INVOICE'
      : data.type === 'quotation' ? 'QUOTATION'
        : data.type === 'srs' ? 'SOFTWARE REQUIREMENTS SPECIFICATION' : data.title.toUpperCase(),
    { bold: true, color: '173F72', size: 34, after: 140 })
  ];
  if (data.type !== 'invoice' && data.type !== 'quotation' && data.type !== 'srs') {
    children.push(wordTextParagraph(data.title, { bold: true, size: 26, after: 180 }));
  }
  [
    wordMetaParagraph('Document number', data.number),
    wordMetaParagraph('Date', documentDate(data.issueDate)),
    wordMetaParagraph(data.type === 'srs' ? 'Prepared for' : 'Billed to', data.clientName),
    wordMetaParagraph('Email', data.clientEmail),
    wordMetaParagraph('Phone', data.clientPhone),
    wordMetaParagraph(data.type === 'quotation' ? 'Valid until' : 'Due date', data.dueDate ? documentDate(data.dueDate) : '')
  ].filter(Boolean).forEach(paragraph => children.push(paragraph));
  children.push(wordTextParagraph('', { size: 8, after: 120 }));

  if (data.type === 'invoice' || data.type === 'quotation') {
    children.push(wordTextParagraph(data.title, { bold: true, size: 24, after: 140 }));
    children.push(wordLineItemsTable(data));
    children.push(wordTextParagraph(`Subtotal: ${documentMoney(data.subtotal)}`, { alignment: AlignmentType.RIGHT, after: 70 }));
    if (data.taxRate === null) children.push(wordTextParagraph('Tax rate not specified', { alignment: AlignmentType.RIGHT, color: '6B7788', size: 17, after: 70 }));
    else children.push(wordTextParagraph(`Tax (${data.taxRate.toFixed(2)}%): ${documentMoney(data.taxAmount)}`, { alignment: AlignmentType.RIGHT, after: 70 }));
    children.push(wordTextParagraph(`Total: ${documentMoney(data.total)}`, { bold: true, color: '245A92', size: 25, alignment: AlignmentType.RIGHT, after: 200 }));
    if (data.terms) {
      children.push(wordSectionHeading(data.type === 'invoice' ? 'Payment terms and notes' : 'Quotation terms and notes'));
      data.terms.split(/\r?\n/).forEach(line => children.push(wordTextParagraph(line)));
    }
  } else if (data.type === 'srs') {
    children.push(wordTextParagraph(data.projectName || data.title, { bold: true, size: 25, after: 80 }));
    if (data.version) children.push(wordMetaParagraph('Version', data.version));
    [
      ['Overview', data.summary],
      ['Scope', data.scope],
      ['Requirements', data.requirements],
      ['Acceptance criteria', data.acceptanceCriteria]
    ].forEach(([heading, text]) => {
      if (!text) return;
      children.push(wordSectionHeading(heading));
      text.split(/\r?\n/).forEach(line => children.push(wordTextParagraph(line)));
    });
  } else {
    children.push(wordSectionHeading(data.title));
    data.body.split(/\r?\n/).forEach(line => children.push(wordTextParagraph(line)));
  }

  const document = new WordDocument({
    creator: 'Airavata Management Software',
    title: data.title,
    description: `${data.type} document${data.number ? ` · ${data.number}` : ''}`,
    sections: [{
      properties: {
        page: {
          size: { width: 11906, height: 16838 },
          margin: { top: 900, right: 900, bottom: 900, left: 900 }
        }
      },
      children
    }]
  });
  return Packer.toBuffer(document);
}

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

async function hasValidSession(req) {
  const session = readSession(req);
  if (!session) return false;
  if (activeSessions.get(session.id) === session.expiresAt) return true;
  if (!sessionCollection) return false;
  const persisted = await sessionCollection.findOne({ _id: session.id });
  if (!persisted || !(persisted.expiresAt instanceof Date)
      || persisted.expiresAt.getTime() !== session.expiresAt
      || persisted.expiresAt.getTime() <= Date.now()) return false;
  activeSessions.set(session.id, session.expiresAt);
  return true;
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
  hasValidSession(req).then(valid => {
    if (!valid) return res.status(401).json({ error: 'Please sign in to continue.' });
    next();
  }).catch(() => {
    process.stderr.write('Authentication session lookup failed.\n');
    res.status(503).json({ error: 'Authentication is temporarily unavailable. Try again shortly.' });
  });
}

function clearCredentialsVaultUnlock(token) {
  const unlocked = credentialsVaultUnlocks.get(token);
  if (unlocked) unlocked.key.fill(0);
  credentialsVaultUnlocks.delete(token);
}

const credentialsVaultCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [token, unlocked] of credentialsVaultUnlocks) {
    if (unlocked.expiresAt <= now) clearCredentialsVaultUnlock(token);
  }
}, 60 * 1000);
credentialsVaultCleanupTimer.unref();

function requireCredentialsVaultUnlock(req, res, next) {
  const token = req.get('x-credentials-vault-token') || '';
  const session = readSession(req);
  const unlocked = credentialsVaultUnlocks.get(token);
  if (!session || !unlocked || unlocked.sessionId !== session.id || unlocked.expiresAt <= Date.now()) {
    if (unlocked && unlocked.expiresAt <= Date.now()) clearCredentialsVaultUnlock(token);
    return res.status(423).json({ error: 'The Credentials vault is locked. Unlock it again to continue.' });
  }
  unlocked.expiresAt = Date.now() + credentialsVaultLifetimeMs;
  req.credentialsVaultKey = unlocked.key;
  next();
}

app.get('/api/auth/session', async (req, res) => {
  try {
    res.json({ authenticated: await hasValidSession(req) });
  } catch {
    process.stderr.write('Authentication session lookup failed.\n');
    res.status(503).json({ error: 'Authentication is temporarily unavailable. Try again shortly.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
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
  try {
    await sessionCollection.deleteMany({ expiresAt: { $lte: new Date(now) } });
    await sessionCollection.insertOne({ _id: session.id, expiresAt: new Date(session.expiresAt) });
  } catch {
    process.stderr.write('Authentication session could not be saved.\n');
    return res.status(503).json({ error: 'Sign-in is temporarily unavailable. Try again shortly.' });
  }
  activeSessions.set(session.id, session.expiresAt);
  const payload = Buffer.from(JSON.stringify(session)).toString('base64url');
  setSessionCookie(req, res, `${payload}.${signSession(payload)}`);
  res.json({ authenticated: true });
});

app.post('/api/auth/logout', async (req, res) => {
  const session = readSession(req);
  if (session) {
    try {
      await sessionCollection.deleteOne({ _id: session.id });
    } catch {
      process.stderr.write('Authentication session could not be revoked.\n');
      return res.status(503).json({ error: 'Sign-out is temporarily unavailable. Try again shortly.' });
    }
    activeSessions.delete(session.id);
    for (const [token, unlocked] of credentialsVaultUnlocks) {
      if (unlocked.sessionId === session.id) clearCredentialsVaultUnlock(token);
    }
    for (const key of credentialsVaultAttempts.keys()) {
      if (key.startsWith(`${session.id}:`)) credentialsVaultAttempts.delete(key);
    }
  }
  const secure = isSecureRequest(req);
  res.setHeader('Set-Cookie', `${sessionCookie}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure ? '; Secure' : ''}`);
  res.status(204).end();
});

app.use('/api/entries', requireLogin);
app.get('/api/entries', (_req, res) => res.json(readStore().entries));
app.get('/api/entries/deletions', (_req, res) => res.json(readStore().deletionLog));
app.get('/api/deletions', requireLogin, (_req, res) => res.json(readStore().recordDeletionLog));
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
app.put('/api/entries/:id', (req, res) => {
  if (!valid(req.body)) return res.status(400).json({ error: 'Enter a valid type, date, positive amount, and note.' });
  const store = readStore();
  const entry = store.entries.find(item => item.id === req.params.id);
  if (!entry) return res.status(404).json({ error: 'Entry not found.' });
  Object.assign(entry, { type: req.body.type, date: req.body.date, amount: req.body.amount, note: req.body.note.trim() });
  save(store);
  res.json(entry);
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
  logPermanentDeletion(store, 'entry', entry.id,
    entry.type === 'deposit' ? 'Deposit' : 'Expense',
    entry.amount, entry.date);
  save(store);
  res.status(204).end();
});

app.use('/api/clients', requireLogin);
app.get('/api/clients', (_req, res) => {
  const asOf = localDateForZone(new Date(), clientDateTimeZone);
  res.json(readStore().clients.map(client => ({ ...client, timeline: clientTimeline(client, asOf) })));
});
app.post('/api/clients', (req, res) => {
  const fields = clientFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a client name, valid payment cycle, start date, and non-negative expected amount.' });
  const client = { id: randomUUID(), ...fields, payments: [], invoices: [] };
  const store = readStore();
  store.clients.unshift(client);
  save(store);
  res.status(201).json(client);
});
app.put('/api/clients/:id', (req, res) => {
  const fields = clientFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a client name, valid payment cycle, start date, and non-negative expected amount.' });
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  Object.assign(client, fields);
  save(store);
  res.json(client);
});
app.delete('/api/clients/:id', (req, res) => {
  const store = readStore();
  const index = store.clients.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Client not found.' });
  const client = store.clients[index];
  if (client.payments.length || client.invoices.length || store.documents.some(document => document.clientId === client.id)) {
    return res.status(409).json({ error: 'This client has payment, invoice, or document history. Delete those linked records first.' });
  }
  store.clients.splice(index, 1);
  logPermanentDeletion(store, 'client', client.id, client.name, null, [client.productService, client.paymentCycle, client.startedOn].filter(Boolean).join(' · '));
  save(store);
  res.status(204).end();
});
app.post('/api/clients/:id/payments', (req, res) => {
  const { date, amount, note = '', reason = '' } = req.body || {};
  if (!validDate(date) || !validPeriod(req.body) || !validAmount(amount)
      || typeof note !== 'string' || note.length > 300
      || typeof reason !== 'string' || reason.length > 500) {
    return res.status(400).json({ error: 'Enter a valid payment date, amount, and month range.' });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const payment = { id: randomUUID(), date, amount, periodStart: req.body.periodStart, periodEnd: req.body.periodEnd,
    note: note.trim(), reason: reason.trim(), adjustments: [] };
  client.payments.unshift(payment);
  save(store);
  res.status(201).json(payment);
});
app.post('/api/clients/:id/payments/bulk', (req, res) => {
  const payments = req.body?.payments;
  if (!Array.isArray(payments) || payments.length < 1 || payments.length > maxClientHistoryBatchSize
      || payments.some(payment => !payment || !validDate(payment.date) || !validPeriod(payment)
        || !validAmount(payment.amount) || typeof (payment.note ?? '') !== 'string' || (payment.note ?? '').length > 300
        || typeof (payment.reason ?? '') !== 'string' || (payment.reason ?? '').length > 500)) {
    return res.status(400).json({ error: `Provide 1 to ${maxClientHistoryBatchSize} valid payment periods.` });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const periods = client.payments.slice();
  for (const payment of payments) {
    if (periods.some(existing => periodsOverlap(existing, payment))) {
      return res.status(409).json({ error: 'A payment period overlaps existing payment history. Refresh the client and try again.' });
    }
    periods.push(payment);
  }
  const created = payments.map(payment => ({
    id: randomUUID(), date: payment.date, amount: payment.amount,
    periodStart: payment.periodStart, periodEnd: payment.periodEnd,
    note: (payment.note ?? '').trim(), reason: (payment.reason ?? '').trim(), adjustments: []
  }));
  client.payments.unshift(...created);
  save(store);
  res.status(201).json(created);
});
app.put('/api/clients/:id/payments/:paymentId', (req, res) => {
  const { date, amount, note = '', reason = '' } = req.body || {};
  if (!validDate(date) || !validPeriod(req.body) || !validAmount(amount)
      || typeof note !== 'string' || note.length > 300
      || typeof reason !== 'string' || !reason.trim() || reason.length > 500) {
    return res.status(400).json({ error: 'Enter a valid payment, month range, and reason for the change.' });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const payment = client.payments.find(item => item.id === req.params.paymentId);
  if (!payment) return res.status(404).json({ error: 'Payment not found.' });
  const changedAt = new Date().toISOString();
  payment.adjustments.unshift({
    changedAt, reason: reason.trim(),
    amountBefore: payment.amount, amountAfter: amount,
    dateBefore: payment.date, dateAfter: date,
    periodStartBefore: payment.periodStart, periodEndBefore: payment.periodEnd,
    periodStartAfter: req.body.periodStart, periodEndAfter: req.body.periodEnd
  });
  Object.assign(payment, {
    date, amount, periodStart: req.body.periodStart, periodEnd: req.body.periodEnd,
    note: note.trim(), reason: reason.trim()
  });
  save(store);
  res.json(payment);
});
app.delete('/api/clients/:id/payments/:paymentId', (req, res) => {
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const index = client.payments.findIndex(item => item.id === req.params.paymentId);
  if (index < 0) return res.status(404).json({ error: 'Payment not found.' });
  const [payment] = client.payments.splice(index, 1);
  logPermanentDeletion(store, 'payment', payment.id, `Payment · ${client.name}`, payment.amount,
    `${payment.periodStart}–${payment.periodEnd} · ${payment.date}`);
  save(store);
  res.status(204).end();
});
app.post('/api/clients/:id/invoices', (req, res) => {
  const { issuedOn, amount, reference = '', sent = true, cleared = false } = req.body || {};
  if (!validDate(issuedOn) || !validPeriod(req.body) || !validAmount(amount)
      || typeof reference !== 'string' || reference.length > 100
      || typeof sent !== 'boolean' || typeof cleared !== 'boolean' || (cleared && !sent)) {
    return res.status(400).json({ error: 'Enter a valid invoice date, amount, month range, and invoice status.' });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const invoice = {
    id: randomUUID(), issuedOn, amount, periodStart: req.body.periodStart, periodEnd: req.body.periodEnd,
    reference: reference.trim(), sent, cleared,
    sentAt: sent ? issuedOn : null,
    clearedAt: cleared ? issuedOn : null
  };
  client.invoices.unshift(invoice);
  save(store);
  res.status(201).json(invoice);
});
app.post('/api/clients/:id/invoices/bulk', (req, res) => {
  const invoices = req.body?.invoices;
  if (!Array.isArray(invoices) || invoices.length < 1 || invoices.length > maxClientHistoryBatchSize
      || invoices.some(invoice => !invoice || !validDate(invoice.issuedOn) || !validPeriod(invoice)
        || !validAmount(invoice.amount) || typeof (invoice.reference ?? '') !== 'string' || (invoice.reference ?? '').length > 100)) {
    return res.status(400).json({ error: `Provide 1 to ${maxClientHistoryBatchSize} valid invoice periods.` });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const periods = client.invoices.slice();
  for (const invoice of invoices) {
    if (periods.some(existing => periodsOverlap(existing, invoice))) {
      return res.status(409).json({ error: 'An invoice period overlaps existing invoice history. Refresh the client and try again.' });
    }
    periods.push(invoice);
  }
  const created = invoices.map(invoice => ({
    id: randomUUID(), issuedOn: invoice.issuedOn, amount: invoice.amount,
    periodStart: invoice.periodStart, periodEnd: invoice.periodEnd,
    reference: (invoice.reference ?? '').trim(), sent: false, cleared: false,
    sentAt: null, clearedAt: null
  }));
  client.invoices.unshift(...created);
  save(store);
  res.status(201).json(created);
});
app.put('/api/clients/:id/invoices/:invoiceId', (req, res) => {
  const { issuedOn, amount, reference = '', sent, cleared } = req.body || {};
  if (!validDate(issuedOn) || !validPeriod(req.body) || !validAmount(amount)
      || typeof reference !== 'string' || reference.length > 100
      || typeof sent !== 'boolean' || typeof cleared !== 'boolean' || (cleared && !sent)) {
    return res.status(400).json({ error: 'Enter a valid invoice date, amount, month range, and invoice status.' });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const invoice = client.invoices.find(item => item.id === req.params.invoiceId);
  if (!invoice) return res.status(404).json({ error: 'Invoice not found.' });
  Object.assign(invoice, {
    issuedOn, amount, periodStart: req.body.periodStart, periodEnd: req.body.periodEnd,
    reference: reference.trim(), sent, cleared,
    sentAt: sent ? (invoice.sentAt || issuedOn) : null,
    clearedAt: cleared ? (invoice.clearedAt || issuedOn) : null
  });
  save(store);
  res.json(invoice);
});
app.delete('/api/clients/:id/invoices/:invoiceId', (req, res) => {
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const index = client.invoices.findIndex(item => item.id === req.params.invoiceId);
  if (index < 0) return res.status(404).json({ error: 'Invoice not found.' });
  const [invoice] = client.invoices.splice(index, 1);
  logPermanentDeletion(store, 'clientInvoice', invoice.id, `Client invoice · ${client.name}`, invoice.amount,
    `${invoice.periodStart}–${invoice.periodEnd} · ${invoice.reference || 'No reference'}`);
  save(store);
  res.status(204).end();
});
app.patch('/api/clients/:id/invoices/:invoiceId', (req, res) => {
  if (typeof req.body?.sent !== 'boolean' && typeof req.body?.cleared !== 'boolean') {
    return res.status(400).json({ error: 'Choose an invoice status to update.' });
  }
  const store = readStore();
  const client = store.clients.find(item => item.id === req.params.id);
  if (!client) return res.status(404).json({ error: 'Client not found.' });
  const invoice = client.invoices.find(item => item.id === req.params.invoiceId);
  if (!invoice) return res.status(404).json({ error: 'Invoice not found.' });
  const today = new Date().toISOString().slice(0, 10);
  if (typeof req.body.sent === 'boolean') {
    invoice.sent = req.body.sent;
    invoice.sentAt = req.body.sent ? (invoice.sentAt || today) : null;
    if (!req.body.sent) { invoice.cleared = false; invoice.clearedAt = null; }
  }
  if (typeof req.body.cleared === 'boolean') {
    if (req.body.cleared && !invoice.sent) return res.status(409).json({ error: 'Mark the invoice as sent before marking it cleared.' });
    invoice.cleared = req.body.cleared;
    invoice.clearedAt = req.body.cleared ? (invoice.clearedAt || today) : null;
  }
  save(store);
  res.json(invoice);
});

app.use('/api/reminders', requireLogin);
app.get('/api/reminders', (_req, res) => {
  const reminders = readStore().reminders.slice().sort((a, b) =>
    a.date.localeCompare(b.date) || String(a.time || '').localeCompare(String(b.time || '')) || a.title.localeCompare(b.title));
  res.json(reminders);
});
app.post('/api/reminders', (req, res) => {
  const fields = reminderFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a title, reminder type, valid date, optional valid time, and time zone.' });
  const store = readStore();
  const now = new Date().toISOString();
  const reminder = {
    id: randomUUID(), ...fields, status: 'scheduled', cancelReason: '',
    completedAt: null, notifiedAt: null, createdAt: now, updatedAt: now
  };
  store.reminders.unshift(reminder);
  save(store);
  res.status(201).json(reminder);
});
app.post('/api/reminders/trigger-date-only', (req, res) => {
  const store = readStore();
  const now = new Date();
  const createdAt = now.toISOString();
  const triggered = [];
  store.reminders.forEach(reminder => {
    if (reminder.status !== 'scheduled' || reminder.time || reminder.notifiedAt) return;
    if (reminder.date > localDateForZone(now, reminder.timeZone)) return;
    reminder.notifiedAt = createdAt;
    reminder.updatedAt = createdAt;
    const notification = notificationForReminder(reminder, createdAt);
    store.notifications.unshift(notification);
    triggered.push(notification);
  });
  if (triggered.length) {
    store.notifications = store.notifications.slice(0, 500);
    save(store);
  }
  res.json(triggered);
});
app.put('/api/reminders/:id', (req, res) => {
  const fields = reminderFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a title, reminder type, valid date, optional valid time, and time zone.' });
  const store = readStore();
  const reminder = store.reminders.find(item => item.id === req.params.id);
  if (!reminder) return res.status(404).json({ error: 'Reminder not found.' });
  const scheduleChanged = reminder.date !== fields.date || reminder.time !== fields.time || reminder.timeZone !== fields.timeZone;
  const reopen = req.body.reopen === true;
  Object.assign(reminder, fields);
  if (reopen) {
    reminder.status = 'scheduled';
    reminder.cancelReason = '';
    reminder.completedAt = null;
  }
  if (scheduleChanged || reopen) {
    reminder.notifiedAt = null;
    acknowledgeReminderNotifications(store, reminder.id);
  }
  reminder.updatedAt = new Date().toISOString();
  save(store);
  res.json(reminder);
});
app.patch('/api/reminders/:id/status', (req, res) => {
  const { status } = req.body || {};
  if (!['scheduled', 'completed', 'canceled'].includes(status)) {
    return res.status(400).json({ error: 'Choose scheduled, completed, or canceled.' });
  }
  const reason = typeof req.body.reason === 'string' ? req.body.reason.trim() : '';
  if (status === 'canceled' && (!reason || reason.length > 500)) {
    return res.status(400).json({ error: 'A cancellation reason is required (up to 500 characters).' });
  }
  const store = readStore();
  const reminder = store.reminders.find(item => item.id === req.params.id);
  if (!reminder) return res.status(404).json({ error: 'Reminder not found.' });
  const now = new Date().toISOString();
  reminder.status = status;
  reminder.cancelReason = status === 'canceled' ? reason : '';
  reminder.completedAt = status === 'completed' ? now : null;
  if (status === 'scheduled') reminder.notifiedAt = null;
  if (status !== 'scheduled') acknowledgeReminderNotifications(store, reminder.id, now);
  reminder.updatedAt = now;
  save(store);
  res.json(reminder);
});
app.delete('/api/reminders/:id', (req, res) => {
  const store = readStore();
  const index = store.reminders.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Reminder not found.' });
  const [reminder] = store.reminders.splice(index, 1);
  acknowledgeReminderNotifications(store, reminder.id);
  logPermanentDeletion(store, 'reminder', reminder.id, reminder.title, null,
    `${reminder.type} · ${reminder.date}${reminder.time ? ` ${reminder.time}` : ' · date only'}`);
  save(store);
  res.status(204).end();
});

app.use('/api/notes', requireLogin);
app.get('/api/notes/users', (_req, res) => res.json(readStore().taskUsers));
app.post('/api/notes/users', (req, res) => {
  const fields = taskUserFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a user name of up to 80 characters.' });
  const store = readStore();
  if (store.taskUsers.some(user => user.name.toLocaleLowerCase('en-IN') === fields.name.toLocaleLowerCase('en-IN'))) {
    return res.status(409).json({ error: 'A user with this name already exists.' });
  }
  const now = new Date().toISOString();
  const user = { id: randomUUID(), ...fields, createdAt: now, updatedAt: now };
  store.taskUsers.push(user);
  save(store);
  res.status(201).json(user);
});
app.put('/api/notes/users/:id', (req, res) => {
  const fields = taskUserFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a user name of up to 80 characters.' });
  const store = readStore();
  const user = store.taskUsers.find(item => item.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (store.taskUsers.some(item => item.id !== user.id
      && item.name.toLocaleLowerCase('en-IN') === fields.name.toLocaleLowerCase('en-IN'))) {
    return res.status(409).json({ error: 'A user with this name already exists.' });
  }
  user.name = fields.name;
  user.updatedAt = new Date().toISOString();
  save(store);
  res.json(user);
});
app.delete('/api/notes/users/:id', (req, res) => {
  const store = readStore();
  const index = store.taskUsers.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'User not found.' });
  const [user] = store.taskUsers.splice(index, 1);
  const now = new Date().toISOString();
  let reassignedCount = 0;
  for (const note of store.notes) {
    if (note.assignedTo === user.id) {
      note.assignedTo = 'all';
      note.updatedAt = now;
      reassignedCount += 1;
    }
  }
  logPermanentDeletion(store, 'taskUser', user.id, user.name, null,
    `${reassignedCount} assigned task${reassignedCount === 1 ? '' : 's'} moved to all users`);
  save(store);
  res.status(204).end();
});
app.get('/api/notes', (_req, res) => res.json(readStore().notes));
app.post('/api/notes', (req, res) => {
  const fields = taskNoteFields(req.body);
  const store = readStore();
  if (!fields) return res.status(400).json({ error: 'Write a task or note of up to 3,000 characters and choose a valid user assignment.' });
  if (fields.assignedTo !== 'all' && !store.taskUsers.some(user => user.id === fields.assignedTo)) {
    return res.status(400).json({ error: 'Choose a user that is still in the Users list.' });
  }
  const now = new Date().toISOString();
  const note = { id: randomUUID(), ...fields, createdAt: now, updatedAt: now };
  store.notes.push(note);
  save(store);
  res.status(201).json(note);
});
app.put('/api/notes/:id', (req, res) => {
  const store = readStore();
  const note = store.notes.find(item => item.id === req.params.id);
  if (!note) return res.status(404).json({ error: 'Note not found.' });
  const fields = taskNoteFields(req.body, note.status, note.assignedTo);
  if (!fields) return res.status(400).json({ error: 'Write a task or note of up to 3,000 characters and choose a valid user assignment.' });
  if (fields.assignedTo !== 'all' && !store.taskUsers.some(user => user.id === fields.assignedTo)) {
    return res.status(400).json({ error: 'Choose a user that is still in the Users list.' });
  }
  note.content = fields.content;
  note.status = fields.status;
  note.assignedTo = fields.assignedTo;
  note.updatedAt = new Date().toISOString();
  save(store);
  res.json(note);
});
app.patch('/api/notes/:id/status', (req, res) => {
  if (!['pending', 'completed'].includes(req.body?.status)) {
    return res.status(400).json({ error: 'Choose pending or completed.' });
  }
  const store = readStore();
  const note = store.notes.find(item => item.id === req.params.id);
  if (!note) return res.status(404).json({ error: 'Note not found.' });
  note.status = req.body.status;
  note.updatedAt = new Date().toISOString();
  save(store);
  res.json(note);
});
app.delete('/api/notes/:id', (req, res) => {
  const store = readStore();
  const index = store.notes.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Note not found.' });
  const [note] = store.notes.splice(index, 1);
  logPermanentDeletion(store, 'note', note.id, 'Task/Notes entry', null, 'Task/Notes');
  save(store);
  res.status(204).end();
});

app.use('/api/credentials', requireLogin);
app.post('/api/credentials/unlock', (req, res) => {
  const session = readSession(req);
  const key = `${session.id}:${req.socket.remoteAddress || 'unknown'}`;
  const now = Date.now();
  let attempts = credentialsVaultAttempts.get(key);
  if (!attempts || now - attempts.startedAt >= loginWindowMs) {
    attempts = { startedAt: now, count: 0 };
    credentialsVaultAttempts.set(key, attempts);
  }
  if (attempts.count >= maxLoginAttempts) {
    res.setHeader('Retry-After', String(Math.ceil((attempts.startedAt + loginWindowMs - now) / 1000)));
    return res.status(429).json({ error: 'Too many vault unlock attempts. Try again in 15 minutes.' });
  }
  const password = typeof req.body?.password === 'string' && req.body.password.length <= 512
    ? req.body.password
    : '';
  if (!constantTimeTextEqual(password, credentialsVaultPassword)) {
    attempts.count += 1;
    return res.status(401).json({ error: 'Incorrect vault password.' });
  }
  credentialsVaultAttempts.delete(key);
  for (const [token, unlocked] of credentialsVaultUnlocks) {
    if (unlocked.expiresAt <= now || unlocked.sessionId === session.id) clearCredentialsVaultUnlock(token);
  }
  const store = readStore();
  if (!store.credentialsVaultSalt) {
    store.credentialsVaultSalt = randomBytes(16).toString('base64url');
    save(store);
  }
  const vaultKey = deriveCredentialsVaultKey(password, Buffer.from(store.credentialsVaultSalt, 'base64url'));
  const token = randomBytes(32).toString('base64url');
  const expiresAt = now + credentialsVaultLifetimeMs;
  credentialsVaultUnlocks.set(token, { sessionId: session.id, key: vaultKey, expiresAt });
  res.json({ token, expiresAt });
});
app.post('/api/credentials/lock', (req, res) => {
  const session = readSession(req);
  const token = req.get('x-credentials-vault-token')
    || (typeof req.body?.token === 'string' ? req.body.token : '');
  const unlocked = credentialsVaultUnlocks.get(token);
  if (unlocked && unlocked.sessionId === session.id) clearCredentialsVaultUnlock(token);
  res.status(204).end();
});
app.use('/api/credentials', requireCredentialsVaultUnlock);
app.get('/api/credentials', (req, res) => {
  try {
    const store = readStore();
    res.json(store.credentials.map(record => decryptCredential(record, req.credentialsVaultKey)));
  } catch {
    clearCredentialsVaultUnlock(req.get('x-credentials-vault-token') || '');
    res.status(500).json({ error: 'A saved credential could not be decrypted. Check that the vault password secret has not changed.' });
  }
});
app.post('/api/credentials', (req, res) => {
  const fields = credentialFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a label, choose a category, and keep each field within its limit.' });
  const store = readStore();
  const now = new Date().toISOString();
  const record = encryptCredential(fields, req.credentialsVaultKey, randomUUID(), now);
  store.credentials.push(record);
  save(store);
  res.status(201).json({ id: record.id, ...fields, createdAt: record.createdAt, updatedAt: record.updatedAt });
});
app.put('/api/credentials/:id', (req, res) => {
  const fields = credentialFields(req.body);
  if (!fields) return res.status(400).json({ error: 'Enter a label, choose a category, and keep each field within its limit.' });
  const store = readStore();
  const record = store.credentials.find(item => item.id === req.params.id);
  if (!record) return res.status(404).json({ error: 'Credential entry not found.' });
  const updated = encryptCredential(fields, req.credentialsVaultKey, record.id, record.createdAt);
  store.credentials[store.credentials.indexOf(record)] = updated;
  save(store);
  res.json({ id: updated.id, ...fields, createdAt: updated.createdAt, updatedAt: updated.updatedAt });
});
app.delete('/api/credentials/:id', (req, res) => {
  const store = readStore();
  const index = store.credentials.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Credential entry not found.' });
  const [record] = store.credentials.splice(index, 1);
  logPermanentDeletion(store, 'credential', record.id, 'Credential entry', null, 'Credentials vault');
  save(store);
  res.status(204).end();
});

registerDeploymentServerRoutes(app, {
  requireLogin,
  readStore,
  save,
  credentialsVaultPassword,
  deriveKey: deriveCredentialsVaultKey,
  readSession
});

app.use('/api/notifications', requireLogin);
app.get('/api/notifications', (_req, res) => {
  res.json(readStore().notifications.slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
});
app.patch('/api/notifications/:id/acknowledge', (req, res) => {
  const store = readStore();
  const notification = store.notifications.find(item => item.id === req.params.id);
  if (!notification) return res.status(404).json({ error: 'Notification not found.' });
  if (!notification.acknowledgedAt) notification.acknowledgedAt = new Date().toISOString();
  save(store);
  res.json(notification);
});

app.use('/api/push', requireLogin);
app.get('/api/push/public-key', (_req, res) => {
  if (!pushEnabled) {
    return res.status(503).json({ error: 'Browser push is not configured. Set VAPID_SUBJECT, VAPID_PUBLIC_KEY, and VAPID_PRIVATE_KEY on the server.' });
  }
  res.json({ publicKey: vapidPublicKey });
});
app.post('/api/push/subscriptions', (req, res) => {
  const input = req.body?.subscription;
  if (!input || typeof input.endpoint !== 'string' || !input.keys
      || typeof input.keys.p256dh !== 'string' || typeof input.keys.auth !== 'string') {
    return res.status(400).json({ error: 'A valid browser push subscription is required.' });
  }
  const store = readStore();
  const existing = store.pushSubscriptions.find(item => item.endpoint === input.endpoint);
  if (!existing && store.pushSubscriptions.length >= 20) {
    return res.status(409).json({ error: 'This tracker already has 20 registered browsers.' });
  }
  const subscription = {
    id: existing?.id || randomUUID(), endpoint: input.endpoint,
    keys: { p256dh: input.keys.p256dh, auth: input.keys.auth },
    createdAt: existing?.createdAt || new Date().toISOString()
  };
  if (!validPushSubscription(subscription)) return res.status(400).json({ error: 'The browser push subscription is invalid.' });
  if (existing) Object.assign(existing, subscription);
  else store.pushSubscriptions.push(subscription);
  save(store);
  res.status(existing ? 200 : 201).json({ subscribed: true });
});
app.delete('/api/push/subscriptions', (req, res) => {
  const endpoint = typeof req.body?.endpoint === 'string' ? req.body.endpoint : '';
  const store = readStore();
  store.pushSubscriptions = store.pushSubscriptions.filter(item => item.endpoint !== endpoint);
  save(store);
  res.status(204).end();
});

const pdfUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
app.use('/api/documents', requireLogin);
app.get('/api/documents', (_req, res) => {
  const documents = readStore().documents.slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json(documents);
});
app.delete('/api/documents/:id', async (req, res, next) => {
  const store = readStore();
  const index = store.documents.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Document not found.' });
  const [record] = store.documents.splice(index, 1);
  const storedFile = await findDocumentFile(record);
  try {
    logPermanentDeletion(store, 'document', record.id, record.title, record.amount,
      [record.number, record.clientName, record.source === 'uploaded' ? 'Uploaded PDF' : documentIsDocx(record) ? 'Generated Word document' : 'Generated PDF'].filter(Boolean).join(' · '));
    await save(store, false);
    if (storedFile) await deletePdfFile(storedFile._id).catch(() => {
      process.stderr.write('A deleted document file could not be cleaned up from MongoDB.\n');
    });
    res.status(204).end();
  } catch (error) {
    next(error);
  }
});
app.put('/api/documents/:id', pdfUpload.single('replacementFile'), async (req, res, next) => {
  req.body = req.body || {};
  const store = readStore();
  const record = store.documents.find(item => item.id === req.params.id);
  if (!record) return res.status(404).json({ error: 'Document not found.' });
  const originalRecord = structuredClone(record);
  const previousFileId = record.fileId;
  const replacement = req.file;
  let regenerateData = null;
  if (record.source === 'generated' && req.body.metadataOnly !== 'true') {
    const parsed = buildDocumentData(req.body, store);
    if (parsed.error) return res.status(400).json({ error: parsed.error });
    regenerateData = parsed.data;
    if (replacement) return res.status(400).json({ error: 'A generated Word document is rebuilt from its document fields; do not upload a replacement file.' });
    Object.assign(record, {
      type: regenerateData.type, title: regenerateData.title, number: regenerateData.number,
      clientId: regenerateData.clientId, clientName: regenerateData.clientName,
      issueDate: regenerateData.issueDate, amount: regenerateData.amount, note: '',
      originalName: safeOriginalName(`${regenerateData.number || regenerateData.title}.docx`),
      fileType: 'docx',
      sourceData: documentSourceData(regenerateData)
    });
    if (regenerateData.type === 'invoice') record.templateVersion = invoiceTemplateVersion;
    else delete record.templateVersion;
  } else {
    if (replacement && replacement.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
      return res.status(400).json({ error: 'Replacement file must be a valid PDF.' });
    }
    const title = cleanDocumentText(req.body.title, 180);
    const number = cleanDocumentText(req.body.number, 100);
    const clientId = typeof req.body.clientId === 'string' && req.body.clientId ? req.body.clientId : null;
    const client = clientId ? store.clients.find(item => item.id === clientId) : null;
    const issueDate = req.body.issueDate === '' || req.body.issueDate == null ? null : req.body.issueDate;
    const amount = req.body.amount === '' || req.body.amount == null ? null : Number(req.body.amount);
    const note = cleanDocumentText(req.body.note, 1000);
    const type = documentTypes.includes(req.body.type) ? req.body.type : record.type;
    if (!title || (clientId && !client) || (issueDate && !validDate(issueDate))
        || (amount !== null && !validAmount(amount, true))) {
      return res.status(400).json({ error: 'Check the document title, client, type, date, and amount.' });
    }
    Object.assign(record, {
      type, title, number, clientId,
      clientName: client ? client.name : cleanDocumentText(req.body.clientName, 180),
      issueDate, amount, note
    });
    if (replacement) {
      record.originalName = safeOriginalName(replacement.originalname);
      record.fileType = 'pdf';
    }
  }
  if (!validDocument(record)) {
    return res.status(400).json({ error: 'The updated document details are invalid.' });
  }

  let nextFileId = null;
  try {
    if (regenerateData) {
      const content = regenerateData.type === 'invoice'
        ? await generateInvoiceTemplateDocx(regenerateData)
        : await generateDocumentDocx(regenerateData);
      nextFileId = await uploadDocx(record.id, content);
      record.fileType = 'docx';
    } else if (replacement) {
      nextFileId = await uploadPdf(record.id, replacement.buffer);
      record.fileId = String(nextFileId);
    }
    if (nextFileId) record.fileId = String(nextFileId);
    await save(store, false);
    if (nextFileId && previousFileId) await deletePdfFile(previousFileId).catch(() => {
      process.stderr.write('A replaced document file could not be cleaned up from MongoDB.\n');
    });
    res.json(record);
  } catch (error) {
    Object.assign(record, originalRecord);
    if (nextFileId) await deletePdfFile(nextFileId).catch(() => {});
    next(error);
  }
});
app.post('/api/documents/generate', async (req, res, next) => {
  const store = readStore();
  const parsed = buildDocumentData(req.body, store);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const data = parsed.data;
  const id = randomUUID();
  const record = {
    id, type: data.type, title: data.title, number: data.number,
    clientId: data.clientId, clientName: data.clientName,
    issueDate: data.issueDate, amount: data.amount, note: '',
    source: 'generated', originalName: safeOriginalName(`${data.number || data.title}.docx`), fileType: 'docx',
    createdAt: new Date().toISOString(), sourceData: documentSourceData(data), demo: false,
    ...(data.type === 'invoice' ? { templateVersion: invoiceTemplateVersion } : {})
  };
  if (data.type === 'srs') data.clientEmail = data.clientId ? store.clients.find(item => item.id === data.clientId)?.email || '' : '';
  let fileId = null;
  try {
    const content = data.type === 'invoice'
      ? await generateInvoiceTemplateDocx(data)
      : await generateDocumentDocx(data);
    fileId = await uploadDocx(id, content);
    record.fileId = String(fileId);
    const latestStore = readStore();
    latestStore.documents.unshift(record);
    await save(latestStore, false);
    res.status(201).json(record);
  } catch (error) {
    if (fileId) await deletePdfFile(fileId).catch(() => {});
    next(error);
  }
});
app.post('/api/documents/upload', pdfUpload.single('file'), async (req, res, next) => {
  const upload = req.file;
  if (!upload || upload.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    return res.status(400).json({ error: 'Choose a valid PDF invoice file (maximum 10 MB).' });
  }
  const store = readStore();
  const clientId = typeof req.body.clientId === 'string' && req.body.clientId ? req.body.clientId : null;
  const client = clientId ? store.clients.find(item => item.id === clientId) : null;
  if (clientId && !client) return res.status(400).json({ error: 'The selected client no longer exists. Refresh and choose again.' });
  const originalName = safeOriginalName(upload.originalname);
  const title = cleanDocumentText(req.body.title, 180) || originalName.replace(/\.pdf$/i, '');
  const number = cleanDocumentText(req.body.number, 100);
  const issueDate = req.body.issueDate || null;
  const amount = req.body.amount === '' || req.body.amount == null ? null : Number(req.body.amount);
  const note = cleanDocumentText(req.body.note, 1000);
  if (!title || (issueDate && !validDate(issueDate))
      || (amount !== null && !validAmount(amount, true))) {
    return res.status(400).json({ error: 'Check the invoice title, date, and amount.' });
  }
  const id = randomUUID();
  const record = {
    id, type: 'invoice', title, number, clientId, clientName: client ? client.name : cleanDocumentText(req.body.clientName, 180),
    issueDate, amount, note, source: 'uploaded', originalName, fileType: 'pdf', createdAt: new Date().toISOString(), demo: false
  };
  let fileId = null;
  try {
    fileId = await uploadPdf(id, upload.buffer);
    record.fileId = String(fileId);
    store.documents.unshift(record);
    await save(store, false);
    res.status(201).json(record);
  } catch (error) {
    if (fileId) await deletePdfFile(fileId).catch(() => {});
    next(error);
  }
});
app.get('/api/documents/:id/file', async (req, res, next) => {
  const store = readStore();
  const document = store.documents.find(item => item.id === req.params.id);
  if (!document) return res.status(404).json({ error: 'Document not found.' });
  try {
    const needsInvoiceTemplateRefresh = generatedDocumentHasSource(document)
      && document.sourceData.type === 'invoice'
      && document.templateVersion !== invoiceTemplateVersion;
    if (generatedDocumentHasSource(document) && (!documentIsDocx(document) || needsInvoiceTemplateRefresh)) {
      const sourceData = { ...document.sourceData };
      if (sourceData.clientId && !store.clients.some(client => client.id === sourceData.clientId)) sourceData.clientId = null;
      const parsed = buildDocumentData(sourceData, store);
      if (parsed.error) return res.status(409).json({ error: 'This older document cannot be converted to Word until its source fields are corrected.' });
      const content = parsed.data.type === 'invoice'
        ? await generateInvoiceTemplateDocx(parsed.data)
        : await generateDocumentDocx(parsed.data);
      const fileName = documentDownloadName(document, 'docx');
      res.set({
        'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'Content-Disposition': `attachment; filename="${fileName}"`,
        'Content-Length': String(content.length),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff'
      });
      return res.end(content);
    }
    const fileRef = await findDocumentFile(document);
    if (!fileRef) return res.status(404).json({ error: 'The stored document file is missing.' });
    const isWord = documentIsDocx(document);
    res.set({
      'Content-Type': isWord
        ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        : 'application/pdf',
      'Content-Disposition': `attachment; filename="${safeOriginalName(document.originalName)}"`,
      'Content-Length': String(fileRef.length),
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    const stream = documentBucket.openDownloadStream(fileRef._id);
    stream.once('error', error => {
      process.stderr.write('Document download from MongoDB failed.\n');
      if (!res.headersSent) res.status(500).json({ error: 'Could not download this document.' });
      else res.destroy(error);
    });
    stream.pipe(res);
  } catch (error) {
    next(error);
  }
});
app.get('/api/documents/:id/preview', async (req, res, next) => {
  const document = readStore().documents.find(item => item.id === req.params.id);
  if (!document) return res.status(404).json({ error: 'Document not found.' });
  if (documentIsDocx(document)) return res.status(415).json({ error: 'Word documents are previewed inside Invoice Management.' });
  try {
    const fileRef = await findDocumentFile(document);
    if (!fileRef) return res.status(404).json({ error: 'The stored document file is missing.' });
    res.set({
      'Content-Type': 'application/pdf',
      'Content-Disposition': 'inline',
      'Content-Length': String(fileRef.length),
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    const stream = documentBucket.openDownloadStream(fileRef._id);
    stream.once('error', error => {
      process.stderr.write('Document preview from MongoDB failed.\n');
      if (!res.headersSent) res.status(500).json({ error: 'Could not preview this document.' });
      else res.destroy(error);
    });
    stream.pipe(res);
  } catch (error) {
    next(error);
  }
});
app.use('/api', (_req, res) => res.status(404).json({ error: 'Endpoint not found.' }));
app.use(express.static(path.join(folder, 'public')));
app.use((error, _req, res, _next) => {
  const status = error.code === 'LIMIT_FILE_SIZE' || error.status === 413 ? 413 : error.type === 'entity.parse.failed' ? 400 : 500;
  if (status === 500) process.stderr.write(`Airavata Management Software request failed (${error.name || 'unknown error'}).\n`);
  res.status(status).json({ error: status === 400 ? 'Invalid JSON or upload.' : status === 413 ? 'Request too large. PDF uploads are limited to 10 MB.' : 'Could not read, create, upload, or save this record. Check MongoDB connectivity and server logs.' });
});
async function startServer() {
  await mongoClient.connect();
  const database = mongoClient.db();
  stateCollection = database.collection(stateCollectionName);
  sessionCollection = database.collection(sessionCollectionName);
  documentBucket = new GridFSBucket(database, { bucketName: documentBucketName });
  const persisted = await stateCollection.findOne({ _id: stateDocumentId });
  if (!persisted || !persisted.state) {
    throw new Error('Tracker data is not in MongoDB yet. Run npm run migrate:mongo before starting the app.');
  }
  const taskUserMigrationNeeded = !Object.prototype.hasOwnProperty.call(persisted.state, 'taskUsers')
    || (Array.isArray(persisted.state.notes) && persisted.state.notes.some(note => !note.assignedTo));
  currentStore = normalizeStore(persisted.state);
  if (taskUserMigrationNeeded) await save(currentStore);
  for (const record of currentStore.documents) {
    if (!await findDocumentFile(record) && !generatedDocumentHasSource(record)) {
      throw new Error('A saved document file is missing from MongoDB. Restore the migration data before starting the app.');
    }
  }

  const port = Number(process.env.PORT || 3021);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be a valid port number between 1 and 65535.');
  }
  const reminderScheduler = setInterval(() => { dispatchTimedReminders(); }, 15_000);
  reminderScheduler.unref();
  app.listen(port, '0.0.0.0', () => {
    process.stdout.write(`Airavata Management Software listening on port ${port}\n`);
    dispatchTimedReminders();
  });
}

startServer().catch(async error => {
  const safeMessages = new Set([
    'MongoDB contains invalid tracker records or encrypted credentials.',
    'Tracker data is not in MongoDB yet. Run npm run migrate:mongo before starting the app.',
    'A saved PDF is missing from MongoDB. Restore the migration data before starting the app.',
    'PORT must be a valid port number between 1 and 65535.'
  ]);
  const message = safeMessages.has(error.message)
    ? error.message
    : `MongoDB startup failed (${error.name || 'unknown error'}). Check MONGODB_URI and database access.`;
  process.stderr.write(`Airavata Management Software startup failed: ${message}\n`);
  await mongoClient.close().catch(() => {});
  process.exitCode = 1;
});
