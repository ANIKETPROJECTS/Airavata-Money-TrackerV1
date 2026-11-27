import express from 'express';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync, createWriteStream, mkdirSync, unlinkSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import PDFDocument from 'pdfkit';
import multer from 'multer';

const folder = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(folder, 'data.json');
const documentsFolder = path.join(folder, 'documents');
const letterheadFile = path.join(folder, 'templates', 'airavata-letterhead.png');
const unicodeFontFile = path.join(folder, 'templates', 'DejaVuSans.ttf');
mkdirSync(documentsFolder, { recursive: true, mode: 0o700 });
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
app.use(express.json({ limit: '96kb' }));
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

const cycles = ['monthly', 'quarterly', 'yearly'];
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

function validPeriod(body) {
  return validMonth(body.periodStart) && validMonth(body.periodEnd) && body.periodStart <= body.periodEnd;
}

const documentTypes = ['invoice', 'quotation', 'srs', 'other'];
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
    && typeof record.originalName === 'string' && record.originalName.length <= 255
    && typeof record.createdAt === 'string' && Number.isFinite(Date.parse(record.createdAt)));
}

const permanentDeletionTypes = ['entry', 'client', 'payment', 'clientInvoice', 'document'];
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

function readStore() {
  const data = JSON.parse(readFileSync(file, 'utf8'));
  // Keep current users' existing array-format file readable. It is converted
  // to the combined format on the next add/delete without losing entries.
  const store = Array.isArray(data) ? { entries: data, deletionLog: [], recordDeletionLog: [], clients: [], documents: [] }
    : { ...data, recordDeletionLog: data.recordDeletionLog || [], clients: (data.clients || []).map(normalizeClient), documents: data.documents || [] };
  if (!store || !Array.isArray(store.entries) || !Array.isArray(store.deletionLog)
      || !Array.isArray(store.recordDeletionLog)
      || !Array.isArray(store.clients) || !Array.isArray(store.documents)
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
      || new Set(store.documents.map(document => document.id)).size !== store.documents.length) {
    throw new Error('data.json must contain valid entries, deletion history, client records, and document records.');
  }
  return store;
}

// Synchronous read-modify-write avoids lost updates within this single server.
// Atomic replacement leaves the previous file intact if writing fails.
function save(store) {
  writeFileSync(`${file}.tmp`, JSON.stringify(store, null, 2) + '\n', { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
}

function logPermanentDeletion(store, recordType, recordId, summary, amount = null, details = '') {
  store.recordDeletionLog.unshift({
    id: randomUUID(), deletedAt: new Date().toISOString(), recordType, recordId,
    summary: String(summary).slice(0, 300), amount, details: String(details).slice(0, 500)
  });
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
  if ((type === 'invoice' || type === 'quotation') && !clientName) return { error: 'Enter the client or recipient name.' };

  const dueDate = body.dueDate === '' || body.dueDate == null ? null : body.dueDate;
  if (dueDate && !validDate(dueDate)) return { error: 'Enter a valid due date or quotation expiry date.' };
  const result = {
    type, title, number, issueDate, dueDate, clientId, clientName,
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
    clientId: data.clientId, clientName: data.clientName, issueDate: data.issueDate, dueDate: data.dueDate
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

function ensureRoom(pdf, required, repeatHeader) {
  if (pdf.y + required <= pdf.page.height - 82) return;
  pdf.addPage();
  if (repeatHeader) repeatHeader();
}

function generateDocumentPdf(data, outputFile) {
  return new Promise((resolve, reject) => {
    const pdf = new PDFDocument({
      size: 'A4',
      margins: { top: 112, bottom: 82, left: 44, right: 44 },
      compress: true
    });
    const output = createWriteStream(outputFile, { mode: 0o600 });
    const addLetterhead = () => {
      pdf.image(letterheadFile, 0, 0, { width: pdf.page.width, height: pdf.page.height });
      pdf.x = 44;
      pdf.y = 112;
    };
    output.once('finish', resolve);
    output.once('error', reject);
    pdf.once('error', reject);
    pdf.on('pageAdded', addLetterhead);
    pdf.pipe(output);
    pdf.font(unicodeFontFile).fillColor('#22302b').fontSize(10);

    const section = (heading, value) => {
      if (!value) return;
      ensureRoom(pdf, 48);
      pdf.moveDown(0.65).fontSize(11).fillColor('#2556a6').text(heading);
      pdf.moveDown(0.25).fontSize(9.5).fillColor('#22302b').text(value, { width: 507, lineGap: 3 });
      pdf.moveDown(0.35);
    };
    const rowHeader = () => {
      const y = pdf.y;
      pdf.rect(44, y, 507, 24).fill('#e2eaf7');
      pdf.fontSize(8).fillColor('#22302b')
        .text('Description', 50, y + 7, { width: 270, lineBreak: false })
        .text('Qty', 326, y + 7, { width: 44, align: 'right', lineBreak: false })
        .text('Rate', 376, y + 7, { width: 78, align: 'right', lineBreak: false })
        .text('Amount', 462, y + 7, { width: 82, align: 'right', lineBreak: false });
      pdf.y = y + 28;
    };

    addLetterhead();
    pdf.fontSize(19).fillColor('#22302b')
      .text(data.type === 'invoice' ? 'INVOICE'
        : data.type === 'quotation' ? 'QUOTATION'
          : data.type === 'srs' ? 'SOFTWARE REQUIREMENTS SPECIFICATION' : data.title.toUpperCase());
    pdf.moveDown(0.35);
    pdf.fontSize(9.5).fillColor('#6b766f');
    if (data.number) pdf.text(`Document number: ${data.number}`);
    pdf.text(`Date: ${documentDate(data.issueDate)}`);
    if (data.clientName) pdf.text(`${data.type === 'srs' ? 'Prepared for' : 'Billed to'}: ${data.clientName}`);
    if (data.clientEmail) pdf.text(`Email: ${data.clientEmail}`);
    if (data.clientPhone) pdf.text(`Phone: ${data.clientPhone}`);
    if (data.dueDate) pdf.text(`${data.type === 'quotation' ? 'Valid until' : 'Due date'}: ${documentDate(data.dueDate)}`);
    pdf.moveDown(0.8);

    if (data.type === 'invoice' || data.type === 'quotation') {
      if (data.title) {
        pdf.fontSize(12).fillColor('#22302b').text(data.title);
        pdf.moveDown(0.35);
      }
      rowHeader();
      for (const item of data.items) {
        const descriptionHeight = pdf.heightOfString(item.description, { width: 270, fontSize: 9, lineGap: 1 });
        const rowHeight = Math.max(27, descriptionHeight + 12);
        ensureRoom(pdf, rowHeight + 8, rowHeader);
        const y = pdf.y;
        pdf.fontSize(9).fillColor('#22302b')
          .text(item.description, 50, y + 5, { width: 270, lineGap: 1 })
          .text(String(item.quantity), 326, y + 5, { width: 44, align: 'right' })
          .text(documentMoney(item.rate), 376, y + 5, { width: 78, align: 'right' })
          .text(documentMoney(item.lineTotal), 462, y + 5, { width: 82, align: 'right' });
        pdf.moveTo(44, y + rowHeight).lineTo(551, y + rowHeight).lineWidth(0.5).strokeColor('#e2ddd0').stroke();
        pdf.y = y + rowHeight + 5;
      }
      ensureRoom(pdf, 72);
      pdf.moveDown(0.25).fontSize(9).fillColor('#22302b')
        .text(`Subtotal: ${documentMoney(data.subtotal)}`, 330, pdf.y, { width: 215, align: 'right' });
      pdf.y += 16;
      if (data.taxRate === null) {
        pdf.fontSize(8).fillColor('#6b766f').text('Tax rate not specified', 330, pdf.y, { width: 215, align: 'right' });
        pdf.y += 14;
      } else {
        pdf.fontSize(9).fillColor('#22302b')
          .text(`Tax (${data.taxRate.toFixed(2)}%): ${documentMoney(data.taxAmount)}`, 330, pdf.y, { width: 215, align: 'right' });
        pdf.y += 16;
      }
      pdf.fontSize(12).fillColor('#2556a6').text(`Total: ${documentMoney(data.total)}`, 330, pdf.y, { width: 215, align: 'right' });
      pdf.y += 20;
      section(data.type === 'invoice' ? 'Payment terms and notes' : 'Quotation terms and notes', data.terms);
    } else if (data.type === 'srs') {
      pdf.fontSize(12).fillColor('#22302b').text(data.projectName || data.title);
      if (data.version) pdf.fontSize(9).fillColor('#6b766f').text(`Version: ${data.version}`);
      section('Overview', data.summary);
      section('Scope', data.scope);
      section('Requirements', data.requirements);
      section('Acceptance criteria', data.acceptanceCriteria);
    } else {
      section(data.title, data.body);
    }

    pdf.end();
  });
}

try {
  writeFileSync(file, '{"entries":[],"deletionLog":[],"recordDeletionLog":[],"clients":[],"documents":[]}\n', { flag: 'wx', mode: 0o600 });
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
app.get('/api/clients', (_req, res) => res.json(readStore().clients));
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
const pdfUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
app.use('/api/documents', requireLogin);
app.get('/api/documents', (_req, res) => {
  const documents = readStore().documents.slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json(documents);
});
app.delete('/api/documents/:id', (req, res, next) => {
  const store = readStore();
  const index = store.documents.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'Document not found.' });
  const [record] = store.documents.splice(index, 1);
  const documentFile = path.join(documentsFolder, `${record.id}.pdf`);
  const backupFile = `${documentFile}.deleting`;
  let movedFile = false;
  try {
    if (existsSync(documentFile)) { renameSync(documentFile, backupFile); movedFile = true; }
    logPermanentDeletion(store, 'document', record.id, record.title, record.amount,
      [record.number, record.clientName, record.source === 'uploaded' ? 'Uploaded PDF' : 'Generated PDF'].filter(Boolean).join(' · '));
    save(store);
    if (movedFile && existsSync(backupFile)) {
      try { unlinkSync(backupFile); } catch { /* Keep the record deleted if backup cleanup fails. */ }
    }
    res.status(204).end();
  } catch (error) {
    if (movedFile && existsSync(backupFile)) renameSync(backupFile, documentFile);
    next(error);
  }
});
app.put('/api/documents/:id', pdfUpload.single('replacementFile'), async (req, res, next) => {
  req.body = req.body || {};
  const store = readStore();
  const record = store.documents.find(item => item.id === req.params.id);
  if (!record) return res.status(404).json({ error: 'Document not found.' });

  const replacement = req.file;
  if (replacement && replacement.buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    return res.status(400).json({ error: 'Replacement file must be a valid PDF.' });
  }
  const outputFile = path.join(documentsFolder, `${record.id}.pdf`);
  const tempFile = path.join(documentsFolder, `${record.id}.${randomUUID()}.tmp.pdf`);
  let regenerateData = null;
  if (record.source === 'generated' && req.body.metadataOnly !== 'true') {
    const parsed = buildDocumentData(req.body, store);
    if (parsed.error) return res.status(400).json({ error: parsed.error });
    regenerateData = parsed.data;
    if (replacement) return res.status(400).json({ error: 'A generated PDF is regenerated from its document fields; do not upload a replacement file.' });
    try {
      await generateDocumentPdf(regenerateData, tempFile);
    } catch (error) {
      if (existsSync(tempFile)) unlinkSync(tempFile);
      return next(error);
    }
    Object.assign(record, {
      type: regenerateData.type, title: regenerateData.title, number: regenerateData.number,
      clientId: regenerateData.clientId, clientName: regenerateData.clientName,
      issueDate: regenerateData.issueDate, amount: regenerateData.amount, note: '',
      originalName: safeOriginalName(`${regenerateData.number || regenerateData.title}.pdf`),
      sourceData: documentSourceData(regenerateData)
    });
  } else {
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
    if (replacement) record.originalName = safeOriginalName(replacement.originalname);
  }
  if (!validDocument(record)) {
    if (existsSync(tempFile)) unlinkSync(tempFile);
    return res.status(400).json({ error: 'The updated document details are invalid.' });
  }

  if (regenerateData || replacement) {
    const backupFile = `${outputFile}.backup`;
    let movedOriginal = false, installedNew = false;
    try {
      const content = replacement ? replacement.buffer : null;
      if (replacement) writeFileSync(tempFile, content, { flag: 'wx', mode: 0o600 });
      if (existsSync(outputFile)) { renameSync(outputFile, backupFile); movedOriginal = true; }
      renameSync(tempFile, outputFile);
      installedNew = true;
      save(store);
      if (movedOriginal && existsSync(backupFile)) {
        try { unlinkSync(backupFile); } catch { /* Keep the updated document if backup cleanup fails. */ }
      }
    } catch (error) {
      if (installedNew && existsSync(outputFile)) unlinkSync(outputFile);
      if (movedOriginal && existsSync(backupFile)) renameSync(backupFile, outputFile);
      if (existsSync(tempFile)) unlinkSync(tempFile);
      return next(error);
    }
  } else {
    save(store);
  }
  res.json(record);
});
app.post('/api/documents/generate', async (req, res, next) => {
  const store = readStore();
  const parsed = buildDocumentData(req.body, store);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const data = parsed.data;
  const id = randomUUID();
  const outputFile = path.join(documentsFolder, `${id}.pdf`);
  const record = {
    id, type: data.type, title: data.title, number: data.number,
    clientId: data.clientId, clientName: data.clientName,
    issueDate: data.issueDate, amount: data.amount, note: '',
    source: 'generated', originalName: safeOriginalName(`${data.number || data.title}.pdf`),
    createdAt: new Date().toISOString(), sourceData: documentSourceData(data), demo: false
  };
  if (data.type === 'srs') data.clientEmail = data.clientId ? store.clients.find(item => item.id === data.clientId)?.email || '' : '';
  try {
    await generateDocumentPdf(data, outputFile);
    const latestStore = readStore();
    latestStore.documents.unshift(record);
    save(latestStore);
    res.status(201).json(record);
  } catch (error) {
    if (existsSync(outputFile)) unlinkSync(outputFile);
    next(error);
  }
});
app.post('/api/documents/upload', pdfUpload.single('file'), (req, res, next) => {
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
  const outputFile = path.join(documentsFolder, `${id}.pdf`);
  const record = {
    id, type: 'invoice', title, number, clientId, clientName: client ? client.name : cleanDocumentText(req.body.clientName, 180),
    issueDate, amount, note, source: 'uploaded', originalName, createdAt: new Date().toISOString(), demo: false
  };
  try {
    writeFileSync(outputFile, upload.buffer, { flag: 'wx', mode: 0o600 });
    store.documents.unshift(record);
    save(store);
    res.status(201).json(record);
  } catch (error) {
    if (existsSync(outputFile)) unlinkSync(outputFile);
    next(error);
  }
});
app.get('/api/documents/:id/file', (req, res) => {
  const document = readStore().documents.find(item => item.id === req.params.id);
  if (!document) return res.status(404).json({ error: 'Document not found.' });
  const documentFile = path.join(documentsFolder, `${document.id}.pdf`);
  if (!existsSync(documentFile)) return res.status(404).json({ error: 'The stored document file is missing.' });
  res.download(documentFile, safeOriginalName(document.originalName), error => {
    if (error) process.stderr.write(`Document download failed: ${error.message}\n`);
    if (error && !res.headersSent) res.status(500).json({ error: 'Could not download this document.' });
  });
});
app.get('/api/documents/:id/preview', (req, res) => {
  const document = readStore().documents.find(item => item.id === req.params.id);
  if (!document) return res.status(404).json({ error: 'Document not found.' });
  const documentFile = path.join(documentsFolder, `${document.id}.pdf`);
  if (!existsSync(documentFile)) return res.status(404).json({ error: 'The stored document file is missing.' });
  res.sendFile(documentFile, {
    headers: {
      'Content-Type': 'application/pdf',
      'Content-Disposition': 'inline',
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  }, error => {
    if (error) process.stderr.write(`Document preview failed: ${error.message}\n`);
    if (error && !res.headersSent) res.status(500).json({ error: 'Could not preview this document.' });
  });
});
app.use('/api', (_req, res) => res.status(404).json({ error: 'Endpoint not found.' }));
app.use(express.static(path.join(folder, 'public')));
app.use((error, _req, res, _next) => {
  const status = error.code === 'LIMIT_FILE_SIZE' || error.status === 413 ? 413 : error.type === 'entity.parse.failed' ? 400 : 500;
  if (status === 500) process.stderr.write(`Airavata Money Tracker: ${error.message}\n`);
  res.status(status).json({ error: status === 400 ? 'Invalid JSON or upload.' : status === 413 ? 'Request too large. PDF uploads are limited to 10 MB.' : 'Could not read, create, upload, or save this document. Check data.json and server logs.' });
});
const port = Number(process.env.PORT || 5000);
app.listen(port, '0.0.0.0', () => process.stdout.write(`Airavata Money Tracker listening on port ${port}\n`));
