import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import dotenv from 'dotenv';
import { GridFSBucket, MongoClient } from 'mongodb';

const folder = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.join(folder, '.env') });

const mongoUri = process.env.MONGODB_URI;
if (!mongoUri) throw new Error('Set MONGODB_URI in the environment or the private .env file.');

const stateDocumentId = 'primary';
const stateCollectionName = 'airavata_money_tracker_state';
const documentBucketName = 'airavata_documents';
const sourceFile = path.join(folder, 'data.json');
const sourceDocumentsFolder = path.join(folder, 'documents');

function normalizeSource(data) {
  if (Array.isArray(data)) {
    return {
      entries: data,
      deletionLog: [],
      recordDeletionLog: [],
      clients: [],
      documents: [],
      reminders: [],
      notifications: [],
      pushSubscriptions: [],
      notes: [],
      credentialsVaultSalt: '',
      credentials: []
    };
  }
  if (!data || typeof data !== 'object') throw new Error('The source data file is not a tracker data object.');
  return {
    ...data,
    entries: data.entries || [],
    deletionLog: data.deletionLog || [],
    recordDeletionLog: data.recordDeletionLog || [],
    clients: (data.clients || []).map(client => ({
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
    })),
    documents: (data.documents || []).map(document => ({ ...document })),
    reminders: data.reminders || [],
    notifications: data.notifications || [],
    pushSubscriptions: data.pushSubscriptions || [],
    notes: (data.notes || []).map(note => ({ ...note, status: note.status || 'pending' })),
    credentialsVaultSalt: data.credentialsVaultSalt || '',
    credentials: data.credentials || []
  };
}

function uploadPdf(bucket, documentId, bytes) {
  return new Promise((resolve, reject) => {
    const stream = bucket.openUploadStream(`${documentId}.pdf`, {
      metadata: { documentId }
    });
    stream.once('error', reject);
    stream.once('finish', () => resolve(stream.id));
    stream.end(bytes);
  });
}

const client = new MongoClient(mongoUri, { serverSelectionTimeoutMS: 10000 });
const uploadedFileIds = [];
let stateInserted = false;
const safeFailureMessages = new Set([
  'The source data file is not a tracker data object.',
  'The source document list is invalid.',
  'A source document is missing its identifier.',
  'A source document PDF is invalid.',
  'The tracker MongoDB collections are not empty; migration stopped without overwriting them.'
]);

try {
  const source = JSON.parse(readFileSync(sourceFile, 'utf8'));
  const state = normalizeSource(source);
  if (!Array.isArray(state.documents)) throw new Error('The source document list is invalid.');
  const documentFiles = state.documents.map(document => {
    if (!document || typeof document.id !== 'string' || !document.id) {
      throw new Error('A source document is missing its identifier.');
    }
    const filePath = path.join(sourceDocumentsFolder, `${document.id}.pdf`);
    const bytes = readFileSync(filePath);
    if (bytes.subarray(0, 5).toString('ascii') !== '%PDF-') {
      throw new Error('A source document PDF is invalid.');
    }
    return { document, bytes };
  });

  await client.connect();
  const database = client.db();
  const stateCollection = database.collection(stateCollectionName);
  const gridFsBucket = new GridFSBucket(database, { bucketName: documentBucketName });
  const existingStateCount = await stateCollection.countDocuments();
  const existingPdfCount = await database.collection(`${documentBucketName}.files`).countDocuments();
  const existingChunkCount = await database.collection(`${documentBucketName}.chunks`).countDocuments();
  if (existingStateCount || existingPdfCount || existingChunkCount) {
    throw new Error('The tracker MongoDB collections are not empty; migration stopped without overwriting them.');
  }

  for (const { document, bytes } of documentFiles) {
    const fileId = await uploadPdf(gridFsBucket, document.id, bytes);
    uploadedFileIds.push(fileId);
    document.fileId = String(fileId);
  }

  await stateCollection.insertOne({
    _id: stateDocumentId,
    state,
    migratedAt: new Date().toISOString()
  });
  stateInserted = true;

  const recordCount = state.entries.length + state.clients.length + state.documents.length
    + state.reminders.length + state.notifications.length + state.notes.length + state.credentials.length;
  process.stdout.write(`Migration complete: ${recordCount} tracker records and ${documentFiles.length} PDF files imported.\n`);
} catch (error) {
  if (!stateInserted && uploadedFileIds.length) {
    try {
      const database = client.db();
      const gridFsBucket = new GridFSBucket(database, { bucketName: documentBucketName });
      for (const fileId of uploadedFileIds) await gridFsBucket.delete(fileId);
    } catch {
      process.stderr.write('Some temporary migration files may remain in the target GridFS bucket.\n');
    }
  }
  const message = safeFailureMessages.has(error.message)
    ? error.message
    : `Migration could not complete (error type ${error.name || 'unknown'}). Check MongoDB access and the source files.`;
  process.stderr.write(`Migration stopped: ${message}\n`);
  process.exitCode = 1;
} finally {
  await client.close().catch(() => {});
}
