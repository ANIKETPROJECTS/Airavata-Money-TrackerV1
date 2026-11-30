# Airavata Management Software

Express and plain HTML/CSS/JS. The app uses MongoDB for records and GridFS for saved PDFs; the frontend is served directly without a build step.

From this folder, run `node server.js` (or `npm start`). The server uses `PORT`, defaulting to 3021.

The app has one login and no sign-up. Set `MONGODB_URI`, `TRACKER_USER_ID`, `TRACKER_PASSWORD`, `SESSION_SECRET`, and `CREDENTIALS_VAULT_PASSWORD` in Replit Secrets or in a private `.env` file on your VPS. The vault password must be at least 16 characters. The server refuses to start if any are missing. Never commit `.env` or put secret values in `ecosystem.config.cjs`. Successful sign-ins use an HttpOnly, SameSite cookie that expires after 3 days; sessions are held in server memory and sign-out invalidates the session. Restarting the server requires signing in again.

Structured records live in the `airavata_money_tracker_state` MongoDB collection: money entries, both deletion logs, client details and payment/invoice history, Invoice Management metadata, reminders, notifications, browser push subscriptions, Task/Notes entries, encrypted Credentials vault entries, and deployment server/project records. Generated and uploaded PDFs are stored in the `airavata_documents` GridFS bucket. Credential labels and values remain encrypted with AES-256-GCM using a key derived from the separate vault password; the password itself is never stored in MongoDB. Deployment server SSH passwords and private keys are also encrypted at rest using this environment secret and are never returned by server APIs. Losing or rotating `CREDENTIALS_VAULT_PASSWORD` without re-encrypting vault and deployment-server credentials makes them unreadable. Deployment project commands are restricted to package-manager scripts; project setup does not run them. Payment edits require a reason and retain before/after adjustment history.

## VPS setup

Run these commands from the repository root:

```sh
cp -n artifacts/money-tracker/.env.example artifacts/money-tracker/.env
# Edit .env and enter MONGODB_URI, TRACKER_USER_ID, TRACKER_PASSWORD,
# SESSION_SECRET, CREDENTIALS_VAULT_PASSWORD, and VAPID settings.
chmod 600 artifacts/money-tracker/.env
npm run generate-vapid
# Copy its three VAPID lines into artifacts/money-tracker/.env.
npm install
npm run build
pm2 start ecosystem.config.cjs
```

The root npm commands install and build only the money tracker, while pnpm keeps its existing whole-workspace behavior. The root PM2 config runs one process on port `3021` and reads its credentials from `artifacts/money-tracker/.env`. Install PM2 globally on the VPS if it is not already available. Set `VAPID_SUBJECT` to `https://crm.airavatatechnologies.com` or a `mailto:` address; do not use localhost or HTTP. The `generate-vapid` script prints the subject and a new public/private key pair to the console only. Copy the private key to `.env` and never commit or share it. Set a long, random `SESSION_SECRET` and keep the `.env` file private. The MongoDB URI must point at the same database that was imported from Replit; the Replit secret values are not copied to your VPS automatically.

The one-time importer is `npm run migrate:mongo`. It reads the legacy `data.json` and `documents/` files, imports all records and PDFs, and refuses to overwrite the tracker's MongoDB collections if they already contain data. The current Replit workspace migration has already been run before switching the app to MongoDB. Keep the original files as a separate recovery copy; the running app no longer reads or writes them.

`seed.js` edits the legacy `data.json` import source only; it does not change MongoDB records after migration. Use it only before the one-time import. It deliberately replaces active money entries but retains both deletion logs and the other legacy records.

API:
- `GET /api/entries` → array in insertion order
- `GET /api/entries/deletions` → older reversible ledger deletions with the original entry
- `GET /api/deletions` → newest-first summary-only log of permanent deletions across modules
- `POST /api/entries/deletions/:id/restore` → restores a ledger item from the older reversible deletion log
- `POST /api/entries` → `{type, date, amount, note}`; server generates `id`
- `PUT /api/entries/:id` → update an active deposit or expense; totals recalculate from the saved values
- `DELETE /api/entries/:id` → permanently removes the active entry and writes a summary audit record
- `/api/clients` → signed-in client profiles, payments, and invoice status
- `DELETE /api/clients/:id` → permanently removes a client only after linked payment, invoice, and document records are removed
- `PUT /api/clients/:id/payments/:paymentId` → correct a payment and retain the required reason plus adjustment history
- `DELETE /api/clients/:id/payments/:paymentId` → permanently removes a payment and writes a summary audit record
- `PUT /api/clients/:id/invoices/:invoiceId` → update the months, amount, reference, and sent/cleared state of a client invoice
- `DELETE /api/clients/:id/invoices/:invoiceId` → permanently removes a client invoice and writes a summary audit record
- `/api/documents` → signed-in document list, PDF generation, old-invoice upload, and download
- `GET /api/documents/:id/preview` → securely streams a saved PDF inline for browser viewing
- `GET /api/documents/:id/file` → downloads the saved PDF as an attachment
- `PUT /api/documents/:id` → regenerate a generated PDF from its saved fields, or update uploaded-file details and optionally replace its PDF
- `DELETE /api/documents/:id` → permanently removes a PDF and writes a summary audit record
- `/api/reminders` → signed-in reminder list and create/update/status/delete endpoints
- `/api/notifications` → signed-in notification history and acknowledgement
- `/api/push` → signed-in browser push subscription and public-key endpoints
- `/api/notes` → signed-in task-note list and create/update/delete endpoints
- `/api/credentials` → signed-in, vault-unlocked encrypted credential list and create/update/delete endpoints
- `/api/deployment-servers` → signed-in VPS connection management, encrypted SSH credentials, and connection tests
- `/api/deployment-projects` → signed-in project configuration under a VPS and read-only PM2 status refresh

The Dashboard displays both the older reversible ledger log and the summary-only permanent deletion log. New deletes require confirmation; their original record contents and PDFs are not retained in the audit log.

Timed reminders use browser push when enabled; date-only reminders alert the next time the tracker opens on or after the date. The custom looping sound and OK dialog need the tracker page open. Push keys are derived from `SESSION_SECRET`; rotating that secret requires users to enable browser notifications again.

Balances use integer paise in the browser. Running balances are calculated by entry date, then insertion order for entries on the same date, and displayed newest first.

The three `DEMO-*` invoices are clearly labeled samples, use a generic example customer, and do not affect ledger totals or client invoice/payment histories. Deletion logs are read-only.

Back up the MongoDB database through your MongoDB provider. Keep the original `data.json` and `documents/` folder together as a separate pre-migration recovery copy. Run one PM2 instance so the in-memory login sessions stay consistent.
