# Airavata Management Software

Express and plain HTML/CSS/JS. No database or frontend build is used.

From this folder, run `node server.js` (or `pnpm start`). The server uses `PORT`, defaulting to 5000.

The app has one login and no sign-up. Set `TRACKER_USER_ID`, `TRACKER_PASSWORD`, `SESSION_SECRET`, and `CREDENTIALS_VAULT_PASSWORD` in Replit Secrets before starting the server. The vault password must be at least 16 characters. The server refuses to start if any are missing. Never put these values in source code. Successful sign-ins use an HttpOnly, SameSite cookie that expires after 3 days; sessions are held in server memory and sign-out invalidates the session. Restarting the server requires signing in again.

Structured records live in `data.json` beside `server.js`: money entries, legacy reversible entry deletions, summary-only permanent-deletion logs, client subscription details and payment/invoice history, Invoice Management document metadata, reminders, notifications, browser push subscriptions, Task/Notes entries with pending/completed status, and encrypted Credentials vault entries. Credential labels and values are encrypted with AES-256-GCM using a key derived from the separate vault password; the password itself is never written to `data.json`. Losing or rotating `CREDENTIALS_VAULT_PASSWORD` without re-encrypting the vault makes existing entries unreadable. Payment edits require a reason and retain before/after adjustment history. Older client and array-format money records are still read and preserved. Generated PDFs and uploaded old invoice PDFs are stored privately in the ignored `documents/` folder; the server only serves them through a signed-in route.

Edit the starting list in `seed.js`, then run `node seed.js` **from this folder**. This deliberately replaces active money entries but retains both deletion logs, clients, documents, reminders, notifications, browser subscriptions, task notes, and encrypted credential entries. Stop the server first if other people are using it. The example list produces ₹10,000 deposited, ₹1,500 expense and ₹8,500 remaining.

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

The Dashboard displays both the older reversible ledger log and the summary-only permanent deletion log. New deletes require confirmation; their original record contents and PDFs are not retained in the audit log.

Timed reminders use browser push when enabled; date-only reminders alert the next time the tracker opens on or after the date. The custom looping sound and OK dialog need the tracker page open. Push keys are derived from `SESSION_SECRET`; rotating that secret requires users to enable browser notifications again.

Balances use integer paise in the browser. Running balances are calculated by entry date, then insertion order for entries on the same date, and displayed newest first.

The three `DEMO-*` invoices are clearly labeled samples, use a generic example customer, and do not affect ledger totals or client invoice/payment histories. Deletion logs are read-only.

Keep backup copies of `data.json` and the `documents/` folder together. These files persist across browsers and ordinary restarts as long as the same project filesystem is retained. Local files are not guaranteed durable across redeployments. Use only one server process with this file.
