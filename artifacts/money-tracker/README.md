# Airavata Money Tracker

Express and plain HTML/CSS/JS. No database or frontend build is used.

From this folder, run `node server.js` (or `pnpm start`). The server uses `PORT`, defaulting to 5000.

The app has one login and no sign-up. Set `TRACKER_USER_ID`, `TRACKER_PASSWORD`, and `SESSION_SECRET` in Replit Secrets before starting the server. The server refuses to start if any are missing. Never put these values in source code. Successful sign-ins use an HttpOnly, SameSite cookie that expires after 12 hours; sessions are held in server memory and sign-out invalidates the session. Restarting the server requires signing in again.

Structured records live in `data.json` beside `server.js`: money entries and their deletion log, client subscription details and payment/invoice history, and Invoice Management document metadata. Payment edits require a reason and retain before/after adjustment history. Older client and array-format money records are still read and preserved. Generated PDFs and uploaded old invoice PDFs are stored privately in the ignored `documents/` folder; the server only serves them through a signed-in download route.

Edit the starting list in `seed.js`, then run `node seed.js` **from this folder**. This deliberately replaces active money entries but retains deletion history, clients, and document metadata. Stop the server first if other people are using it. The example list produces ₹10,000 deposited, ₹1,500 expense and ₹8,500 remaining.

API:
- `GET /api/entries` → array in insertion order
- `GET /api/entries/deletions` → newest-first deletion records, each with `id`, `deletedAt`, and the full deleted `entry`
- `POST /api/entries/deletions/:id/restore` → puts the original entry back in its original deposit/expense type and marks the deletion record as restored
- `POST /api/entries` → `{type, date, amount, note}`; server generates `id`
- `PUT /api/entries/:id` → update an active deposit or expense; totals recalculate from the saved values
- `DELETE /api/entries/:id` → 204
- `/api/clients` → signed-in client profiles, payments, and invoice status
- `PUT /api/clients/:id/payments/:paymentId` → correct a payment and retain the required reason plus adjustment history
- `PUT /api/clients/:id/invoices/:invoiceId` → update the months, amount, reference, and sent/cleared state of a client invoice
- `/api/documents` → signed-in document list, PDF generation, old-invoice upload, and download
- `PUT /api/documents/:id` → regenerate a generated PDF from its saved fields, or update uploaded-file details and optionally replace its PDF

The Dashboard displays the deletion log. Entries deleted before logging was added cannot be recovered retroactively.

Balances use integer paise in the browser. Running balances are calculated by entry date, then insertion order for entries on the same date, and displayed newest first.

The three `DEMO-*` invoices are clearly labeled samples, use a generic example customer, and do not affect ledger totals or client invoice/payment histories. The deletion log remains read-only so edits and reversions do not rewrite its audit trail.

Keep backup copies of `data.json` and the `documents/` folder together. These files persist across browsers and ordinary restarts as long as the same project filesystem is retained. Local files are not guaranteed durable across redeployments. Use only one server process with this file.
