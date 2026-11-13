# Airavata Money Tracker

Express and plain HTML/CSS/JS. No database or frontend build is used.

From this folder, run `node server.js` (or `pnpm start`). The server uses `PORT`, defaulting to 5000.

The app has one login and no sign-up. Set `TRACKER_USER_ID`, `TRACKER_PASSWORD`, and `SESSION_SECRET` in Replit Secrets before starting the server. The server refuses to start if any are missing. Never put these values in source code. Successful sign-ins use an HttpOnly, SameSite cookie that expires after 12 hours; sessions are held in server memory and sign-out invalidates the session. Restarting the server requires signing in again.

All records live in `data.json` beside `server.js`. The file contains active `entries` and a `deletionLog` with a timestamp and full copy of every removed entry. The server creates an empty store on first start and updates this file on every add/delete. Older array-format data files are still read; their entries are preserved, and the first change writes them in the combined format.

Edit the starting list in `seed.js`, then run `node seed.js` **from this folder**. This deliberately replaces all active entries but retains existing deletion records. Stop the server first if other people are using it. The example list produces ₹10,000 deposited, ₹1,500 expense and ₹8,500 remaining.

API:
- `GET /api/entries` → array in insertion order
- `GET /api/entries/deletions` → newest-first deletion records, each with `id`, `deletedAt`, and the full deleted `entry`
- `POST /api/entries/deletions/:id/restore` → puts the original entry back in its original deposit/expense type and marks the deletion record as restored
- `POST /api/entries` → `{type, date, amount, note}`; server generates `id`
- `DELETE /api/entries/:id` → 204

The Dashboard displays the deletion log. Entries deleted before logging was added cannot be recovered retroactively.

Balances use integer paise in the browser. Running balances are calculated by entry date, then insertion order for entries on the same date, and displayed newest first.

This is one shared ledger with **no login**: anyone who can access the app can read/add/delete entries. Use only in a trusted setting.

Keep copies of `data.json` outside the app. The file persists across browsers and ordinary restarts as long as the same project filesystem is retained. A local JSON file is not guaranteed durable storage on a published host or across redeployments. Use only one server process with this file.
