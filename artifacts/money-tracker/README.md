# Money Tracker

Express and plain HTML/CSS/JS. No database or frontend build is used.

From this folder, run `node server.js` (or `pnpm start`). The server uses `PORT`, defaulting to 5000.

All records live in `data.json` beside `server.js`. The server creates an empty file on first start, reads it on every request and writes it on every add/delete. It never automatically seeds or resets it.

Edit the starting list in `seed.js`, then run `node seed.js` **from this folder**. This deliberately replaces all current entries. Stop the server first if other people are using it. The example list produces ₹10,000 deposited, ₹1,500 expense and ₹8,500 remaining.

API:
- `GET /api/entries` → array in insertion order
- `POST /api/entries` → `{type, date, amount, note}`; server generates `id`
- `DELETE /api/entries/:id` → 204

Balances use integer paise in the browser. Running balances are calculated by entry date, then insertion order for entries on the same date, and displayed newest first.

This is one shared ledger with **no login**: anyone who can access the app can read/add/delete entries. Use only in a trusted setting.

Keep copies of `data.json` outside the app. The file persists across browsers and ordinary restarts as long as the same project filesystem is retained. A local JSON file is not guaranteed durable storage on a published host or across redeployments. Use only one server process with this file.
