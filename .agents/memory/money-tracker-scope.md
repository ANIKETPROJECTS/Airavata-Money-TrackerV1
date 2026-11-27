---
name: Money tracker scope
description: User's explicit simplicity and storage requirements for this tracker.
---
The user requested a very simple tracker using Node.js, Express, plain HTML/CSS/JS, no database, one data.json file, and as few files as possible (server.js, seed.js, public/index.html).

**Why:** The user explicitly chose this structure and wants an editable seed list, with entries retained across browsers and server restarts.

**How to apply:** Preserve this scope when extending the tracker. Do not switch to React, a database, external services, or elaborate architecture without an explicit user request. Be honest that a local file depends on retaining the same filesystem; it cannot guarantee permanent storage across redeployments.

For new deletions across active modules, the user chose permanent removal after confirmation with a summary-only audit record; do not keep deleted source records or add a restore action. Older ledger deletions already in the legacy log may remain reversible.

**Why:** The user explicitly chose permanent deletion after being shown the reversible alternative.

**How to apply:** Use a confirmation dialog before active-record deletion, retain only a concise deletion summary, and keep the audit log read-only.

Reminder behavior: date-only reminders alert on the next app open on or after their date. Timed reminders should use browser push when the app is closed; the custom sound loop and OK dialog only run when the tracker is open.

**Why:** The user selected these reminder timing and delivery behaviors.

**How to apply:** Keep the date-only trigger on app open, offer explicit browser-push enrollment for timed reminders, and do not imply custom audio can play after the page is closed.
