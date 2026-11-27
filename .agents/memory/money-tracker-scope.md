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

Credentials vault: the user chose a separate vault password managed through Replit Secrets. Encrypt every credential field at rest, never include credential contents in logs or deletion summaries, and require a vault unlock before returning plaintext.

**Why:** The user requested an additional password barrier for stored account, server, network, and database credentials.

**How to apply:** Keep vault encryption independent from the app login; losing or changing the vault password without re-encrypting makes existing entries unrecoverable.

Login sessions should last three days before expiry; keep the cookie and server-side session lifetime in sync. The separate Credentials vault still locks independently.

**Why:** The user said the previous login session expired too quickly and requested roughly two to three days.

**How to apply:** Preserve a three-day maximum when changing session checks or cookies, without extending the vault unlock duration.
