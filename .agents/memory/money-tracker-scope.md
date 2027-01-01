---
name: Money tracker scope
description: User's explicit simplicity and storage requirements for this tracker.
---
The user wants the tracker to remain Node.js, Express, and plain HTML/CSS/JS, and has now explicitly chosen MongoDB for all structured tracker data and GridFS for stored PDFs. The old data.json and documents folder are retained as a pre-migration recovery copy, not as runtime storage.

**Why:** On 2026-11-28 the user explicitly asked to migrate the existing tracker data to their MongoDB URI and use MongoDB for ongoing storage while deploying through PM2 on a VPS.

**How to apply:** Do not revert to file-backed persistence. Keep the frontend plain JavaScript and the runtime to one PM2 process unless sessions are externalized; use the existing MongoDB state collection and GridFS bucket for records and PDFs.

For new deletions across active modules, the user chose permanent removal after confirmation with a summary-only audit record; do not keep deleted source records or add a restore action. Older ledger deletions already in the legacy log may remain reversible.

**Why:** The user explicitly chose permanent deletion after being shown the reversible alternative.

**How to apply:** Use a confirmation dialog before active-record deletion, retain only a concise deletion summary, and keep the audit log read-only.

Reminder behavior: date-only reminders alert on the next app open on or after their date. Timed reminders should use browser push when the app is closed; the custom sound loop and OK dialog only run when the tracker is open.

**Why:** The user selected these reminder timing and delivery behaviors.

**How to apply:** Keep the date-only trigger on app open, offer explicit browser-push enrollment for timed reminders, and do not imply custom audio can play after the page is closed.

Client tracking timeline: monitor both payment/renewal and expiry dates, mark dates within 7 days as Near, and keep their alerts in the in-app notification flow rather than browser push.

**Why:** The user chose both date types and the seven-day window; browser push remains reserved for timed reminders.

**How to apply:** Use the Asia/Kolkata calendar date for these date-only checks, and do not recreate an alert for the same client date after acknowledgement.

Credentials vault: the user chose a separate vault password managed through Replit Secrets. Encrypt every credential field at rest, never include credential contents in logs or deletion summaries, and require a vault unlock before returning plaintext.

**Why:** The user requested an additional password barrier for stored account, server, network, and database credentials.

**How to apply:** Keep vault encryption independent from the app login; losing or changing the vault password without re-encrypting makes existing entries unrecoverable.

Login sessions should last three days before expiry; keep the cookie and server-side session lifetime in sync. The separate Credentials vault still locks independently.

**Why:** The user said the previous login session expired too quickly and requested roughly two to three days.

**How to apply:** Preserve a three-day maximum when changing session checks or cookies, without extending the vault unlock duration.

Date-range filters use a separate month selector. Choosing a month sets the range from that month's first day through its last day; individual record-date fields stay date-only.

**Why:** The user clarified that the prior month selector beside every date field was not the intended behavior.

**How to apply:** Add month selection to range filters such as dashboard, ledger, and analytics ranges, and leave date-entry forms unchanged.
