# Airavata Money Tracker

Airavata Money Tracker is a small Express app for tracking deposits, expenses, and running balances in Indian rupees.

## Run & Operate

- Money tracker: `pnpm --filter @workspace/money-tracker start` (managed workflow provides `PORT`; standalone default is 5000).
- Core files: `artifacts/money-tracker/server.js`, `seed.js`, and `public/index.html`.
- Run `cd artifacts/money-tracker && node seed.js` only to deliberately replace the ledger with the editable starting list.
- Tracker documentation: `artifacts/money-tracker/README.md`. It does not use the shared database or React.
- The tracker has a single login configured only through Replit Secrets: `TRACKER_USER_ID`, `TRACKER_PASSWORD`, and `SESSION_SECRET`. Never add their values to source files.

- `pnpm --filter @workspace/api-server run dev` — run the API server (port 5000)
- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from the OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- Required env: `DATABASE_URL` — Postgres connection string

## Stack

- pnpm workspaces, Node.js 24, TypeScript 5.9
- API: Express 5
- DB: PostgreSQL + Drizzle ORM
- Validation: Zod (`zod/v4`), `drizzle-zod`
- API codegen: Orval (from OpenAPI spec)
- Build: esbuild (CJS bundle)

## Where things live

_Populate as you build — short repo map plus pointers to the source-of-truth file for DB schema, API contracts, theme files, etc._

## Architecture decisions

_Populate as you build — non-obvious choices a reader couldn't infer from the code (3-5 bullets)._

## Product

_Describe the high-level user-facing capabilities of this app once they exist._

## User preferences

_Populate as you build — explicit user instructions worth remembering across sessions._

## Gotchas

_Populate as you build — sharp edges, "always run X before Y" rules._

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
