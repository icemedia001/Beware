# Beware — Community Safety & Abuse Reporting Registry

A survivor-centered web application for anonymously reporting abusers (pictures, name, age, gender, physical description, category: **Assault**, **Rape**, **Domestic Violence**, and optional proof), searching by **name, category, gender, or picture**, and automatically flagging individuals reported by multiple women as **HIGHLY DANGEROUS**.

## Architecture

- **Frontend:** Static HTML5, CSS3, and vanilla JS in `public/` (served via Vercel Edge CDN).
- **API:** Stateless Node.js API router (`lib/router.js`) exposed via `api/index.js` on Vercel Serverless Functions (or `local-server.js` locally).
- **Database & Persistence:**
  - **Production (Vercel + Neon):** Uses PostgreSQL (`pg`) via `DATABASE_URL` / `POSTGRES_URL` for profiles, reports, sanitized file storage, moderator sessions, rate limits, disputes, and audit logs.
  - **Local Development / Offline Tests:** Automatically falls back to built-in SQLite (`node:sqlite`) when `DATABASE_URL` is not set.

## Deploying to Vercel + Neon

1. **Create a Neon PostgreSQL database** at [neon.tech](https://neon.tech) and copy the pooled connection string (`postgresql://...?sslmode=require`).
2. **Import the GitHub repository into Vercel** (`https://github.com/icemedia001/Beware.git`):
   - Framework Preset: **Other**
   - Build Command: *(leave empty)*
   - Output Directory: `public` *(or leave default — Vercel serves `public/` + `api/` automatically)*
3. **Add Environment Variables in Vercel Project Settings:**
   - `DATABASE_URL` = your Neon PostgreSQL connection string (or connect via Vercel Marketplace Neon integration, which injects `DATABASE_URL` / `POSTGRES_URL` automatically).
   - `ADMIN_PASSWORD` = a strong secret passcode for the Moderator Console.
   - `NODE_ENV` = `production`
   - `REQUIRE_MODERATION` = `true`
   - `ENABLE_HSTS` = `true`
4. **Deploy:** On the first API request, `lib/postgresStore.js` automatically creates all required tables and indexes in Neon inside an idempotent initialization step.

## Running Locally

```sh
npm start
```

Tests:

```sh
npm test
```
