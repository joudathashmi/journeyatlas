# Sector Journey Atlas

Internal web tool that shows, for each sector, the steps an investor follows to set up in Saudi Arabia. Access is by email: only people on the list can sign in, and the list is managed by an administrator.

This repository holds everything needed to deploy it: the portal page, a small server, and the PostgreSQL setup script.

## What Is Not In This Repository

- **The portal key.** The journey data inside `public/index.html` is locked. The key that unlocks it is given privately by the administrator and goes into your database only. Without it the portal opens the sign-in page but shows no data.
- **Passwords of any kind.** Database and mail settings are set on the server, never in the code.

## How It Works

1. A person enters their email. The server checks the list in PostgreSQL (table `atlas_users`).
2. If the email is listed and active, the server emails a 6-digit code (10 minutes, one use).
3. The right code opens a 12-hour session. The server then hands the page the key that unlocks the journey data.
4. Administrators manage the list on the Users And Access page. The owner account cannot be demoted, blocked or removed; that rule is inside the database.

## Deploy It

### 1. Database

1. Create a PostgreSQL database (version 13 or later).
2. Open `db/atlas_postgres_setup.sql`, fill in the four lines marked EDIT (owner email, name, user name, and the portal key), and run the whole script once. Keep your edited copy private.

### 2. Settings

Set these on the server (see `.env.example`):

| Setting | What It Is |
|---|---|
| `DATABASE_URL` | `postgres://user:password@host:5432/dbname` |
| `ATLAS_SITE_URL` | The portal address, for the link in the sign-in email |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` | The mail server that sends the code |
| `ATLAS_SECRET` | Any long random text; hardens stored codes and sessions |
| `PGSSL=require` | Only if the database insists on SSL and the address does not say so |

### 3. Run

**On your own server (Node 20 or later):**

```
git clone https://github.com/joudathashmi/journeyatlas.git
cd journeyatlas
npm install
node --env-file=.env server.mjs
```

The portal runs on port 8080 (change with `PORT`). Put it behind HTTPS.

**On Vercel or Netlify:** import this repository, add the settings above in the project or site settings, and deploy. No build step is needed. The database must accept connections from the internet.

### 4. Check

Open `/api/health`. It should answer `{"ok":true,"mail":true}`. Then sign in with the owner email.

## What Is Where

| Path | What It Is |
|---|---|
| `public/index.html` | The portal page, with the journey data locked inside |
| `lib/atlas_api.mjs` | The sign-in and user list service |
| `server.mjs` | Runs the page and the service on your own server |
| `api/index.js`, `vercel.json` | The same service on Vercel |
| `netlify/functions/api.mjs`, `netlify.toml` | The same service on Netlify |
| `db/atlas_postgres_setup.sql` | Tables, owner rules and the first administrator |
| `source/` | The page source and build script. Rebuilding the page needs the data file and the key, which are kept by the administrator. |

## Tables

`atlas_users` (the list), `atlas_secret` (the key), `atlas_codes` (hashed one-time codes), `atlas_sessions` (hashed session tokens), `atlas_audit` (who changed what, and sign-ins).
