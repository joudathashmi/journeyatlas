# Sector Journey Atlas

Internal web tool that shows, for each sector, the steps an investor follows to set up in Saudi Arabia. People sign in with their email and a password. Only people on the list can sign in, and the list is managed by an administrator.

This repository holds everything needed to deploy it: the portal page, a small server, and the PostgreSQL setup.

## What Is Not In This Repository

- **The portal key.** The journey data inside `public/index.html` is locked. The key that unlocks it is given privately by the administrator and goes into your settings only. Without it the portal opens the sign-in page but shows no data.
- **Passwords of any kind.** Database and account settings are set on the server, never in the code.

## How It Works

1. The administrator adds a person on the Users And Access page and gets a temporary password, shown once, to share with them privately.
2. The person signs in with their email and that password, and must choose their own password before the atlas opens.
3. Anyone can change their password later from inside the atlas. A forgotten password is reset by an administrator.
4. Five wrong tries lock an account for 15 minutes. A session lasts 12 hours.
5. The owner account cannot be demoted, blocked or removed, and only the owner can change the owner password. Those rules are enforced in the database and the server.

Passwords are stored hashed (scrypt). The server never keeps or shows a password in readable form after it is created.

## Settings

| Setting | What It Is |
|---|---|
| `DATABASE_URL` | `postgres://user:password@host:5432/dbname` |
| `ATLAS_OWNER_EMAIL` | Email of the permanent administrator (first start only) |
| `ATLAS_OWNER_NAME` | Their full name (first start only) |
| `ATLAS_OWNER_PASSWORD` | Their first password, at least 8 characters. It must be changed at first sign-in. Remove this setting afterwards. |
| `ATLAS_DATA_KEY` | The portal key, given privately by the administrator |
| `ATLAS_SECRET` | Any long random text; hardens stored session tokens |
| `PGSSL=require` | Only if the database insists on SSL and the address does not say so |

On first start the server creates its tables. The owner account is then created in one of two ways:

- **In the browser (simplest):** open the portal. If there is no administrator yet, it shows a one-time Set Up The Administrator screen. It asks for your name, email, a password and the portal key. Only someone who holds the key can complete it.
- **From the settings:** set the `ATLAS_OWNER_*` and `ATLAS_DATA_KEY` values above before the first start.

Only `DATABASE_URL` is required.

## Deploy On Railway

1. New Project, Deploy From GitHub Repo, choose this repository.
2. In the same project: New, Database, PostgreSQL.
3. Open the app service, Variables, and add `DATABASE_URL` with the value `${{Postgres.DATABASE_URL}}`.
4. Settings, Networking, Generate Domain.
5. Open the domain and complete the Set Up The Administrator screen.

## Deploy On Your Own Server (Node 20 Or Later)

```
git clone https://github.com/joudathashmi/journeyatlas.git
cd journeyatlas
npm install
node --env-file=.env server.mjs
```

The portal runs on port 8080 (change with `PORT`). Put it behind HTTPS.

## Deploy On Vercel Or Netlify

Import this repository, add the settings above, and deploy. No build step is needed. The database must accept connections from the internet.

## Setting Up The Database By Hand (Optional)

If you prefer not to give the server the first-start settings, fill in the five lines marked EDIT in `db/atlas_postgres_setup.sql` and run it once on the database.

## What Is Where

| Path | What It Is |
|---|---|
| `public/index.html` | The portal page, with the journey data locked inside |
| `lib/atlas_api.mjs` | The sign-in and user list service |
| `server.mjs`, `railway.json` | Runs the page and the service on a server or on Railway |
| `api/index.js`, `vercel.json` | The same service on Vercel |
| `netlify/functions/api.mjs`, `netlify.toml` | The same service on Netlify |
| `db/atlas_postgres_setup.sql` | Tables, owner rules and the first administrator, for manual setup |
| `source/` | The page source and build script. Rebuilding the page needs the data file and the key, which are kept by the administrator. |

## Tables

`atlas_users` (the list), `atlas_passwords` (hashed passwords), `atlas_secret` (the key), `atlas_sessions` (hashed session tokens), `atlas_audit` (who changed what, and sign-ins).
