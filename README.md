# Sector Journey Atlas

Internal web tool that shows, for each sector, the steps an investor follows to set up in Saudi Arabia. People sign in with their email and a password. Only people on the list can sign in, and the list is managed by an administrator.

This repository holds everything needed to deploy it: the portal page, a small server, and the PostgreSQL setup.

## What Is Not In This Repository

- **The portal key.** The journey data is stored encrypted in `lib/atlas_enc.mjs`. The key that unlocks it is given privately by the administrator and is kept only in your database. Without it the portal opens the sign-in page but shows no data.
- **Passwords of any kind.** Database and account settings are set on the server, never in the code.

## How It Works

1. The administrator adds a person on the Users And Access page and gets a temporary password, shown once, to share with them privately.
2. The person signs in with their email and that password, and must choose their own password before the atlas opens.
3. Anyone can change their password later from inside the atlas. A forgotten password is reset by an administrator.
4. Five wrong tries lock an account for 15 minutes. A session lasts 12 hours.
5. The owner account cannot be demoted, blocked or removed, and only the owner can change the owner password. Those rules are enforced in the database and the server.

Passwords are stored hashed (scrypt). The server never keeps or shows a password in readable form after it is created.

## Security Measures

- **The key never leaves the server.** The server decrypts the journey data and sends it only to a signed-in, active user. The public page contains no data.
- **Sessions** travel in a cookie that page scripts cannot read (HttpOnly, SameSite=Strict, Secure over HTTPS). They end after 12 hours, or after 2 hours without use, and at once when a user is blocked, removed or reset.
- **Requests** are accepted only from the atlas page itself (custom header, origin check), which blocks cross-site request forgery.
- **Guessing is slowed:** 5 wrong tries lock an account for 15 minutes, and 20 failed tries from one network address block that address for 15 minutes.
- **Passwords:** at least 10 characters with a letter and a number; common and easy patterns are refused. A temporary password lasts 7 days.
- **Transport and browser rules:** HTTP is redirected to HTTPS, with HSTS, a content security policy, and no framing by other sites.
- **Audit:** sign-ins, refusals (with network address) and every change to the user list are recorded in `atlas_audit`.
- **Database:** every query uses parameters; the owner rules are enforced by a trigger.

Known limits: there is no second factor (such as a code from a phone app), and the page still allows inline scripts in its content security policy. Run it only over HTTPS, give the server a database account that owns only this database, and keep backups.

## Settings

| Setting | What It Is |
|---|---|
| `DATABASE_URL` | `postgres://user:password@host:5432/dbname` |
| `ATLAS_OWNER_EMAIL` | Email of the permanent administrator (first start only) |
| `ATLAS_OWNER_NAME` | Their full name (first start only) |
| `ATLAS_OWNER_PASSWORD` | Their first password, at least 8 characters. It must be changed at first sign-in. Remove this setting afterwards. |
| `ATLAS_OWNER_RECOVERY` | If the owner forgets the password: set this to any new word and restart. The owner password is cleared once, the owner email is written to the server log, and the site shows the setup screen again, where a new password is set with the portal key. |
| `ATLAS_OWNER_TEMP_LOGIN` | Simpler recovery: set this to any new word and restart. Once per word, the server log shows the owner email and a new temporary password, which must be changed at first sign-in. Anyone who can read the server log can use it, so remove the log access of people who should not. |
| `ATLAS_IP_LIMIT` | Failed tries allowed per network address in 15 minutes (default 20) |
| `ATLAS_DATA_KEY` | The portal key, given privately by the administrator |
| `ATLAS_SECRET` | Any long random text; hardens stored session tokens |
| `PGSSL=require` | Only if the database insists on SSL and the address does not say so |

On first start the server creates its tables. The owner account is then created in one of two ways:

- **In the browser (simplest):** open the portal. If there is no administrator yet, it shows a one-time Set Up The Administrator screen. It asks for your name, email, a password (at least 10 characters) and the portal key. Only someone who holds the key can complete it.
- **From the settings:** set the `ATLAS_OWNER_*` and `ATLAS_DATA_KEY` values above before the first start.

Only `DATABASE_URL` is required.

## Run It On Your Own Computer (Simplest)

Needs only Node 20 or later. No PostgreSQL install and no settings: it starts its own private database, kept in the `.localdb` folder.

```
git clone https://github.com/joudathashmi/journeyatlas.git
cd journeyatlas
npm install
npm run local
```

Then open http://localhost:8080 and complete the Set Up The Administrator screen. On a Mac you can instead double-click `Start Atlas.command`; on Windows, `Start Atlas.bat`.

This mode answers only on the same computer. To let others on the network open it, start it with `ATLAS_HOST=0.0.0.0 npm run local`.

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

## If The Page Shows Nothing

1. Open `/api/health` on the same address. No answer means the server program is not running. Start it with `node --env-file=.env server.mjs` and read what it prints. Node 20.6 or later is needed for `--env-file`.
2. Open the address in a current Chrome, Edge, Firefox or Safari. In Edge, the page must not be in Internet Explorer mode (common for intranet addresses).
3. Do not copy `public/index.html` onto a plain web server (IIS, nginx, Apache) by itself. The Node server must serve it, or the web server must forward both `/` and `/api/` to it.
4. Behind a reverse proxy without HTTPS, nothing extra is needed. The redirect to HTTPS is on only on Railway, or when `ATLAS_FORCE_HTTPS=1` is set.

## Deploy On Vercel Or Netlify

Import this repository, add the settings above, and deploy. No build step is needed. The database must accept connections from the internet.

## Setting Up The Database By Hand (Optional)

If you prefer not to give the server the first-start settings, fill in the five lines marked EDIT in `db/atlas_postgres_setup.sql` and run it once on the database.

## What Is Where

| Path | What It Is |
|---|---|
| `public/index.html` | The sign-in page shell. It contains no journey data |
| `lib/atlas_enc.mjs` | The journey data and app code, encrypted |
| `lib/atlas_api.mjs` | The sign-in and user list service |
| `server.mjs`, `railway.json` | Runs the page and the service on a server or on Railway |
| `api/index.js`, `vercel.json` | The same service on Vercel |
| `netlify/functions/api.mjs`, `netlify.toml` | The same service on Netlify |
| `db/atlas_postgres_setup.sql` | Tables, owner rules and the first administrator, for manual setup |
| `source/` | The page source and build script. Rebuilding needs the data file and the key, which are kept by the administrator. |

## Tables

`atlas_users` (the list), `atlas_passwords` (hashed passwords), `atlas_secret` (the key), `atlas_sessions` (hashed session tokens), `atlas_audit` (who changed what, and sign-ins).
