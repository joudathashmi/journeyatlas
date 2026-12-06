# Sector Journey Atlas

Internal web tool that shows, for each sector, the steps an investor follows to set up in Saudi Arabia. People sign in with their email and a password. Only people on the list can sign in, and the list is managed by an administrator.

**This repository is the full package:** the web page, the server program, the PostgreSQL database setup, and this guide. Nothing else needs to be downloaded except the two free tools listed below.

## What It Is Made Of

| Part | Technology | Notes |
|---|---|---|
| Server program | Node.js | One small program, `server.mjs`. It serves the page and the sign-in service. |
| Database | PostgreSQL | Holds users, hashed passwords, sessions and the audit record. |
| Web page | Plain HTML and JavaScript | No build step. |
| Login | Email and password | User accounts are stored in PostgreSQL. An administrator adds users. |

## What You Need To Install

| Tool | Version | Where To Get It | Needed For |
|---|---|---|---|
| **Node.js** | 20 or later | https://nodejs.org (choose LTS) | Always |
| **PostgreSQL** | 13 or later | https://www.postgresql.org/download | A shared server. Not needed for the single-computer mode. |
| **Git** | Any | https://git-scm.com | To download the code. A ZIP download from GitHub also works. |

You also need one thing that is **not** in this repository: **the portal key**, a long code given to you privately by the administrator. It is asked for once, on the first screen.

Check what is installed:

```
node -v
psql --version
git --version
```

## Install And Run On A Server (With PostgreSQL)

Follow these six steps in order.

**Step 1. Download the code and install its packages**

```
git clone https://github.com/joudathashmi/journeyatlas.git
cd journeyatlas
npm install
```

**Step 2. Create an empty database and a database user**

Open `psql` as a PostgreSQL administrator and run (choose your own password):

```sql
create user atlas with password 'CHOOSE-A-PASSWORD';
create database atlas owner atlas;
```

**Step 3. Create the settings file**

Copy `.env.example` to `.env` (Windows: `copy .env.example .env`, Mac or Linux: `cp .env.example .env`). Open `.env` and set this one line, using the password from step 2:

```
DATABASE_URL=postgres://atlas:CHOOSE-A-PASSWORD@localhost:5432/atlas
```

If the database is on another machine, replace `localhost` with its address.

**Step 4. Check everything**

```
npm run check
```

It reports each item as OK or FAIL and says how to fix a FAIL. Continue when it says "Ready".

**Step 5. Start the application**

```
npm start
```

It prints "Sector Journey Atlas running on port 8080". The server creates its own database tables the first time. There is no SQL to run.

**Step 6. Open it and create the administrator**

Open http://localhost:8080 (or the server address with port 8080). The first time, it shows **Set Up The Administrator**. Enter a name, email, a password (at least 10 characters with a letter and a number) and the portal key. That email and password are the administrator login from then on.

To add other people: sign in, open **Users**, click **Add User**. Each new user gets a temporary password, shown once, and must choose their own at first sign-in.

## Run On One Computer Without Installing PostgreSQL

For a quick look or a demo. Needs only Node.js. It starts its own private database, kept in the `.localdb` folder.

```
git clone https://github.com/joudathashmi/journeyatlas.git
cd journeyatlas
npm install
npm run local
```

Then open http://localhost:8080 and complete the Set Up The Administrator screen. On a Mac you can instead double-click `Start Atlas.command`; on Windows, `Start Atlas.bat`.

This mode answers only on the same computer. To let others on the network open it, start it with `ATLAS_HOST=0.0.0.0 npm run local`. For real shared use, prefer the server steps above.

## Keep It Running On A Server

`npm start` stops when the window closes. To keep it running:

- **Linux:** use the service file in `deploy/journeyatlas.service`. The steps are written at the top of that file.
- **Windows:** run it as a service with a tool such as NSSM, with the program `node`, the argument `server.mjs`, and the start folder set to this folder.
- **Any system:** `npm install -g pm2`, then `pm2 start server.mjs --name atlas` and `pm2 save`.

To serve it on a normal web address with HTTPS, put nginx (or IIS) in front. A ready sample is in `deploy/nginx.conf`. The web server must forward **every** request, the page and `/api` alike, to port 8080.

## Update To A Newer Version

```
git pull
npm install
```

Then restart the application. Users and passwords are kept: they live in the database, not in the code.

## Back Up

Everything that matters is in the PostgreSQL database. Back it up with:

```
pg_dump "postgres://atlas:CHOOSE-A-PASSWORD@localhost:5432/atlas" > atlas-backup.sql
```

## Commands

| Command | What It Does |
|---|---|
| `npm install` | Installs the packages. Run once, and again after each update. |
| `npm run check` | Checks Node.js, the files, the settings and the database connection. Changes nothing. |
| `npm start` | Starts the application using the settings in `.env`. |
| `npm run local` | Starts the application with its own built-in database. No PostgreSQL needed. |

## If Something Does Not Work

| What You See | What To Do |
|---|---|
| Blank page, or the page never loads | Open `/api/health` on the same address. No answer means the program is not running: start it with `npm start` and read what it prints. |
| "The sign-in service at /api did not answer" | The page was copied onto a plain web server by itself. The Node program must be running, and the web server must forward `/api` to it. |
| "This page could not start in this browser" | Use a current Chrome, Edge, Firefox or Safari. In Edge, the page must not be in Internet Explorer mode (common for intranet addresses). |
| `npm run check` says it cannot connect | Check the user, password, host, port and database name in `DATABASE_URL`, and that PostgreSQL is running. |
| "That portal key is not right" | Ask the administrator for the key again. Copy it whole, with no spaces before or after. |
| The administrator password is lost | In `.env`, set `ATLAS_OWNER_TEMP_LOGIN=anyword` and restart. The program prints the administrator email and a temporary password. |
| Port 8080 is already in use | Add `PORT=8090` (or another free port) to `.env`. |

Behind a reverse proxy without HTTPS, nothing extra is needed. The redirect to HTTPS is on only on Railway, or when `ATLAS_FORCE_HTTPS=1` is set.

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
| `ATLAS_OWNER_RECOVERY` | If the owner forgets the password: set this to any new word and restart. The owner password is cleared once, the owner email is written to the server log, and the site shows the setup screen again, where a new password is set with the portal key. |
| `ATLAS_OWNER_TEMP_LOGIN` | Simpler recovery: set this to any new word and restart. Once per word, the server log shows the owner email and a new temporary password, which must be changed at first sign-in. Anyone who can read the server log can use it, so remove the log access of people who should not. |
| `PORT` | The port the site runs on (default 8080) |
| `ATLAS_HOST` | The network address to listen on (default all). Local mode uses this computer only. |
| `ATLAS_FORCE_HTTPS` | Set to `1` to redirect plain HTTP to HTTPS |
| `ATLAS_IP_LIMIT` | Failed tries allowed per network address in 15 minutes (default 20) |
| `ATLAS_DATA_KEY` | The portal key, given privately by the administrator |
| `ATLAS_SECRET` | Any long random text; hardens stored session tokens |
| `PGSSL=require` | Only if the database insists on SSL and the address does not say so |

On first start the server creates its tables. The owner account is then created in one of two ways:

- **In the browser (simplest):** open the portal. If there is no administrator yet, it shows a one-time Set Up The Administrator screen. It asks for your name, email, a password (at least 10 characters) and the portal key. Only someone who holds the key can complete it.
- **From the settings:** set the `ATLAS_OWNER_*` and `ATLAS_DATA_KEY` values above before the first start.

Only `DATABASE_URL` is required. All settings go in the `.env` file, or in the hosting settings on Railway, Vercel or Netlify.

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

## What Is Not In This Repository

- **The portal key.** The journey data is stored encrypted in `lib/atlas_enc.mjs`. The key that unlocks it is given privately by the administrator and is kept only in your database. Without it the portal opens the sign-in page but shows no data.
- **Passwords of any kind.** Database and account settings are set on the server, never in the code.

## Deploy On Railway

1. New Project, Deploy From GitHub Repo, choose this repository.
2. In the same project: New, Database, PostgreSQL.
3. Open the app service, Variables, and add `DATABASE_URL` with the value `${{Postgres.DATABASE_URL}}`.
4. Settings, Networking, Generate Domain.
5. Open the domain and complete the Set Up The Administrator screen.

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
| `check.mjs` | The pre-flight check behind `npm run check` |
| `local.mjs`, `Start Atlas.command`, `Start Atlas.bat` | Single-computer mode with a built-in database |
| `deploy/` | Sample Linux service file and nginx configuration |
| `.env.example` | Template for the settings file |
| `api/index.js`, `vercel.json` | The same service on Vercel |
| `netlify/functions/api.mjs`, `netlify.toml` | The same service on Netlify |
| `db/atlas_postgres_setup.sql` | Tables, owner rules and the first administrator, for manual setup |
| `source/` | The page source and build script. Rebuilding needs the data file and the key, which are kept by the administrator. |

## Tables

`atlas_users` (the list), `atlas_passwords` (hashed passwords), `atlas_secret` (the key), `atlas_sessions` (hashed session tokens), `atlas_audit` (who changed what, and sign-ins).
