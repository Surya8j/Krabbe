# Reinstalling Krabbe (CVE Threat Hunter) on a new computer / OS

This is a plain-language, step-by-step guide to get this tool running again after
you've moved to a new operating system. Follow the steps in order — don't skip the
database restore step, or you'll get a working app with **no data in it** (no assets,
no vulnerability history, no user accounts).

You don't need to be a developer to follow this. Where a command looks scary, there's
a plain-English explanation right above it.

---

## What you're restoring

Two things, and both matter:

1. **The `cve` folder** — all the program's code and settings. This is what's inside
   the zip file.
2. **The database backup** — every asset you've added, every vulnerability match,
   every user account, the audit history, all of it. This is the file
   `backup/db_backup.dump` *inside* the zip. Without restoring this file, the app
   will start up completely empty, as if you were using it for the first time.

---

## Step 0 — Before you start

Check that the zip file you're working from actually contains a `backup/db_backup.dump`
file of a reasonable size (a few MB, not 0 bytes). If it's missing or empty, stop and
get a fresh backup instead of continuing — this guide can't recover data that wasn't
backed up.

---

## Step 1 — Install Docker on the new computer

This tool runs entirely inside Docker containers (think of them as self-contained
mini-computers that hold the app and its database, isolated from the rest of your
system). You don't need to install Python, PostgreSQL, or anything else by hand — just
Docker.

- **Windows or Mac:** install "Docker Desktop" from docker.com, open it once so it's
  running in the background.
- **Linux:** install "Docker Engine" plus the "Docker Compose" plugin using your
  distro's normal package manager (e.g. on Ubuntu: follow Docker's official install
  guide for Ubuntu — search "install docker engine ubuntu").

To check it worked, open a terminal and run:

```sh
docker --version
docker compose version
```

Both should print a version number, not an error.

---

## Step 2 — Unzip the backup and place the folder

Unzip the backup file wherever you'd like the tool to live going forward — for
example your home folder or a `Documents` folder. After unzipping you should have a
folder called `cve` containing files like `docker-compose.yml`, a `backend` folder,
a `frontend` folder, and a `backup` folder.

Open a terminal and move into that folder:

```sh
cd path/to/cve
```

(Replace `path/to/cve` with wherever you actually unzipped it.)

---

## Step 3 — Check the `.env` file survived the move

This folder includes a file named `.env` (it won't show up in a normal file browser
unless you enable "show hidden files" — that's normal, it's meant to be a bit
out-of-the-way since it holds sensitive settings). Confirm it's there:

```sh
ls -la .env
```

If you see it listed, you're good — **don't edit it, and don't delete/regenerate
anything in it.** It contains the database password and a secret key that the app
uses to encrypt saved API keys (NVD, GitHub, Groq, Slack). If this file is lost or
changed, those saved API keys become permanently unreadable and you'd need to
re-enter them by hand in the admin settings page — everything else would still work
fine, so it's not catastrophic, just an inconvenience worth avoiding.

---

## Step 4 — Start just the database, and wait for it to be ready

We start the database on its own first, before the rest of the app, so we can load
your old data into it before anything tries to use it.

```sh
docker compose up -d db
```

Give it about 10-15 seconds, then check it's healthy:

```sh
docker compose ps
```

Look for the `db` row and wait until its status says `healthy` (it may briefly say
`starting`). If it's not healthy after a minute, run `docker compose logs db` and
look for an obvious error near the bottom.

---

## Step 5 — Restore your data into the fresh database

This is the important part. It copies your backup file into the database container
and loads it in.

```sh
docker cp backup/db_backup.dump cve_db:/tmp/restore.dump
docker exec cve_db pg_restore -U cveadmin -d cve_threat_hunter --clean --if-exists -1 /tmp/restore.dump
docker exec cve_db rm /tmp/restore.dump
```

What each line does, in plain terms:
1. Copies the backup file from your folder into the database container.
2. Loads it into the (currently empty) database — `--clean --if-exists` just means
   "if there's anything already there, clear it first" (safe here, since it's a
   fresh database with nothing in it yet). `-1` means "do this as one all-or-nothing
   step" — if anything goes wrong partway through, nothing is left half-loaded.
3. Deletes the temporary copy of the backup file from inside the container (your
   original `backup/db_backup.dump` file on your computer is untouched).

If this prints some lines starting with `pg_restore:` mentioning things like
"already exists" — that's fine, it's just the "clear it first" step talking to
itself on a truly empty database. If you see the word `error` (not just "warning"),
stop and get help before continuing.

---

## Step 6 — Start the rest of the app

```sh
docker compose up -d backend worker
```

This starts:
- **backend** — the web server. It also automatically double-checks the database is
  set up correctly before it starts serving pages (this is expected and normal).
- **worker** — the background process that automatically fetches new vulnerability
  data every day and runs scheduled scans, so you don't have to click anything
  manually.

Give it 20-30 seconds, then check everything is healthy:

```sh
docker compose ps
```

You want to see `backend`, `worker`, and `db` all showing `healthy`.

---

## Step 7 — Open it and log in

By default, the app is reachable at:

- `http://localhost` (if the `nginx` service is running — this is the "front door"
  used in day-to-day setups)
- or directly at `http://localhost:8000`

Open that in a browser. Log in with **the same username and password you used
before** — your account, and everyone else's, came along with the database restore
in Step 5. You do not need to create a new account.

If for some reason you've forgotten every password and need to make a fresh admin
account, you can do that from the terminal:

```sh
docker exec -it cve_backend python -m app.cli create-admin
```

It'll ask you for a username and password interactively.

---

## Step 8 — Quick sanity check

Once you're logged in:
- Open the **Dashboard** — you should see your existing asset count and vulnerability
  numbers, not zeroes.
- Open **Assets** or **Vulnerabilities** — your existing entries should be there.
- Open **Admin → Jobs** (if you're an admin) — you should see the history of past
  scans, going back to before the move.

If all of that looks like your old data, the restore worked and you're done.

---

## Notes for later

- **The daily automatic scans** (fetching new vulnerability data, running scans) will
  resume on their usual schedule — nothing extra to do. If it's been a while since a
  scan ran, you can always click **Scan Now** in the toolbar to catch up immediately
  rather than waiting for the next scheduled time.
- **If you ever want to make a fresh backup again later** (recommended periodically,
  not just before a big move like this one):
  ```sh
  docker exec cve_db pg_dump -U cveadmin -Fc -d cve_threat_hunter -f /tmp/db_backup.dump
  docker cp cve_db:/tmp/db_backup.dump ./backup/db_backup.dump
  docker exec cve_db rm /tmp/db_backup.dump
  ```
  Then keep the whole `cve` folder (which includes that `backup` folder and your
  `.env` file) backed up somewhere safe, same as you did this time.
- **This setup is meant for internal/local use, not for exposing directly to the
  internet** — the built-in reverse proxy (`nginx`) doesn't have HTTPS configured out
  of the box. If you ever want it reachable from outside your own machine/network,
  that needs additional setup (a proper HTTPS certificate) that's outside the scope
  of this guide.
