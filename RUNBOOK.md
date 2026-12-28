# VALID operations runbook

How the pipeline runs on this server and how the analyst reaches the
dashboard. Install path is `/home/aggie/projects/VALID`, running as user `aggie`.

Two systemd units do the work:

- `valid-run.service` + `valid-run.timer`: run the whole pipeline five times a
  day (08:00, 10:00, 12:00, 14:00, 16:00 local), so new items surface within
  about two hours during the day (`valid run`: collect, enrich, score, follow,
  claims, triage, cluster, EEI, report, and the email alert if enabled). Each
  run uses `--days 1`, so every report is a rolling 24h view, not a two-hour
  slice.
- `valid-dashboard.service`: serve the read-only analyst dashboard, bound to
  localhost.

The unit files, the credential wrapper, and a non-secret config example are in
`deploy/`.

## What it costs

Spend tracks new articles and CVEs, not the number of runs: a run with little
new content is nearly free (extraction re-pays only on changed content, EEI
skips an unchanged brief, scoring is score-once). A 2026-12-28 estimate, from
only two atypical production days (a cutover backlog and a holiday), put a full
day across the five runs at roughly $0.20 to $0.60 on a normal day and $1 to $3
on a heavy news day; a normal week of usage data would firm this up. The
budget guard in
`config/llm.yaml` caps spend at $100 per cycle (resets about the 23rd) and
degrades gracefully near the cap (pauses bulk model work, status `budget`)
rather than failing the run. The first scheduled run after the research-blog
sources (watchTowr, the Mastodon accounts) went live carries a one-time ~$1 of
backlog.

## One-time setup

### 1. Virtual environment (with the web extra for the dashboard)

```bash
cd /home/aggie/projects/VALID
python3 -m venv .venv
.venv/bin/pip install -e ".[web]"
```

### 2. Encrypt the secrets as systemd credentials

Secrets are never stored in plaintext on disk. `systemd-creds encrypt` binds
each to this host; systemd decrypts them into a tmpfs only while the service
runs. Create them from stdin so the value never lands in shell history (paste
the value, then Ctrl-D; a trailing newline is stripped on load):

```bash
sudo mkdir -p /etc/valid/creds && sudo chmod 700 /etc/valid/creds

sudo systemd-creds encrypt --name=anthropic_key - /etc/valid/creds/anthropic_key.cred
# (paste the Anthropic key, then press Ctrl-D)

# Optional, only if you use them:
sudo systemd-creds encrypt --name=nvd_key - /etc/valid/creds/nvd_key.cred
sudo systemd-creds encrypt --name=smtp_password - /etc/valid/creds/smtp_password.cred
```

If you create `nvd_key` or `smtp_password`, uncomment their
`LoadCredentialEncrypted=` lines in `deploy/valid-run.service` before installing
it. `anthropic_key` is required; without it the model stages skip and each
brief loses claims, triage, and the EEI briefings.

Note: these credentials are bound to this machine. They cannot be copied to
another host; re-encrypt there if you ever move the install.

### 3. Install the unit files

```bash
cd /home/aggie/projects/VALID
chmod +x deploy/valid-run deploy/valid-notify-failure
sudo cp deploy/valid-run.service deploy/valid-run.timer deploy/valid-dashboard.service \
  deploy/valid-notify-failure@.service deploy/valid-ondemand.path /etc/systemd/system/
sudo systemctl daemon-reload
```

### 4. Seed the database state, once

The pipeline reuses the existing `data/valid.db` (scores, analyst overrides, the
alert baseline, and history are all already in it). Do not delete it to "start
fresh": that re-bills claims and EEI for the whole corpus and loses the
overrides and baseline. Just confirm it is readable by `aggie` and run once by
hand (step 5) to apply any pending schema migration and switch the file to WAL.

### 4b. Back up the database first

The first run below is the biggest change the database has had: it applies the
schema migration, converts the file to WAL, ingests the new sources (watchTowr,
the Mastodon accounts, about 10k MSRC rows), and spends the ~$1 backlog of paid
calls. Take a backup first (see Backups for why a plain `cp` is wrong):

```bash
mkdir -p /home/aggie/backups
.venv/bin/python -c "import sqlite3; s=sqlite3.connect('data/valid.db'); d=sqlite3.connect('/home/aggie/backups/valid-pre-cutover.db'); s.backup(d); d.close(); s.close()"
```

### 5. Start the timer and the dashboard

```bash
# One manual run first (applies migrations, confirms credentials decrypt):
sudo systemctl start valid-run.service
systemctl status valid-run.service
journalctl -u valid-run.service -n 40 --no-pager
# In that output, the claims and EEI stages should NOT print
# "no API credential set": if they do, the anthropic_key credential did not
# decrypt (re-check step 2 and the LoadCredentialEncrypted line).

# Then enable the run timer (five times a day), the on-demand path watcher, and
# the dashboard:
sudo systemctl enable --now valid-run.timer
sudo systemctl enable --now valid-ondemand.path
sudo systemctl enable --now valid-dashboard.service

systemctl list-timers valid-run.timer
systemctl status valid-ondemand.path valid-dashboard.service
```

Confirm the next fire time and, if the host is on UTC, set its zone first:

```bash
systemd-analyze calendar '*-*-* 08,10,12,14,16:00:00' --iterations=6
sudo timedatectl set-timezone America/New_York   # example
```

## Reaching the dashboard

The dashboard has no authentication and listens on localhost only. Reach it from
your workstation over an SSH tunnel, then open the local URL:

```bash
ssh -L 8000:127.0.0.1:8000 aggie@<this-server>
# then browse to http://127.0.0.1:8000
```

Keep this host dedicated: any local user who can reach port 8000 can POST
overrides, and (see below) start a run.

## On-demand runs from the dashboard

The Today tab has a "Run scan now" button for when something comes up between the
scheduled runs. The dashboard is read-only and unprivileged, so it does not start
the service itself: the button writes a small request file
(`data/ondemand.request`) and the `valid-ondemand.path` unit watches that file and
starts the same `valid-run.service` the timer uses. Because it is the same
service, systemd serializes it: a request made while a run is in progress is
ignored (systemd coalesces it), not queued, so if the active run has already
finished collecting it will not pick up whatever prompted the click. The button
refuses while a run is active and says to run again once it ends. The Today panel
shows "Scan requested" until the run appears, then the live stage progress; if
nothing picks the request up within a minute it shows "Scan did not start".

Leave `data/ondemand.request` alone: the path unit fires on any change to it,
including touch and deletion, so removing or touching that file starts a run.

On-demand runs are recorded with trigger `ondemand` (scheduled runs are `timer`),
so the Today panel and history distinguish them. The per-run caps and the $100
cycle budget guard still apply. Note: once `valid-ondemand.path` is enabled, any
process running as `aggie` that can write that file can start a run, so keeping
the host dedicated matters here too.

## Day to day

- **Logs:** `journalctl -u valid-run.service` (add `-f` to follow, `-n 50` for
  the last lines). The dashboard: `journalctl -u valid-dashboard.service`.
- **See the last and next run:** `systemctl list-timers valid-run.timer`.
- **A failed run** (for example one source timed out) marks the unit failed and
  exits nonzero. `OnFailure=valid-notify-failure@.service` then records the
  failure to `/home/aggie/valid-failures.log`, raises an error-priority journal
  entry (`journalctl -t valid-notify -p err`), and broadcasts to any logged-in
  terminals via `wall`. Email alerts are off, so this local notice is the only
  signal; also check `systemctl --failed` and the journal.
- **Run by hand** (after longer downtime, widen the window):
  `sudo systemctl start valid-run.service` runs the default 24 hours; for a
  larger catch-up, run it directly:
  `.venv/bin/valid --db data/valid.db --config-dir config run --days 3`.
- **Reports** are written under `reports/` (git-ignored); the dashboard reads the
  database directly, so it reflects each run without a report copy.

## Enabling email alerts (off by default)

1. Encrypt `smtp_password` (step 2) and uncomment its `LoadCredentialEncrypted=`
   line in `valid-run.service`; `sudo systemctl daemon-reload`.
2. Put the non-secret settings in `/etc/valid/valid.conf`
   (copy `deploy/valid.conf.example`).
3. Baseline first so the whole current Act now backlog is marked as already
   alerted (sends nothing), then turn alerts on:
   ```bash
   .venv/bin/valid --db data/valid.db --config-dir config alert --baseline
   # set `enabled: true` in config/alerts.yaml
   ```
   After that, each run emails a digest only for CVEs newly at Act now.

## Backups

Back up `data/valid.db` with a SQLite online backup, never a plain `cp`: in WAL
mode committed rows can sit in the `-wal` sidecar, so copying only the main file
gives a stale database. The `sqlite3` CLI is not installed by default on Ubuntu,
so use the venv's Python, which performs a proper online backup:

```bash
mkdir -p /home/aggie/backups
.venv/bin/python - <<'PY'
import sqlite3, datetime
src = sqlite3.connect('/home/aggie/projects/VALID/data/valid.db')
dst = sqlite3.connect(f"/home/aggie/backups/valid-{datetime.date.today()}.db")
src.backup(dst); dst.close(); src.close()
PY
```

(If you prefer the CLI, `sudo apt install sqlite3` then
`sqlite3 data/valid.db ".backup '/home/aggie/backups/valid-$(date +%F).db'"`.)

## Upgrading the code

Order matters: the dashboard disables its write actions while its code is newer
than the database schema, until a run migrates it.

```bash
cd /home/aggie/projects/VALID
git pull
.venv/bin/pip install -e ".[web]"
sudo systemctl start valid-run.service      # applies migrations
sudo systemctl restart valid-dashboard.service
```

A `git pull` does not install unit files. When anything under `deploy/` changed
(the timer schedule, a new unit like `valid-ondemand.path`), recopy it and reload
before the above, and enable any new unit:

```bash
sudo cp deploy/valid-run.timer deploy/valid-ondemand.path /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valid-ondemand.path   # only if newly added
```
