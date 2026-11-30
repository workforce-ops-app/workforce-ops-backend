# Rotate secrets

- **When to use:** a secret may have leaked; someone with access to the machine's `.env` leaves the team; the yearly rotation of `CSRF_KEY` and `AUDIT_SIGNING_KEY`; before the backup certificate expires
- **Who can run it:** a teammate with access to the machine running Docker Compose and its `.env`; for the backup key pair, also the private backup key
- **Last tested:** 2026-11-28, both drills below passed in throwaway Compose projects: `scripts/rotation_drill.py` (every secret except the backup key pair, done as these steps say, including the root password's roll back) and `scripts/restore_drill.py --rotate` (the backup key pair, with three restores across the rotation)

## In short

Each secret is replaced by a new one, and the container that reads it is made again with the new value. Afterwards the old CSRF key and old database passwords no longer work at all. The old audit key signs nothing more but stays, under its ID in `AUDIT_PREVIOUS_KEYS`, so entries signed with it can still be checked. The old backup key pair encrypts nothing more, and its private key is kept until the last backup made with it is pruned. When and why each is rotated is the [key lifecycle](../security/security-controls.md#key-lifecycle); which data each protects is the [data classification](../security/data-classification.md).

## Before you start

- **Tools:** Docker Desktop, the backend folder and its `.env`, and Python (to make keys). On Windows, run the commands in Git Bash from the backend folder.
- **Make a new key** with:
  ```
  python -c "import secrets; print(secrets.token_urlsafe(32))"
  ```
  Never reuse a value, never use the same value for `CSRF_KEY` and `AUDIT_SIGNING_KEY` (the API refuses to start), and never paste a key into an issue, a chat, or a commit.
- **Keep a copy of the current `.env`** outside the repository until the steps are verified, so you can roll back. Delete that copy afterwards: it holds the old secrets.
- **Save the evidence first, outside the containers.** Every step below makes a container again (`docker compose up -d ...`), and a container's log goes with it. So before changing anything, run the nightly check once more and keep its output and the API's log in a folder on the host, outside the repository (the folder the nightly check already writes to, see [Keep the nightly check's output](#keep-the-nightly-checks-output)):
  ```sh
  mkdir -p "$HOME/workforce-ops-evidence"
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  docker compose exec -T api python -m app.jobs.verify_audit_log \
    > "$HOME/workforce-ops-evidence/before-rotation-$stamp.log" 2>&1
  docker compose logs --no-color api > "$HOME/workforce-ops-evidence/api-before-rotation-$stamp.log"
  ```
  The first file must end with `0 failed` and hold one "audit chain head" line per chain: those heads are the last trusted state. If it does not say `0 failed`, stop and investigate before rotating.
- **What could go wrong:** an old audit key missing from `AUDIT_PREVIOUS_KEYS` makes every entry it signed fail verification (the drill shows the nightly check then fails with "not available"); a database password changed in MySQL but not in `.env` (or the other way round) stops that service from connecting.

## Keep the nightly check's output

The nightly check (`app/jobs/verify_audit_log.py`) writes each chain's head to its output. Those copies are only useful if they outlive the database and the container, so the cron line sends them to a file on the host:

```sh
cd /path/to/workforce-ops-backend && docker compose exec -T api python -m app.jobs.verify_audit_log \
  >> "$HOME/workforce-ops-evidence/audit-verify.log" 2>&1
```

Keep that file at least as long as the backups (92 days); it is small, so keeping it for good is simpler. Copy it off the machine with the monthly restore drill. A head in it that is further along than the one in the database means the database was put back to an older state ([audit log, outside copy](../architecture/audit-log.md#verification)).

## Steps

### CSRF key

1. Put a new value in `CSRF_KEY` in `.env`.
2. Make the API again with it: `docker compose up -d api`.
3. Pages that were open send the old token once, get a 403, and must be reloaded. Nobody is signed out: the session stays and hands out a new token.

### Audit signing key

1. Save the evidence (Before you start).
2. In `.env`, add the current key to `AUDIT_PREVIOUS_KEYS` under its current ID, as JSON, keeping any keys already there, for example:
   ```
   AUDIT_PREVIOUS_KEYS={"prod-1": "the current key"}
   ```
   Docker Compose passes this setting to the API (`docker-compose.yml`); empty means no previous keys.
3. Put a new value in `AUDIT_SIGNING_KEY`, and a new ID that was never used before in `AUDIT_KEY_ID` (for example `prod-2`).
4. Make the API again with them: `docker compose up -d api`.
5. If the old key may have leaked: the last trusted heads are the ones in the saved file from before the leak (or the newest line in `audit-verify.log` from before it). Note them in the rotation issue. Entries after them are suspect until checked.

Never remove a key from `AUDIT_PREVIOUS_KEYS`: the audit log is kept forever, and verification needs every key that signed it.

### Database passwords

Sign in to MySQL as root and type the root password at the prompt. Never put it on the command line (`-p"..."` or `-p"$MYSQL_ROOT_PASSWORD"`): any process on the machine or in the container can read a command line.

```sh
docker compose exec db mysql -uroot -p
```

**Application, migrations, or backup user** (`workforce_app`, `workforce_migrations`, `workforce_backup`):

1. Set the new password (one user at a time):
   ```
   ALTER USER 'workforce_app'@'%' IDENTIFIED BY 'the new password';
   ```
2. Put the same value in `.env`: `MYSQL_APP_PASSWORD` (the application user), `MYSQL_MIGRATIONS_PASSWORD` (migrations), or `MYSQL_BACKUP_PASSWORD` (backup). Changing `.env` alone does nothing to MySQL: it reads those values only on its very first start.
3. Make what uses it again: `docker compose up -d api` (application), nothing for migrations (the `migrate` tool reads it each time it runs), or `docker compose --profile backup up -d backup` (backup).

**Root:**

1. Set the new password for both of root's accounts:
   ```
   ALTER USER 'root'@'%' IDENTIFIED BY 'the new password';
   ALTER USER 'root'@'localhost' IDENTIFIED BY 'the new password';
   ```
2. Put the same value in `MYSQL_ROOT_PASSWORD` in `.env`.
3. Make the database container again, so its own settings hold the new password and not the old one: `docker compose up -d db`. Its data stays (it is on the `db-data` volume), and MySQL does not run its first-start setup again. The database is away for a few seconds and the API reconnects by itself, so pick a quiet moment.

### Backup key pair

1. Make a new pair on your own computer, as in [backup and restore, setup step 1](backup-and-restore.md#set-up-backups-once-per-machine), and keep the new private key in two places, one per teammate. Name the two private keys apart (for example `backup-key-2026.pem` and `backup-key-2027.pem`): a restore across the rotation needs both in one folder.
2. Replace `backup-cert.pem` in `BACKUP_CERT_DIR` with the new certificate, and make the backup service again: `docker compose --profile backup up -d backup`.
3. Make a full backup at once (`docker compose --profile backup run --rm backup full`), so the newest backup is under the new key.
4. Keep the old private key until every backup encrypted to it has been pruned (92 days after this rotation), then destroy both copies. Until then, a restore uses a folder holding both keys ([restore, step 4](backup-and-restore.md#restore)): each file is read with the key that opens it.

## Verify

- **CSRF key:** sign in on the frontend and make a change (for example, edit a shift): it works. The API started (`docker compose logs api`).
- **Audit signing key:** `docker compose exec -T api python -m app.jobs.verify_audit_log` prints `0 failed`: old entries check with the old key, new ones with the new key. Then make a change that is audited and check again. Compare its chain heads with the saved file: each is at the same place or further along.
- **Application, migrations, backup user:** the API answers `GET /api/health` and a change saves; `docker compose run --rm migrate` connects (migrations user); the next backup run succeeds (`docker compose logs backup`).
- **Root:** `docker compose up -d db` said the container was recreated; `docker compose exec db mysql -uroot -p` accepts the new password and refuses the old one; the API still saves a change.
- **Backup key pair:** restore the new full backup into a throwaway database with the new private key ([restore](backup-and-restore.md#restore)). `scripts/restore_drill.py --rotate` does this across a rotation on throwaway containers.

## Roll back

- **CSRF or audit key:** put the saved `.env` back and make the API again (`docker compose up -d api`). For the audit key, entries already signed with the new key need it: keep the new key in `AUDIT_PREVIOUS_KEYS` under its ID when rolling back, never drop it.
- **Application, migrations, backup user:** `ALTER USER` back to the old value (from the saved `.env`), or forward to the value in `.env`, so the two agree again; then make the service again.
- **Root:** sign in with whichever password works now, `ALTER USER` both of root's accounts back to the old value, put the old value back in `MYSQL_ROOT_PASSWORD`, and `docker compose up -d db`. Check that the old password signs in again. The rotation drill does exactly this.
- **Backup key pair:** put the old certificate back in `BACKUP_CERT_DIR` and make the backup service again; backups made with the new certificate need the new private key, so keep it.

## Record

Open an issue (type `security`, not a public one if the reason is a leak still being investigated, as the [security policy](https://github.com/workforce-ops-app/.github/blob/main/SECURITY.md) says) with: which secret, the date, the reason, the old and new key IDs for the audit key, who ran it, and the verify results. Never put a key or password in it. For a leak, add the last trusted audit chain heads (from the saved file) and what was checked after them. Keep the saved evidence files with `audit-verify.log`.

## The drills

Both run in throwaway containers and remove everything afterwards. Run one at a time: each starts MySQL.

```sh
uv run python scripts/rotation_drill.py          # CSRF, audit key, all database passwords
uv run python scripts/restore_drill.py --rotate  # the backup key pair
```

`rotation_drill.py` also shows the failure this runbook guards against: the audit key rotated without the old key in `AUDIT_PREVIOUS_KEYS` makes the nightly check fail.
