# Rotate secrets

- **When to use:** a secret may have leaked; someone with access to the machine's `.env` leaves the team; the yearly rotation of `CSRF_KEY` and `AUDIT_SIGNING_KEY`; before the backup certificate expires
- **Who can run it:** a teammate with access to the machine running Docker Compose and its `.env`; for the backup key pair, also the private backup key
- **Last tested:** not yet run end to end on a Compose stack. The audit key steps rest on `tests/unit/test_audit_verify.py::test_entries_signed_with_an_older_key_still_check_out` and the CSRF steps on `tests/unit/test_main.py`; run the steps once in a throwaway Compose project before relying on them, then fill in this date

## In short

Each secret is replaced by a new one and the API is restarted to read it. Afterwards the old CSRF key and old database passwords no longer work at all. The old audit key signs nothing more but stays, under its ID in `AUDIT_PREVIOUS_KEYS`, so entries signed with it can still be checked. The old backup key pair encrypts nothing more, and its private key is kept until the last backup made with it is pruned. When and why each is rotated is the [key lifecycle](../security/security-controls.md#key-lifecycle); which data each protects is the [data classification](../security/data-classification.md).

## Before you start

- **Tools:** Docker Desktop, the backend folder and its `.env`, and Python (to make keys). On Windows, run the commands in Git Bash or PowerShell from the backend folder.
- **Make a new key** with:
  ```
  python -c "import secrets; print(secrets.token_urlsafe(32))"
  ```
  Never reuse a value, never use the same value for `CSRF_KEY` and `AUDIT_SIGNING_KEY` (the API refuses to start), and never paste a key into an issue, a chat, or a commit.
- **Keep a copy of the current `.env`** outside the repository until the steps are verified, so you can roll back. Delete that copy afterwards: it holds the old secrets.
- **What could go wrong:** removing an old audit key from `AUDIT_PREVIOUS_KEYS` makes every entry it signed fail verification; a database password changed in MySQL but not in `.env` (or the other way round) stops that service from connecting.

## Steps

### CSRF key

1. Put a new value in `CSRF_KEY` in `.env`.
2. Restart the API: `docker compose up -d api`.
3. Pages that were open send the old token once, get a 403, and must be reloaded. Nobody is signed out.

### Audit signing key

1. In `.env`, add the current key to `AUDIT_PREVIOUS_KEYS` under its current ID, keeping any keys already there, for example:
   ```
   AUDIT_PREVIOUS_KEYS={"prod-1": "the current key"}
   ```
2. Put a new value in `AUDIT_SIGNING_KEY`, and a new ID that was never used before in `AUDIT_KEY_ID` (for example `prod-2`).
3. Restart the API: `docker compose up -d api`.
4. If the old key may have leaked: find the last chain head copy in the application log from before the leak (the nightly check writes one "audit chain head" line per chain), and note it in the rotation issue. Entries after it are suspect until checked.

Never remove a key from `AUDIT_PREVIOUS_KEYS`: the audit log is kept forever, and verification needs every key that signed it.

### Database passwords

For the application user (`workforce_app`), the migrations user (`workforce_migrations`), or the backup user (`workforce_backup`):

1. Sign in to MySQL as root, giving the root password through the environment rather than on the command line:
   ```
   docker compose exec db sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD"'
   ```
2. Set the new password (one user at a time):
   ```
   ALTER USER 'workforce_app'@'%' IDENTIFIED BY 'the new password';
   ```
3. Put the same value in `.env`: `MYSQL_APP_PASSWORD` (the application user), `MYSQL_MIGRATIONS_PASSWORD` (migrations), or `MYSQL_BACKUP_PASSWORD` (backup). Changing `.env` alone does nothing: MySQL reads those values only on its very first start.
4. Restart what uses it: `docker compose up -d api` (application), nothing for migrations (the `migrate` tool reads it when it runs), or `docker compose --profile backup up -d backup` (backup).

For root: `ALTER USER 'root'@'%' IDENTIFIED BY '...'` (and `'root'@'localhost'`), then update `MYSQL_ROOT_PASSWORD` in `.env`.

### Backup key pair

1. Make a new pair on your own computer, as in [backup and restore, setup step 1](backup-and-restore.md#set-up-backups-once-per-machine), and keep the new private key in two places, one per teammate.
2. Replace `backup-cert.pem` in `BACKUP_CERT_DIR` with the new certificate, and restart the backup service: `docker compose --profile backup up -d backup`.
3. Make a full backup at once (`docker compose --profile backup run --rm backup full`), so the newest backup is under the new key.
4. Keep the old private key until every backup encrypted to it has been pruned (92 days after this rotation), then destroy both copies. A restore to a moment before the rotation needs the old key.

## Verify

- **CSRF key:** sign in on the frontend and make a change (for example, edit a shift): it works. The API's start-up did not fail (`docker compose logs api`).
- **Audit signing key:** `docker compose exec -T api python -m app.jobs.verify_audit_log` prints `0 failed`: old entries check with the old key, new ones with the new key. Then make a change that is audited and check again.
- **Database passwords:** the API answers `GET /api/health`; `docker compose run --rm migrate` connects (migrations user); the next backup run succeeds (`docker compose logs backup`).
- **Backup key pair:** restore the new full backup into a throwaway database with the new private key ([restore](backup-and-restore.md#restore)).

## Roll back

- **CSRF or audit key:** put the saved `.env` back and restart the API. For the audit key, entries already signed with the new key need it: keep the new key in `AUDIT_PREVIOUS_KEYS` under its ID when rolling back, never drop it.
- **Database password:** `ALTER USER` back to the old value (from the saved `.env`), or forward to the value in `.env`, so the two agree again; then restart the service.
- **Backup key pair:** put the old certificate back in `BACKUP_CERT_DIR` and restart the backup service; backups made with the new certificate need the new private key, so keep it.

## Record

Open an issue (type `security`, not a public one if the reason is a leak still being investigated, as the [security policy](https://github.com/workforce-ops-app/.github/blob/main/SECURITY.md) says) with: which secret, the date, the reason, the old and new key IDs for the audit key, who ran it, and the verify results. Never put a key or password in it. For a leak, add the last trusted audit chain head and what was checked after it.
