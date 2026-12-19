# Making a backup file from Neon

This guide shows one way to make a `pg_dump` backup file of a Neon database and check it with this tool. It is written by the tool's maintainers. Neon has not reviewed or endorsed it. Neon's own documentation is the authority on its connection settings.

These sites change their menus. If a step doesn't match what you see, open an issue. Last checked against Neon's documentation: December 2026.

This tool checks a backup file **you** make. It does not test Neon's own branches, history or restore features.

Read [Making a backup safely](../README.md#making-a-backup-safely) in the README first: it covers keeping the password and the file safe.

## 1. Find your connection details

1. Open your project in the Neon Console.
2. Click **Connect** in the Console nav to open the **Connect to your branch** modal.
3. Pick the branch, database and role you want to back up.
4. **Deselect the Connection pooling option.** `pg_dump` should use the direct connection. With pooling on, the host name contains `-pooler`; with it off, it doesn't. Don't use a `-pooler` host for `pg_dump`.
5. Note the host, database name and role name. The port is `5432`.

Copy the parts one at a time. Don't copy the whole connection string with the password filled in.

If you can, create a role for backups that can only read (see [the README](../README.md#2-use-a-read-only-role-not-your-admin-account)) and use that instead of the database owner.

## 2. Make the backup file

Neon requires an encrypted connection. Enter the password at a prompt so it isn't saved anywhere:

```bash
read -rs PGPASSWORD && export PGPASSWORD
export PGSSLMODE=require
```

Then, in a private folder:

```bash
umask 077
pg_dump --format=custom \
  --host=YOUR_HOST --port=5432 \
  --username=YOUR_ROLE --dbname=YOUR_DATABASE \
  --file=backup.dump
unset PGPASSWORD
```

- Replace `YOUR_HOST`, `YOUR_ROLE` and `YOUR_DATABASE` with the values from step 1.
- Your `pg_dump` must be the same major version as your Neon database, or newer. The console shows the PostgreSQL version in your project's settings. New Neon projects default to PostgreSQL 18.
- A Neon compute that is idle may take a few seconds to start when `pg_dump` connects. That is normal.
- `pg_dump` reads every table, which counts toward your compute usage.

## 3. Check the file

**The image's PostgreSQL version must be at least your database's.** New Neon projects default to PostgreSQL 18, so a `restore-check:17` image is too old for them. With the container image you built for that version (see [Install](../README.md#install)), for example PostgreSQL 18:

```bash
docker run --rm --network none -v "$PWD:/work" restore-check:18 backup.dump
```

An image for an older version stops with `target_unavailable` and restores nothing. To build the 18 image, see [Install](../README.md#install).

Or from a clone: `node build/src/cli.js backup.dump`. With Docker running, it starts a throwaway `postgres:<your backup's version>` container by itself; your `pg_restore` must still be at least that version. See [Run it](../README.md#run-it) for more.

## Common results

- **`restore_missing_extension`**: your database uses an extension the tool's PostgreSQL doesn't include. See `restore_missing_extension` in [ERRORS.md](../ERRORS.md).
- **`restore_needs_superuser`** naming an extension such as `dblink` or `postgres_fdw`: the temporary server only creates extensions that PostgreSQL marks as trusted, plus common ones such as `pgcrypto`, `citext`, `pg_trgm` and `postgis` when the image has them. Others need a superuser to restore, so the check stops here. Restoring this file elsewhere would need a superuser too.
- **`restore_missing_role`**: something in the backup names a role that a new server doesn't have, often in a row-level security policy. See `restore_missing_role` in [ERRORS.md](../ERRORS.md).
- **pg_dump can't connect**: check that the host has no `-pooler` in it and that `PGSSLMODE=require` is set.

When you're finished, delete the file: `rm backup.dump`.
