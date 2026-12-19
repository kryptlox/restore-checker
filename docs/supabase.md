# Making a backup file from Supabase

This guide shows one way to make a `pg_dump` backup file of a Supabase database and check it with this tool. It is written by the tool's maintainers. Supabase has not reviewed or endorsed it. Supabase's own documentation is the authority on its connection settings.

These sites change their menus. If a step doesn't match what you see, open an issue. Last checked against Supabase's documentation: December 2026.

This tool checks a backup file **you** make. It does not test or download Supabase's own built-in backups.

Read [Making a backup safely](../README.md#making-a-backup-safely) in the README first: it covers keeping the password and the file safe.

## 1. Find your connection details

1. Open your project in the Supabase dashboard.
2. Select **Connect** at the top of the page.
3. Choose the connection type:
   - **Direct connection** (port `5432`, host `db.<project-ref>.supabase.co`) works if your computer has IPv6, or IPv4 if your project has Supabase's IPv4 add-on. Many home and office networks have no IPv6.
   - **Session pooler** (port `5432`, host ending in `pooler.supabase.com`) works over IPv4. Use this if the direct connection doesn't connect.
   - **Do not use the transaction pooler** (port `6543`). `pg_dump` needs a session that stays the same for the whole run, and the transaction pooler doesn't give it one.
4. Note the host, port, database name (usually `postgres`) and user name. With the session pooler, the user name looks like `postgres.<project-ref>`.

Copy the parts one at a time. Don't copy the whole connection string with the password filled in.

## 2. Make the backup file

Enter the password at a prompt so it isn't saved anywhere:

```bash
read -rs PGPASSWORD && export PGPASSWORD
export PGSSLMODE=require
```

Then, in a private folder:

```bash
umask 077
pg_dump --format=custom \
  --host=YOUR_HOST --port=5432 \
  --username=YOUR_USER --dbname=postgres \
  --schema=public \
  --file=backup.dump
unset PGPASSWORD
```

- Replace `YOUR_HOST` and `YOUR_USER` with the values from step 1.
- `--schema=public` backs up only your own tables. A Supabase database also has schemas that Supabase manages (such as `auth`, `storage` and `realtime`). They depend on roles and extensions that exist only on Supabase, so they would not restore into a plain PostgreSQL server. If your tables are in other schemas too, add one `--schema=NAME` for each.
- This backs up the tables in your database only. Files you keep in Supabase Storage are not in it.
- Your `pg_dump` must be the same major version as your Supabase database, or newer. The dashboard shows the database version in your project's settings.

## 3. Check the file

**The image's PostgreSQL version must be at least your database's.** The dashboard shows your database's version in the project's settings. With the container image you built for that version (see [Install](../README.md#install)), for example PostgreSQL 18:

```bash
docker run --rm --network none -v "$PWD:/work" restore-check:18 backup.dump
```

An image for an older version stops with `target_unavailable` and restores nothing. To build the 18 image, see [Install](../README.md#install).

Or from a clone: `node build/src/cli.js backup.dump`. With Docker running, it starts a throwaway `postgres:<your backup's version>` container by itself; your `pg_restore` must still be at least that version. See [Run it](../README.md#run-it) for more.

## Common results

- **"Created placeholder roles: anon, authenticated, service_role"**: this is not an error. Your row-level security policies name Supabase's built-in roles (with `TO`), which a plain PostgreSQL server doesn't have. The tool creates empty roles with those names on the temporary server only (they cannot log in and have no privileges) so the policies restore, and lists them in the report under `placeholderRoles`. If you restore this file to a server of your own, create those roles there first.
- **`restore_missing_extension`**: a table in your schema uses an extension the tool's PostgreSQL doesn't include. See `restore_missing_extension` in [ERRORS.md](../ERRORS.md).
- **`restore_needs_superuser`** naming an extension such as `dblink` or `postgres_fdw`: the temporary server only creates extensions that PostgreSQL marks as trusted, plus common ones such as `pgcrypto`, `citext`, `pg_trgm` and `postgis` when the image has them. Others need a superuser to restore, so the check stops here. Restoring this file elsewhere would need a superuser too.
- **pg_dump can't connect**: if you used the direct connection, try the session pooler. Check that `PGSSLMODE=require` is set.

When you're finished, delete the file: `rm backup.dump`.
