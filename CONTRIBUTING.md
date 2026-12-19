# Contributing

Thank you for your interest in the restore check.

## Issues and questions: welcome

Please open an issue for:

- a bug (include the tool's version, the error code and its detail line, your operating system, and whether you used the `docker` or `local` target);
- a question about using the tool or reading a report;
- a backup that you think should restore but does not.

**Never attach a backup file, a report with real table names you consider private, a password or a connection string to an issue.** Issues are public. The error detail line never contains row values, so it is safe to paste. If you need to show a problem, make a small example database with made-up data.

## Code contributions: not accepted before 30 June 2027

Until **30 June 2027**, this project does not accept outside code: pull requests from outside the maintainers will be closed without review. This keeps the code's provenance and licensing simple while the project starts. Suggestions in issues are still welcome, and the maintainers may implement them.

This policy will be reviewed before that date.

## Response times

This project is maintained by a very small team. A reply may take up to a week. There is no guaranteed response and no support of any kind (see the [Licence](README.md#licence)).

## Running the tests

From the repository root:

```bash
npm ci
npm test
```

The live tests need Docker (with the `postgres:17` image) or the PostgreSQL server package, or both; a target that is not available is skipped. When the tests run as root, the local target runs PostgreSQL as the `postgres` account, which must be able to enter the temp directory (`TMPDIR`).

## Conduct

Be respectful and assume good faith. Issues that are abusive, off-topic or spam may be locked or removed.
