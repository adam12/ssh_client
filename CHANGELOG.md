# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and versions follow [calendar versioning](https://calver.org/) as `YYYY.M.MICRO`.

## 2026.12.0 (2026-12-19)

First release.

- Connects with a private key from a file or a string, and checks the
  server's host key against the pinned one, or skips the check with
  `host_key: :any`.
- Runs commands with streamed output, stdin (a binary or a stream),
  deadlines and cancellation, and opens interactive terminals.
- `SSHClient.Shell` builds commands from argument lists.
- `SSHClient.Fake` and `SSHClient.TestDaemon` for tests.
