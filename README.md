# SSHClient

An SSH client for Elixir, built on Erlang's `:ssh`, for apps that run
commands on servers they manage.

- **Pinned host keys.** You give each server's public key, and SSHClient refuses
  any other. Set `host_key: :any` to skip the check.
- **Safe quoting.** `SSHClient.Shell` builds commands from argument lists.
- **Streaming, stdin, deadlines and cancellation** for commands, and
  interactive terminals.
- **Testable.** `SSHClient.Fake` replaces the transport in your tests, and
  `SSHClient.TestDaemon` is a real SSH server on localhost.

SSHClient does not pool, cache or reconnect connections.

## Installation

SSHClient isn't on Hex yet. Until it is, use a path or Git dependency:

```elixir
{:ssh_client, path: "../ssh_client"}
```

## Usage

```elixir
{:ok, conn} =
  SSHClient.connect("web-1.example.com",
    user: "deploy",
    # From /etc/ssh/ssh_host_ed25519_key.pub on the server itself
    host_key: "ssh-ed25519 AAAA...",
    key: {:path, "/run/secrets/id_ed25519"}
  )

command = SSHClient.Shell.command(["docker", "ps", "--format", "{{json .}}"])
{:ok, %{status: 0, stdout: out}} = SSHClient.exec(conn, command)

:ok = SSHClient.close(conn)
```

`host_key: :any` accepts whatever key the server presents. Anyone who can
intercept the connection can then pose as the server, so use it only where
that doesn't matter, such as a throwaway VM. Leaving out `host_key` returns
`{:error, :no_host_key}`.

Use `key: {:pem, contents}` if the key isn't in a file. Keys protected by a
passphrase aren't supported, nor are PEM ECDSA keys with explicit curve
parameters (as macOS's `ssh-keygen -m PEM` writes); the default OpenSSH format
always works.

A command that exits with a non-zero status still returns `{:ok, result}`.
One that ends without a status (killed by a signal, for example) returns
`{:error, {:no_exit_status, reason}}`.

## Dead connections

On OTP 29 and later, SSHClient sends SSH keepalives every 15 seconds and closes
the connection after three go unanswered. Change the interval with
`:keepalive`. Earlier OTP versions lack that feature, so SSHClient turns on TCP
keepalive there, and the operating system's timing applies (often two hours).

## Testing your app

Choose the transport from config, and use the fake in tests:

```elixir
SSHClient.Fake.start_link()
SSHClient.Fake.script("web-1.test", ["docker", "ps"], {0, "output"})
```
