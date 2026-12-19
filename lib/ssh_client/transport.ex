defmodule SSHClient.Transport do
  @moduledoc """
  The behaviour shared by `SSHClient` (real SSH) and `SSHClient.Fake` (for tests).

  A connection is a pid so callers can monitor it. `c:exec/3` runs in the
  calling process, so several processes can run commands over one
  connection at once.
  """

  @type result :: %{status: non_neg_integer(), stdout: binary(), stderr: binary()}

  @doc """
  Opens a connection to `host`.

  Options:
    * `:user` (required) - the user to log in as
    * `:host_key` (required) - the server's OpenSSH public key line, such as
      `"ssh-ed25519 AAAA..."`, or `:any` to accept whatever key the server
      presents. A missing or unreadable key returns `{:error, :no_host_key}`.
    * `:key` (required) - the client's private key, `{:path, path}` or
      `{:pem, contents}`, in OpenSSH or PEM format
    * `:port` - default 22
    * `:connect_timeout` - milliseconds (default 10_000)
    * `:keepalive` - milliseconds without traffic before checking that the
      server is still there (default 15_000), or `:infinity` to never check.
      Before OTP 29 any interval just turns on TCP keepalive; tune it with
      `:socket_options`.
    * `:socket_options` - TCP socket options, as for `:gen_tcp.connect/3`,
      such as `[{:raw, 6, 4, <<60::native-32>>}]` (`TCP_KEEPIDLE` on Linux).
      Allowed: `:raw`, `:keepalive`, `:nodelay`, `:ip`, `:ifaddr`, `:sndbuf`,
      `:recbuf`, `:tos`, `:tclass`, `:priority`, `:bind_to_device`, `:linger`,
      `:inet` and `:inet6`.

  Raises `ArgumentError` for an unknown option.
  """
  @callback connect(host :: String.t(), keyword()) :: {:ok, pid()} | {:error, term()}

  @doc """
  Runs an already-quoted command (see `SSHClient.Shell`) and waits for it to finish.

  Returns `{:error, :closed}` if the connection is lost meanwhile, and
  `{:error, {:channel_failed, reason}}` if no channel could be opened (the
  connection is dead or unresponsive). Nothing ran in that case, so it is safe
  to retry on a new connection.

  After a timeout or cancel, the server's last `{:ssh_cm, conn, _}` messages
  can still reach the calling process. A long-lived caller, such as a
  GenServer, should ignore them.

  Options:
    * `:timeout` - milliseconds to wait for the command to finish (default
      15_000), or `:infinity` for commands that follow output
    * `:idle_timeout` - milliseconds without any output before giving up
      (default `:infinity`). Use it with `timeout: :infinity` for long
      commands that print progress. Either limit returns `{:error, :timeout}`.
    * `:cancel` - a reference: the command is stopped (its channel closed) and
      `{:error, :cancelled}` returned when the calling process receives
      `{:cancel, ref}`, or `{:DOWN, ref, ...}` if `ref` is a monitor
    * `:on_output` - called with `{:stdout | :stderr, binary}` as output arrives
    * `:pty` - `true` to run the command on a pseudo-terminal, so it is hung
      up when the channel closes (cancel). Merges stderr into stdout and ends
      lines with `\\r\\n`.
    * `:collect` - `false` to not keep stdout (stream it via `:on_output`
      instead), for large output. Default `true`.
    * `:stdin` - binary written to the command's standard input (then EOF).
      Use this for secrets, which must never appear in a command line. Or
      an enumerable of binaries (say, a file stream) for large input: it is
      sent chunk by chunk while output is read, so neither side blocks. If
      the enumerable raises, the channel is closed and the command stopped.
  """
  @callback exec(pid(), command :: String.t(), keyword()) :: {:ok, result()} | {:error, term()}

  @doc """
  Starts an interactive session: a process that runs the already-quoted
  command on a pseudo-terminal and relays it to `opts[:owner]`, which gets

    * `{:terminal_output, pid, binary}` as output arrives
    * `{:terminal_closed, pid, reason}` when the session ends

  Send the returned pid `{:input, binary}`, `{:resize, cols, rows}` or
  `:close`. The session also ends when the owner exits or the connection is
  lost. Options: `:owner` (required), `:cols`, `:rows`, and `:on_close` (a
  fun called once with the reason when the session ends).
  """
  @callback open_terminal(pid(), command :: String.t(), keyword()) ::
              {:ok, pid()} | {:error, term()}

  @doc "Closes the connection."
  @callback close(pid()) :: :ok

  @doc false
  # Ends a terminal session (for implementations): tells the owner, then
  # runs the `:on_close` option.
  def terminal_closed(opts, reason) do
    send(Keyword.fetch!(opts, :owner), {:terminal_closed, self(), reason})
    if on_close = opts[:on_close], do: on_close.(reason)
    :ok
  end
end
