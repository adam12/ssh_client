defmodule SSHClient do
  @moduledoc """
  An SSH client over Erlang's `:ssh`.

  Each connection pins the server's host key, and a server presenting another
  key is refused. `host_key: :any` accepts any key instead. See
  `c:SSHClient.Transport.connect/2` for every option.
  """
  @behaviour SSHClient.Transport

  alias SSHClient.{HostKey, KeyCallback}

  @connect_timeout 10_000
  @keepalive 15_000
  @default_exec_timeout 15_000

  @doc "Opens a connection. See `c:SSHClient.Transport.connect/2`."
  @impl true
  def connect(host, opts) do
    opts = validate!(opts)
    user = opts[:user]
    key = opts[:key]

    with {:ok, host_key} <- pinned_key(opts[:host_key]),
         {:ok, user_key} <- KeyCallback.load_private_key(key) do
      ssh_opts = [
        user: String.to_charlist(user),
        user_interaction: false,
        silently_accept_hosts: false,
        save_accepted_host: false,
        quiet_mode: true,
        auth_methods: ~c"publickey",
        connect_timeout: opts[:connect_timeout],
        # The key is in a fun so that it can't be printed with the options.
        key_cb: {KeyCallback, host_key: host_key, user_key: fn -> user_key end}
      ]

      ssh_opts = ssh_opts ++ prefer_algorithms(host_key)

      keepalive = keepalive(opts[:keepalive])
      socket_opts = socket_options!(opts[:socket_options])
      :ssh.connect(String.to_charlist(host), opts[:port], ssh_opts ++ keepalive ++ socket_opts)
    end
  end

  @doc """
  The public key of a private key, as an OpenSSH line (`ssh-ed25519 AAAA...`),
  for adding to a server's `authorized_keys`.

  `key` is `{:path, path}` or `{:pem, contents}`, as for `connect/2`.
  """
  @spec public_key({:path, Path.t()} | {:pem, binary()}) :: {:ok, String.t()} | {:error, term()}
  def public_key(key) do
    with {:ok, private} <- KeyCallback.load_private_key(key) do
      {:ok, HostKey.encode(:ssh_file.extract_public_key(private))}
    end
  end

  @connect_opts [:user, :host_key, :key, :port, :connect_timeout, :keepalive, :socket_options]

  # Only socket options, so that `:socket_options` can't change how the
  # host key is checked: `:ssh.connect/3` takes both kinds in one list.
  @socket_opts [:raw, :keepalive, :nodelay, :ip, :ifaddr, :sndbuf, :recbuf, :tos, :tclass] ++
                 [:priority, :bind_to_device, :linger]

  defp socket_options!(nil), do: []

  defp socket_options!(opts) when is_list(opts) do
    for opt <- opts do
      name = if is_tuple(opt), do: elem(opt, 0), else: opt

      unless name in @socket_opts or opt in [:inet, :inet6] do
        raise ArgumentError, "unsupported socket option #{inspect(name)}"
      end

      opt
    end
  end

  # Errors name keys only: Keyword.validate!/fetch! would print the values,
  # which can include the private key.
  defp validate!(opts) do
    case Keyword.keys(opts) -- @connect_opts do
      [] -> :ok
      unknown -> raise ArgumentError, "unknown options #{inspect(unknown)}"
    end

    for required <- [:user, :key], not Keyword.has_key?(opts, required) do
      raise ArgumentError, "missing required option #{inspect(required)}"
    end

    Keyword.merge([port: 22, connect_timeout: @connect_timeout, keepalive: @keepalive], opts)
  end

  defp pinned_key(:any), do: {:ok, :any}

  defp pinned_key(host_key) do
    with :error <- HostKey.decode(host_key), do: {:error, :no_host_key}
  end

  defp prefer_algorithms(:any), do: []

  # Ask for the pinned key's algorithm first, so the server presents it.
  defp prefer_algorithms(host_key),
    do: [modify_algorithms: [prepend: [public_key: HostKey.algorithms(host_key)]]]

  defp keepalive(:infinity), do: []

  # `:ssh` has its own keepalive from 6.0 (OTP 29).
  defp keepalive(interval) do
    Application.load(:ssh)
    {major, _} = :ssh |> Application.spec(:vsn) |> to_string() |> Integer.parse()

    if major >= 6,
      do: [alive: %{count_max: 3, interval: interval}],
      else: [keepalive: true]
  end

  @doc "Runs a command. See `c:SSHClient.Transport.exec/3`."
  @impl true
  def exec(conn, command, opts \\ []) when is_binary(command) do
    timeout = Keyword.get(opts, :timeout, @default_exec_timeout)

    deadline =
      if timeout == :infinity, do: nil, else: System.monotonic_time(:millisecond) + timeout

    idle_timeout = Keyword.get(opts, :idle_timeout, :infinity)

    setup_timeout =
      cond do
        timeout != :infinity -> timeout
        idle_timeout != :infinity -> idle_timeout
        true -> @default_exec_timeout
      end

    # A connection that crashes doesn't close its channels, so watch it too.
    monitor = Process.monitor(conn)

    try do
      with {:ok, channel} <- open_channel(conn, setup_timeout) do
        result =
          with :ok <- start_command(conn, channel, command, opts, setup_timeout) do
            collect(conn, channel, deadline, %{
              status: nil,
              stdout: [],
              stderr: [],
              on_output: Keyword.get(opts, :on_output, fn _ -> :ok end),
              collect?: Keyword.get(opts, :collect, true),
              cancel: Keyword.get(opts, :cancel),
              monitor: monitor,
              idle_timeout: idle_timeout
            })
          end

        with {:error, _} <- result, do: abandon(conn, channel)
        result
      end
    after
      Process.demonitor(monitor, [:flush])
    end
  end

  @doc "Starts an interactive session. See `c:SSHClient.Transport.open_terminal/3`."
  @impl true
  def open_terminal(conn, command, opts), do: SSHClient.Terminal.start(conn, command, opts)

  @doc "Closes the connection."
  @impl true
  def close(conn) do
    :ssh.close(conn)
    :ok
  end

  # Nothing has run on the server if this fails, so callers may retry.
  defp open_channel(conn, timeout) do
    with {:error, reason} <- :ssh_connection.session_channel(conn, timeout),
         do: {:error, {:channel_failed, reason}}
  end

  defp start_command(conn, channel, command, opts, timeout) do
    with :ok <- maybe_pty(conn, channel, Keyword.get(opts, :pty, false), timeout),
         :success <- :ssh_connection.exec(conn, channel, String.to_charlist(command), timeout),
         :ok <- send_stdin(conn, channel, Keyword.get(opts, :stdin), timeout) do
      :ok
    else
      :failure -> {:error, :exec_failed}
      {:error, reason} -> {:error, reason}
    end
  end

  # Closes the channel and drops what it already sent. Doesn't wait for the
  # server's reply, which may never come.
  defp abandon(conn, channel) do
    :ssh_connection.close(conn, channel)
    flush(conn, channel)
  end

  defp flush(conn, channel) do
    receive do
      {:ssh_cm, ^conn, msg} when elem(msg, 1) == channel -> flush(conn, channel)
    after
      0 -> :ok
    end
  end

  # A pty makes the remote side hang up (SIGHUP) the command when the channel
  # closes, so following commands (`tail -f`) don't outlive a cancel.
  defp maybe_pty(_conn, _channel, false, _timeout), do: :ok

  defp maybe_pty(conn, channel, true, timeout) do
    pty = [term: ~c"dumb", width: 500, height: 40]

    case :ssh_connection.ptty_alloc(conn, channel, pty, timeout) do
      :success -> :ok
      other -> {:error, {:pty_failed, other}}
    end
  end

  # A quick command can end, and the server close the channel, before stdin
  # or EOF goes out. Its output and exit status have already arrived, so
  # collect them rather than fail on the closed channel.
  defp send_stdin(conn, channel, stdin, timeout) when is_binary(stdin) or is_nil(stdin) do
    result =
      with :ok <- if(stdin, do: :ssh_connection.send(conn, channel, stdin, timeout), else: :ok) do
        :ssh_connection.send_eof(conn, channel)
      end

    case result do
      {:error, :closed} -> :ok
      other -> other
    end
  end

  # A stream is sent from its own process while `collect/4` reads output:
  # sending blocks when the remote window is full, and the remote command
  # may stop reading until its output is read. The sender dies with the
  # caller, and stops if the channel closes.
  defp send_stdin(conn, channel, stream, _timeout) do
    spawn_link(fn -> stream_stdin(conn, channel, stream) end)
    :ok
  end

  @doc false
  # If the stream fails (say, corrupt gzip), the channel is closed, so the
  # remote command is stopped instead of waiting for input forever. `ssh`
  # supplies the `:ssh_connection` functions, replaceable in tests.
  def stream_stdin(conn, channel, stream, ssh \\ :ssh_connection) do
    result =
      try do
        Enum.reduce_while(stream, :ok, fn chunk, :ok ->
          case ssh.send(conn, channel, chunk, :infinity) do
            :ok -> {:cont, :ok}
            {:error, _} = error -> {:halt, error}
          end
        end)
      rescue
        e -> {:error, e}
      end

    case result do
      :ok ->
        ssh.send_eof(conn, channel)

      error ->
        ssh.close(conn, channel)
        error
    end
  end

  defp collect(conn, channel, deadline, %{cancel: cancel, monitor: monitor} = acc) do
    remaining =
      if deadline, do: max(deadline - System.monotonic_time(:millisecond), 0), else: :infinity

    # Each message from the channel restarts the idle timer.
    wait = min_timeout(remaining, acc.idle_timeout)

    receive do
      {:cancel, ^cancel} when is_reference(cancel) ->
        {:error, :cancelled}

      {:DOWN, ^cancel, :process, _, _} when is_reference(cancel) ->
        {:error, :cancelled}

      {:DOWN, ^monitor, :process, _, _} ->
        {:error, :closed}

      {:ssh_cm, ^conn, {:data, ^channel, type, data}} ->
        :ssh_connection.adjust_window(conn, channel, byte_size(data))
        stream = if type == 1, do: :stderr, else: :stdout
        acc.on_output.({stream, data})

        acc =
          if stream == :stderr or acc.collect?,
            do: Map.update!(acc, stream, &[data | &1]),
            else: acc

        collect(conn, channel, deadline, acc)

      {:ssh_cm, ^conn, {:exit_status, ^channel, status}} ->
        collect(conn, channel, deadline, %{acc | status: status})

      {:ssh_cm, ^conn, {:exit_signal, ^channel, signal, _msg, _lang}} ->
        collect(conn, channel, deadline, %{acc | status: {:signal, signal}})

      {:ssh_cm, ^conn, {:eof, ^channel}} ->
        collect(conn, channel, deadline, acc)

      {:ssh_cm, ^conn, {:closed, ^channel}} ->
        finish(acc)
    after
      wait -> {:error, :timeout}
    end
  end

  defp min_timeout(:infinity, b), do: b
  defp min_timeout(a, :infinity), do: a
  defp min_timeout(a, b), do: min(a, b)

  defp finish(%{status: status} = acc) when is_integer(status) do
    {:ok,
     %{
       status: status,
       stdout: acc.stdout |> Enum.reverse() |> IO.iodata_to_binary(),
       stderr: acc.stderr |> Enum.reverse() |> IO.iodata_to_binary()
     }}
  end

  defp finish(%{status: other}), do: {:error, {:no_exit_status, other}}
end
