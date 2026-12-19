defmodule SSHClient.Fake do
  @moduledoc """
  In-memory `SSHClient.Transport` for tests (a Nullable).

  Script it per host, then assert on what was run:

      Fake.script(host, ["docker", "ps"], {0, "output"})
      Fake.set_reachable(host, false)   # refuse connections and drop live ones
      Fake.set_connect_delay(host, 500) # connecting takes 500 ms
      Fake.handle(host, fn args, stdin -> {0, "out"} end)  # answer anything not scripted
      Fake.commands(host)               # every command run, oldest first

  Running a command that was not scripted returns
  `{:error, {:unscripted_command, command}}` so under-scripted tests fail loudly.
  State lives in a named ETS table owned by `start_link/0`.
  """
  @behaviour SSHClient.Transport

  use GenServer

  @table __MODULE__

  def start_link(_ \\ []), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl GenServer
  def init(nil) do
    :ets.new(@table, [:named_table, :public, :bag])
    {:ok, nil}
  end

  @doc """
  Scripts the response to `args` (a `SSHClient.Shell` argument list) on `host`.
  `stdout` may be a list of chunks, delivered to `:on_output` one by one.
  """
  def script(host, args, {status, stdout}) do
    command = SSHClient.Shell.command(args)
    chunks = List.wrap(stdout)
    result = %{status: status, stdout: IO.iodata_to_binary(chunks), stderr: "", chunks: chunks}
    :ets.match_delete(@table, {{:script, host, command}, :_})
    :ets.insert(@table, {{:script, host, command}, result})
    :ok
  end

  @doc "Makes `host` refuse connections (and closes open ones) or accept them again."
  def set_reachable(host, reachable?) do
    :ets.match_delete(@table, {{:unreachable, host}, :_})

    unless reachable? do
      :ets.insert(@table, {{:unreachable, host}, true})

      for {{:conn, pid}, ^host} <- :ets.match_object(@table, {{:conn, :_}, host}),
          do: close(pid)
    end

    :ok
  end

  @doc """
  Answers commands on `host` that have no exact script. `fun` gets the
  unquoted argument list and stdin (or nil) and returns `{status, stdout}`,
  `{status, stdout, stderr}` or `:unscripted`.
  """
  def handle(host, fun) when is_function(fun, 2) do
    :ets.match_delete(@table, {{:handler, host}, :_})
    :ets.insert(@table, {{:handler, host}, fun})
    :ok
  end

  @doc "Makes connecting to `host` take `ms` milliseconds."
  def set_connect_delay(host, ms) do
    :ets.match_delete(@table, {{:connect_delay, host}, :_})
    :ets.insert(@table, {{:connect_delay, host}, ms})
    :ok
  end

  @doc "Runs `args` on `host` as if over a connection (for setting up test state)."
  def exec_on(host, args) do
    {:ok, pid} = connect(host, [])
    result = exec(pid, SSHClient.Shell.command(args))
    close(pid)
    result
  end

  @doc "Commands run on `host`, oldest first."
  def commands(host), do: recorded(:ran, host)

  defp record(kind, host, item),
    do: :ets.insert(@table, {{kind, host}, {System.unique_integer([:monotonic]), item}})

  defp recorded(kind, host) do
    @table
    |> :ets.match_object({{kind, host}, :_})
    |> Enum.sort_by(fn {_, {seq, _}} -> seq end)
    |> Enum.map(fn {_, {_, item}} -> item end)
  end

  @impl SSHClient.Transport
  def connect(host, _opts) do
    case :ets.lookup(@table, {:connect_delay, host}) do
      [{_, ms}] -> Process.sleep(ms)
      [] -> :ok
    end

    if :ets.member(@table, {:unreachable, host}) do
      {:error, :econnrefused}
    else
      pid = spawn(fn -> receive(do: (:close -> :ok)) end)
      :ets.insert(@table, {{:conn, pid}, host})
      {:ok, pid}
    end
  end

  @impl SSHClient.Transport
  def exec(pid, command, opts \\ []) do
    with {:ok, host} <- host_of(pid) do
      record(:ran, host, command)

      case scripted(host, command) || handled(host, command, read_stdin(opts[:stdin])) do
        nil ->
          {:error, {:unscripted_command, command}}

        result ->
          on_output = Keyword.get(opts, :on_output, fn _ -> :ok end)

          for chunk <- Map.get(result, :chunks, [result.stdout]),
              chunk != "",
              do: on_output.({:stdout, chunk})

          if result.stderr != "", do: on_output.({:stderr, result.stderr})
          {:ok, Map.delete(result, :chunks)}
      end
    end
  end

  defp host_of(pid) do
    case :ets.lookup(@table, {:conn, pid}) do
      [{_, host}] -> if Process.alive?(pid), do: {:ok, host}, else: {:error, :closed}
      [] -> {:error, :closed}
    end
  end

  defp scripted(host, command) do
    case :ets.lookup(@table, {:script, host, command}) do
      [{_, result}] -> result
      [] -> nil
    end
  end

  defp read_stdin(stdin) when is_binary(stdin) or is_nil(stdin), do: stdin
  defp read_stdin(stream), do: stream |> Enum.to_list() |> IO.iodata_to_binary()

  defp handled(host, command, stdin) do
    with [{_, fun}] <- :ets.lookup(@table, {:handler, host}) do
      case fun.(unquote_args(command), stdin) do
        {status, out} -> %{status: status, stdout: out, stderr: ""}
        {status, out, err} -> %{status: status, stdout: out, stderr: err}
        :unscripted -> nil
      end
    else
      [] -> nil
    end
  end

  @doc """
  An interactive session that echoes input back as output and ends
  (`{:exited, 0}`) on a line of `exit`. Records the command like `exec/3`,
  and each input chunk as `{:terminal_input, host}` (see `terminal_input/1`).
  """
  @impl SSHClient.Transport
  def open_terminal(pid, command, opts) do
    with {:ok, host} <- host_of(pid) do
      record(:ran, host, command)
      owner = Keyword.fetch!(opts, :owner)

      session =
        spawn(fn ->
          ref = Process.monitor(owner)
          send(owner, {:terminal_output, self(), "$ "})
          fake_terminal(host, owner, ref, opts)
        end)

      {:ok, session}
    end
  end

  defp fake_terminal(host, owner, ref, opts) do
    receive do
      {:input, data} ->
        record(:terminal_input, host, data)

        if String.trim(data) == "exit" do
          SSHClient.Transport.terminal_closed(opts, {:exited, 0})
        else
          send(owner, {:terminal_output, self(), data})
          fake_terminal(host, owner, ref, opts)
        end

      {:resize, cols, rows} ->
        record(:terminal_input, host, {:resize, cols, rows})
        fake_terminal(host, owner, ref, opts)

      :close ->
        SSHClient.Transport.terminal_closed(opts, :closed)

      {:DOWN, ^ref, :process, _, _} ->
        SSHClient.Transport.terminal_closed(opts, :owner_down)
    end
  end

  @doc "Input sent to terminal sessions on `host`, oldest first."
  def terminal_input(host), do: recorded(:terminal_input, host)

  @doc "Inverse of `SSHClient.Shell.command/1`."
  def unquote_args(command) do
    ~r/'((?:[^']|'\\'')*)'/
    |> Regex.scan(command, capture: :all_but_first)
    |> Enum.map(fn [arg] -> String.replace(arg, "'\\''", "'") end)
  end

  @impl SSHClient.Transport
  def close(pid) do
    send(pid, :close)
    :ets.delete(@table, {:conn, pid})
    :ok
  end
end
