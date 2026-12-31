defmodule SSHClientTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias SSHClient.{HostKey, Shell, TestDaemon}

  @moduletag :tmp_dir

  @host "127.0.0.1"

  setup %{tmp_dir: dir} do
    daemon = TestDaemon.start!(dir)
    on_exit(fn -> TestDaemon.stop(daemon) end)

    opts = [
      port: daemon.port,
      user: "deploy",
      host_key: daemon.host_keys.ed25519,
      key: {:path, daemon.key_path}
    ]

    %{daemon: daemon, opts: opts}
  end

  test "connects with the configured key and runs quoted commands", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)
    hostile = ["it's", "$(id)", "`id`", "a b;c", "$HOME"]
    me = self()

    assert {:ok, %{status: 0, stdout: out}} =
             SSHClient.exec(conn, Shell.command(["printf", "%s|" | hostile]),
               on_output: &send(me, {:chunk, &1})
             )

    assert out == Enum.map_join(hostile, "", &(&1 <> "|"))
    assert_received {:chunk, {:stdout, _}}

    assert {:ok, %{status: status}} = SSHClient.exec(conn, Shell.command(["false"]))
    assert status != 0

    assert :ok = SSHClient.close(conn)
  end

  test "with collect: false, streams stdout without keeping it", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)
    me = self()

    assert {:ok, %{status: 0, stdout: ""}} =
             SSHClient.exec(conn, Shell.command(["printf", "dump-bytes"]),
               collect: false,
               on_output: &send(me, {:chunk, &1})
             )

    assert_received {:chunk, {:stdout, "dump-bytes"}}
  end

  test "a following command stops when cancelled or when its watcher goes away", %{
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(@host, opts)
    me = self()

    task =
      Task.async(fn ->
        send(me, {:ready, self()})
        ref = make_ref()
        send(me, {:ref, ref})
        SSHClient.exec(conn, Shell.command(["sleep", "30"]), timeout: :infinity, cancel: ref)
      end)

    assert_receive {:ref, ref}
    assert_receive {:ready, pid}
    Process.sleep(100)
    send(pid, {:cancel, ref})
    assert {:error, :cancelled} = Task.await(task, 2_000)

    watcher = spawn(fn -> receive(do: (:stop -> :ok)) end)

    task =
      Task.async(fn ->
        ref = Process.monitor(watcher)
        SSHClient.exec(conn, Shell.command(["sleep", "30"]), timeout: :infinity, cancel: ref)
      end)

    Process.sleep(100)
    send(watcher, :stop)
    assert {:error, :cancelled} = Task.await(task, 2_000)
  end

  test "can run a command on a pseudo-terminal", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)

    assert {:ok, %{status: 0, stdout: out}} =
             SSHClient.exec(conn, Shell.command(["printf", "ok"]), pty: true)

    assert out =~ "ok"
  end

  test "a terminal relays output, takes resizes and reports the exit", %{
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(@host, opts)
    me = self()

    assert {:ok, term} =
             SSHClient.open_terminal(conn, Shell.command(["printf", "hello"]),
               owner: me,
               cols: 100,
               rows: 30,
               on_close: &send(me, {:on_close, &1})
             )

    send(term, {:resize, 120, 40})
    assert terminal_output(term) =~ "hello"
    assert_received {:terminal_closed, ^term, {:exited, 0}}
    assert_receive {:on_close, {:exited, 0}}
  end

  # Everything the terminal printed, up to its close.
  defp terminal_output(term, acc \\ "") do
    receive do
      {:terminal_output, ^term, data} ->
        terminal_output(term, acc <> data)

      {:terminal_closed, ^term, _} = closed ->
        send(self(), closed)
        acc
    after
      2_000 -> flunk("terminal didn't close; got #{inspect(acc)}")
    end
  end

  test "a terminal closes when its owner goes away", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)
    me = self()

    owner =
      spawn(fn ->
        {:ok, term} =
          SSHClient.open_terminal(conn, Shell.command(["sleep", "30"]),
            owner: self(),
            on_close: &send(me, {:on_close, &1})
          )

        send(me, {:term, term})
        receive(do: (:stop -> :ok))
      end)

    assert_receive {:term, term}
    ref = Process.monitor(term)
    send(owner, :stop)
    assert_receive {:on_close, :owner_down}, 2_000
    assert_receive {:DOWN, ^ref, :process, ^term, _}
  end

  test "times out a command that runs too long", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)
    assert {:error, :timeout} = SSHClient.exec(conn, Shell.command(["sleep", "2"]), timeout: 100)
  end

  test "connects when the pinned key is RSA though the server also has Ed25519", %{
    daemon: daemon,
    opts: opts
  } do
    # Ed25519 is the default first choice, so this only passes if SSHClient
    # asks for the pinned key's algorithm.
    assert {:ok, conn} =
             SSHClient.connect(@host, Keyword.put(opts, :host_key, daemon.host_keys.rsa))

    assert {:ok, %{status: 0}} = SSHClient.exec(conn, Shell.command(["true"]))
  end

  test "refuses a host presenting a key other than the pinned one", %{opts: opts} do
    other = :public_key.generate_key({:namedCurve, :ed25519})
    stranger = HostKey.encode(:ssh_file.extract_public_key(other))

    assert {:error, _} = SSHClient.connect(@host, Keyword.put(opts, :host_key, stranger))
  end

  test "with host_key: :any, connects whatever key the server presents", %{
    opts: opts
  } do
    assert {:ok, conn} = SSHClient.connect(@host, Keyword.put(opts, :host_key, :any))
    assert {:ok, %{status: 0}} = SSHClient.exec(conn, "true")
    SSHClient.close(conn)
  end

  test "refuses to connect without a pinned host key", %{opts: opts} do
    assert {:error, :no_host_key} = SSHClient.connect(@host, Keyword.delete(opts, :host_key))

    assert {:error, :no_host_key} =
             SSHClient.connect(@host, Keyword.put(opts, :host_key, "not a key"))
  end

  test "raises on an unknown or missing option without printing the key", %{opts: opts} do
    opts = Keyword.put(opts, :key, {:pem, "PRIVATE KEY CONTENTS"})

    for bad <- [Keyword.put(opts, :hostkey, :any), Keyword.delete(opts, :user)] do
      error = assert_raise ArgumentError, fn -> SSHClient.connect(@host, bad) end
      assert Exception.message(error) =~ ~r/hostkey|:user/
      refute Exception.message(error) =~ "PRIVATE KEY CONTENTS"
    end
  end

  test "applies socket options and refuses anything else", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, Keyword.put(opts, :socket_options, tos: 16))
    assert {:ok, [tos: 16]} = :ssh.get_sock_opts(conn, [:tos])
    SSHClient.close(conn)

    {:ok, conn} = SSHClient.connect(@host, opts)
    assert {:ok, [tos: 0]} = :ssh.get_sock_opts(conn, [:tos])
    SSHClient.close(conn)

    # An :ssh option smuggled in here could turn off the host key check.
    assert_raise ArgumentError, ~r/silently_accept_hosts/, fn ->
      SSHClient.connect(@host, Keyword.put(opts, :socket_options, silently_accept_hosts: true))
    end
  end

  test "derives the public key line from a private key", %{daemon: daemon} do
    {:ok, line} = SSHClient.public_key({:path, daemon.key_path})

    [expected | _] =
      (daemon.key_path <> ".pub")
      |> File.read!()
      |> String.split(" ", parts: 3)
      |> then(&[Enum.take(&1, 2) |> Enum.join(" ")])

    assert line == expected
    assert {:error, :no_private_key} = SSHClient.public_key({:pem, "not a key"})
  end

  test "refuses a client key the server doesn't accept", %{opts: opts, tmp_dir: dir} do
    key = Path.join(dir, "stranger")
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key])

    assert {:error, _} = SSHClient.connect(@host, Keyword.put(opts, :key, {:path, key}))
  end

  test "connects with the key's contents instead of a path", %{daemon: daemon, opts: opts} do
    pem = File.read!(daemon.key_path)
    assert {:ok, conn} = SSHClient.connect(@host, Keyword.put(opts, :key, {:pem, pem}))
    assert {:ok, %{status: 0}} = SSHClient.exec(conn, Shell.command(["true"]))
  end

  test "reports a missing, malformed or passphrase-protected key", %{opts: opts, tmp_dir: dir} do
    locked = Path.join(dir, "locked")
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "secret", "-f", locked])

    assert {:error, :enoent} =
             SSHClient.connect(@host, Keyword.put(opts, :key, {:path, Path.join(dir, "missing")}))

    assert {:error, :no_private_key} =
             SSHClient.connect(@host, Keyword.put(opts, :key, {:pem, "not a key"}))

    assert {:error, :no_private_key} =
             SSHClient.connect(@host, Keyword.put(opts, :key, {:path, locked}))
  end

  test "stops the command when the stdin stream fails", %{opts: opts} do
    bad = Stream.concat(["partial"], Stream.map([1], fn _ -> raise "corrupt gzip" end))
    {:ok, conn} = SSHClient.connect(@host, opts)

    # The test daemon doesn't pass input to commands, so cat would wait for
    # input until the timeout if the failed stream didn't close the channel.
    assert {:error, reason} = SSHClient.exec(conn, "cat", stdin: bad, timeout: 5_000)
    refute reason == :timeout
  end

  # The server can run a quick command and close the channel before stdin
  # and EOF are sent. The output and exit status already arrived, so the
  # failed send mustn't lose them.
  test "keeps the result of a command that ends before its stdin is sent", %{
    opts: opts,
    tmp_dir: dir
  } do
    instant_dir = Path.join(dir, "instant")
    File.mkdir_p!(instant_dir)
    instant = TestDaemon.start!(instant_dir, exec: fn _ -> {:ok, "ok"} end)
    on_exit(fn -> TestDaemon.stop(instant) end)

    {:ok, conn} =
      SSHClient.connect(
        @host,
        Keyword.merge(opts,
          port: instant.port,
          host_key: instant.host_keys.ed25519,
          key: {:path, instant.key_path}
        )
      )

    for stdin <- ["", "ignored", nil], _ <- 1..100 do
      assert {:ok, %{status: 0, stdout: "ok"}} = SSHClient.exec(conn, "anything", stdin: stdin)
    end
  end

  test "sends non-ASCII arguments intact", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)

    assert {:ok, %{stdout: "héllo ☃"}} =
             SSHClient.exec(conn, Shell.command(["printf", "%s", "héllo ☃"]))
  end

  test "idle_timeout restarts with each output and fires on silence", %{opts: opts} do
    # The test daemon sends output only when a command ends, so output is
    # simulated here: messages for the command's channel (the first on a new
    # connection is 0) arrive every 150 ms while it sleeps for 1 s.
    {:ok, conn} = SSHClient.connect(@host, opts)
    test = self()

    spawn_link(fn ->
      for _ <- 1..8 do
        Process.sleep(150)
        send(test, {:ssh_cm, conn, {:data, 0, 0, "."}})
      end
    end)

    assert {:ok, %{status: 0, stdout: "." <> _}} =
             SSHClient.exec(conn, "sleep 1", timeout: :infinity, idle_timeout: 400)

    # With no output, the same limit stops the command.
    {:ok, conn} = SSHClient.connect(@host, opts)

    assert {:error, :timeout} =
             SSHClient.exec(conn, "sleep 1", timeout: :infinity, idle_timeout: 400)

    # The total deadline still applies.
    {:ok, conn} = SSHClient.connect(@host, opts)
    assert {:error, :timeout} = SSHClient.exec(conn, "sleep 1", timeout: 300, idle_timeout: 5_000)
  end

  test "reports a channel that can't be opened as channel_failed", %{opts: opts} do
    {:ok, conn} = SSHClient.connect(@host, opts)
    SSHClient.close(conn)

    assert {:error, {:channel_failed, _}} = SSHClient.exec(conn, "true")
  end

  test "a connection stays usable after a command times out", %{
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(@host, opts)
    assert {:error, :timeout} = SSHClient.exec(conn, Shell.command(["sleep", "1"]), timeout: 100)

    assert {:ok, %{status: 0, stdout: "ok"}} =
             SSHClient.exec(conn, Shell.command(["printf", "ok"]))
  end

  test "an endless command and a terminal end when the connection crashes", %{
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(@host, opts)
    sleep = Shell.command(["sleep", "30"])
    {:ok, term} = SSHClient.open_terminal(conn, sleep, owner: self())
    task = Task.async(fn -> SSHClient.exec(conn, sleep, timeout: :infinity) end)
    Process.sleep(100)

    capture_log(fn ->
      Process.exit(conn, :kill)
      assert {:error, :closed} = Task.await(task, 2_000)
      assert_receive {:terminal_closed, ^term, :connection_lost}, 2_000
    end)
  end

  if System.otp_release() |> String.to_integer() >= 29 do
    test "notices a server that goes silent", %{opts: opts} do
      {port, proxy} = start_proxy(opts[:port])
      {:ok, conn} = SSHClient.connect(@host, Keyword.merge(opts, port: port, keepalive: 100))
      ref = Process.monitor(conn)

      # An idle connection to a live server stays up.
      refute_receive {:DOWN, ^ref, _, _, _}, 1_000

      capture_log(fn ->
        send(proxy, :go_silent)
        assert_receive {:DOWN, ^ref, _, _, _}, 3_000
      end)
    end

    # Relays one TCP connection until told to drop everything it receives.
    defp start_proxy(upstream_port) do
      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(listener)

      proxy =
        spawn_link(fn ->
          {:ok, client} = :gen_tcp.accept(listener)
          {:ok, server} = :gen_tcp.connect({127, 0, 0, 1}, upstream_port, [:binary])
          :inet.setopts(client, active: true)
          relay(client, server)
        end)

      {port, proxy}
    end

    defp relay(client, server) do
      receive do
        {:tcp, ^client, data} ->
          :gen_tcp.send(server, data)
          relay(client, server)

        {:tcp, ^server, data} ->
          :gen_tcp.send(client, data)
          relay(client, server)

        :go_silent ->
          Process.sleep(:infinity)
      end
    end
  end

  describe "streaming stdin" do
    defmodule FakeSSH do
      def send(test, :channel, chunk, :infinity), do: notify(test, {:chunk, chunk})
      def send_eof(test, :channel), do: notify(test, :eof)
      def close(test, :channel), do: notify(test, :closed)

      defp notify(test, message) do
        Kernel.send(test, message)
        :ok
      end
    end

    test "sends every chunk, then EOF" do
      SSHClient.stream_stdin(self(), :channel, ["a", "b"], FakeSSH)
      assert_received {:chunk, "a"}
      assert_received {:chunk, "b"}
      assert_received :eof
    end

    test "closes the channel if the stream fails" do
      bad = Stream.map([1], fn _ -> raise "corrupt gzip" end)
      assert {:error, _} = SSHClient.stream_stdin(self(), :channel, bad, FakeSSH)
      assert_received :closed
      refute_received :eof
    end
  end
end
