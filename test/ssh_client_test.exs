defmodule SSHClientTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias SSHClient.{HostKey, Shell, TestDaemon}

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    daemon = TestDaemon.start!(dir)
    on_exit(fn -> TestDaemon.stop(daemon) end)

    target = %{
      host: "127.0.0.1",
      port: daemon.port,
      user: "deploy",
      host_key: daemon.host_keys.ed25519
    }

    %{daemon: daemon, target: target, opts: [key: {:path, daemon.key_path}]}
  end

  test "connects with the configured key and runs quoted commands", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)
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

  test "with collect: false, streams stdout without keeping it", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)
    me = self()

    assert {:ok, %{status: 0, stdout: ""}} =
             SSHClient.exec(conn, Shell.command(["printf", "dump-bytes"]),
               collect: false,
               on_output: &send(me, {:chunk, &1})
             )

    assert_received {:chunk, {:stdout, "dump-bytes"}}
  end

  test "a following command stops when cancelled or when its watcher goes away", %{
    target: target,
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(target, opts)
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

  test "can run a command on a pseudo-terminal", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)

    assert {:ok, %{status: 0, stdout: out}} =
             SSHClient.exec(conn, Shell.command(["printf", "ok"]), pty: true)

    assert out =~ "ok"
  end

  test "a terminal relays output, takes resizes and reports the exit", %{
    target: target,
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(target, opts)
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

  test "a terminal closes when its owner goes away", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)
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

  test "times out a command that runs too long", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)
    assert {:error, :timeout} = SSHClient.exec(conn, Shell.command(["sleep", "2"]), timeout: 100)
  end

  test "connects when the pinned key is RSA though the server also has Ed25519", %{
    daemon: daemon,
    target: target,
    opts: opts
  } do
    # Ed25519 is the default first choice, so this only passes if SSHClient
    # asks for the pinned key's algorithm.
    assert {:ok, conn} = SSHClient.connect(%{target | host_key: daemon.host_keys.rsa}, opts)
    assert {:ok, %{status: 0}} = SSHClient.exec(conn, Shell.command(["true"]))
  end

  test "refuses a host presenting a key other than the pinned one", %{target: target, opts: opts} do
    other = :public_key.generate_key({:namedCurve, :ed25519})
    stranger = HostKey.encode(:ssh_file.extract_public_key(other))

    assert {:error, _} = SSHClient.connect(%{target | host_key: stranger}, opts)
  end

  test "refuses to connect without a pinned host key", %{target: target, opts: opts} do
    assert {:error, :no_host_key} = SSHClient.connect(%{target | host_key: nil}, opts)
    assert {:error, :no_host_key} = SSHClient.connect(%{target | host_key: "not a key"}, opts)
  end

  test "refuses a client key the server doesn't accept", %{target: target, tmp_dir: dir} do
    key = Path.join(dir, "stranger")
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key])

    assert {:error, _} = SSHClient.connect(target, key: {:path, key})
  end

  test "connects with the key's contents instead of a path", %{target: target, daemon: daemon} do
    pem = File.read!(daemon.key_path)
    assert {:ok, conn} = SSHClient.connect(target, key: {:pem, pem})
    assert {:ok, %{status: 0}} = SSHClient.exec(conn, Shell.command(["true"]))
  end

  test "reports a missing, malformed or passphrase-protected key", %{target: target, tmp_dir: dir} do
    locked = Path.join(dir, "locked")
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "secret", "-f", locked])

    assert {:error, :enoent} = SSHClient.connect(target, key: {:path, Path.join(dir, "missing")})
    assert {:error, :no_private_key} = SSHClient.connect(target, key: {:pem, "not a key"})
    assert {:error, :no_private_key} = SSHClient.connect(target, key: {:path, locked})
  end

  test "sends non-ASCII arguments intact", %{target: target, opts: opts} do
    {:ok, conn} = SSHClient.connect(target, opts)

    assert {:ok, %{stdout: "héllo ☃"}} =
             SSHClient.exec(conn, Shell.command(["printf", "%s", "héllo ☃"]))
  end

  test "a connection stays usable after a command times out", %{
    target: target,
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(target, opts)
    assert {:error, :timeout} = SSHClient.exec(conn, Shell.command(["sleep", "1"]), timeout: 100)

    assert {:ok, %{status: 0, stdout: "ok"}} =
             SSHClient.exec(conn, Shell.command(["printf", "ok"]))
  end

  test "an endless command and a terminal end when the connection crashes", %{
    target: target,
    opts: opts
  } do
    {:ok, conn} = SSHClient.connect(target, opts)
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
    test "notices a server that goes silent", %{target: target, opts: opts} do
      {port, proxy} = start_proxy(target.port)
      {:ok, conn} = SSHClient.connect(%{target | port: port}, [keepalive: 100] ++ opts)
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
end
