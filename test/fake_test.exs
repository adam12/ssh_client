defmodule SSHClient.FakeTest do
  use ExUnit.Case, async: true

  alias SSHClient.{Fake, Shell}

  setup_all do
    start_supervised!(Fake)
    :ok
  end

  test "answers scripts, then the handler, and fails anything else" do
    Fake.script("a.test", ["uptime"], {0, ["up ", "1 day"]})

    Fake.handle("a.test", fn
      ["cat"], stdin -> {0, stdin}
      ["bad"], _ -> {2, "", "broken"}
      _, _ -> :unscripted
    end)

    {:ok, conn} = Fake.connect("a.test", [])
    me = self()

    assert {:ok, %{status: 0, stdout: "up 1 day"}} =
             Fake.exec(conn, Shell.command(["uptime"]), on_output: &send(me, &1))

    assert_received {:stdout, "up "}
    assert_received {:stdout, "1 day"}

    assert {:ok, %{stdout: "hi"}} = Fake.exec(conn, Shell.command(["cat"]), stdin: "hi")
    assert {:ok, %{stdout: "hi"}} = Fake.exec(conn, Shell.command(["cat"]), stdin: ["h", "i"])
    assert {:ok, %{status: 2, stderr: "broken"}} = Fake.exec(conn, Shell.command(["bad"]))
    assert {:error, {:unscripted_command, "'ls'"}} = Fake.exec(conn, Shell.command(["ls"]))
    assert Fake.commands("a.test") == ["'uptime'", "'cat'", "'cat'", "'bad'", "'ls'"]
  end

  test "an unreachable host drops its connections and refuses new ones" do
    {:ok, conn} = Fake.connect("b.test", [])
    ref = Process.monitor(conn)
    Fake.set_reachable("b.test", false)

    assert_receive {:DOWN, ^ref, _, _, _}
    assert {:error, :closed} = Fake.exec(conn, "'true'")
    assert {:error, :econnrefused} = Fake.connect("b.test", [])

    Fake.set_reachable("b.test", true)
    assert {:ok, _} = Fake.connect("b.test", [])
  end

  test "a terminal echoes input and closes on exit" do
    {:ok, conn} = Fake.connect("c.test", [])
    {:ok, term} = Fake.open_terminal(conn, "'sh'", owner: self())

    send(term, {:input, "ls"})
    assert_receive {:terminal_output, ^term, "ls"}
    send(term, {:input, "exit\n"})
    assert_receive {:terminal_closed, ^term, {:exited, 0}}
    assert Fake.terminal_input("c.test") == ["ls", "exit\n"]
  end
end
