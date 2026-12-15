defmodule SSHClient.ShellTest do
  use ExUnit.Case, async: true

  doctest SSHClient.Shell

  alias SSHClient.Shell

  # Runs the built command through a real POSIX shell and returns the argv it saw.
  defp argv_seen_by_sh(args) do
    script = Shell.command(["printf", "%s\\0" | args])
    {out, 0} = System.cmd("sh", ["-c", script])
    out |> String.split(<<0>>) |> Enum.drop(-1)
  end

  test "hostile arguments reach the shell as literal strings" do
    hostile = [
      "a b",
      "it's",
      "$(touch /tmp/ssh_client-pwned)",
      "`id`",
      "; rm -rf /",
      "x\ny",
      "$HOME",
      "'\"\\",
      "*"
    ]

    assert argv_seen_by_sh(hostile) == hostile
    refute File.exists?("/tmp/ssh_client-pwned")
  end

  test "rejects NUL bytes" do
    assert_raise ArgumentError, fn -> Shell.command(["a\0b"]) end
  end

  test "rejects an empty command" do
    assert_raise FunctionClauseError, fn -> apply(Shell, :command, [[]]) end
  end

  test "the fake transport can recover the arguments of a built command" do
    args = ["it's", "a b", "", "'", "x'y'z", "$(id)"]
    assert SSHClient.Fake.unquote_args(Shell.command(args)) == args
  end
end
