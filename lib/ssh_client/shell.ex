defmodule SSHClient.Shell do
  @moduledoc """
  Builds remote shell commands.

  SSH `exec` runs its command through the remote user's shell, so every
  remote command should be built here from a list of arguments. Each argument
  is wrapped in single quotes, which the shell never expands. Never
  interpolate values into command strings anywhere else.
  """

  @doc """
  Joins `args` into one command string, quoting every argument.

      iex> SSHClient.Shell.command(["docker", "ps", "--format", "{{json .}}"])
      "'docker' 'ps' '--format' '{{json .}}'"

      iex> SSHClient.Shell.command(["echo", "it's"])
      "'echo' 'it'\\\\''s'"
  """
  @spec command([String.t()]) :: String.t()
  def command([_ | _] = args), do: Enum.map_join(args, " ", &quote_arg/1)

  @doc """
  Joins `args` into a command for a person to read and copy, quoting only
  the arguments that need it. Never send its output to a server: use
  `command/1`.

      iex> SSHClient.Shell.display(["ssh", "-p", "2222", "ops@h.test", "echo", "it's"])
      "ssh -p 2222 ops@h.test echo 'it'\\\\''s'"
  """
  @spec display([String.t()]) :: String.t()
  def display([_ | _] = args) do
    Enum.map_join(args, " ", fn arg ->
      if arg =~ ~r/\A[A-Za-z0-9_@%+=:,.\/-]+\z/, do: arg, else: quote_arg(arg)
    end)
  end

  @doc "Wraps one argument in single quotes, escaping embedded single quotes."
  @spec quote_arg(String.t()) :: String.t()
  def quote_arg(arg) when is_binary(arg) do
    if String.contains?(arg, <<0>>), do: raise(ArgumentError, "argument contains a NUL byte")

    "'" <> String.replace(arg, "'", "'\\''") <> "'"
  end
end
