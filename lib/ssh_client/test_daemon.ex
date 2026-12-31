defmodule SSHClient.TestDaemon do
  @moduledoc """
  A real SSH server on localhost, for testing against `SSHClient` itself.

  It accepts only the client key it generates (with `ssh-keygen`), and runs
  each command through `sh -c` on this machine, so quoting is exercised by a
  real shell. It has both an RSA and an Ed25519 host key.

      setup %{tmp_dir: dir} do
        daemon = SSHClient.TestDaemon.start!(dir)
        on_exit(fn -> SSHClient.TestDaemon.stop(daemon) end)
        %{daemon: daemon}
      end
  """

  @behaviour :ssh_server_key_api

  alias SSHClient.HostKey

  @doc """
  Starts the server and writes the client key into `dir`. Returns its
  `:port`, the client's `:key_path`, and `:host_keys` (`:rsa` and
  `:ed25519`, as the OpenSSH lines to pin).

  Pass `exec: fun` to answer each command (a binary) with `fun.(command)`,
  `{:ok, output}` or `{:error, output}`, instead of running it. The answer
  comes back at once, faster than any real command.
  """
  def start!(dir, opts \\ []) do
    exec = Keyword.get(opts, :exec, &run/1)

    {:ok, _} = Application.ensure_all_started(:ssh)

    rsa = :public_key.generate_key({:rsa, 2048, 65_537})
    ed25519 = :public_key.generate_key({:namedCurve, :ed25519})
    key_path = Path.join(dir, "id_ed25519")
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key_path])
    [{client_pub, _}] = :ssh_file.decode(File.read!(key_path <> ".pub"), :public_key)

    {:ok, ref} =
      :ssh.daemon({127, 0, 0, 1}, 0,
        key_cb: {__MODULE__, rsa: rsa, ed25519: ed25519, client_pub: client_pub},
        auth_methods: ~c"publickey",
        exec: {:direct, &exec.(:erlang.list_to_binary(&1))}
      )

    {:ok, info} = :ssh.daemon_info(ref)

    %{
      ref: ref,
      port: Keyword.fetch!(info, :port),
      key_path: key_path,
      host_keys: %{
        rsa: HostKey.encode({:RSAPublicKey, elem(rsa, 2), elem(rsa, 3)}),
        ed25519: HostKey.encode(:ssh_file.extract_public_key(ed25519))
      }
    }
  end

  @doc "Stops the server and its connections."
  def stop(%{ref: ref}), do: :ssh.stop_daemon(ref)

  # The command arrives as a list of bytes, not of code points, and is
  # converted before it gets here.
  defp run(command) do
    {out, status} = System.cmd("sh", ["-c", command], stderr_to_stdout: true)

    if status == 0, do: {:ok, out}, else: {:error, out}
  end

  @impl true
  def host_key(:"ssh-ed25519", opts), do: {:ok, opts[:key_cb_private][:ed25519]}

  def host_key(alg, opts) when alg in [:"rsa-sha2-512", :"rsa-sha2-256", :"ssh-rsa"],
    do: {:ok, opts[:key_cb_private][:rsa]}

  def host_key(_alg, _opts), do: {:error, :no_key}

  @impl true
  def is_auth_key(public_key, _user, opts), do: public_key == opts[:key_cb_private][:client_pub]
end
