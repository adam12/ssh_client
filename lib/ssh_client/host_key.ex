defmodule SSHClient.HostKey do
  @moduledoc """
  Works with SSH host keys as OpenSSH public key lines (`ssh-ed25519 AAAA...`,
  as in `/etc/ssh/ssh_host_ed25519_key.pub`). `SSHClient` only connects to a
  server that presents exactly the pinned key.
  """

  @ed25519 {1, 3, 101, 112}
  @ecdsa %{
    {1, 2, 840, 10045, 3, 1, 7} => :"ecdsa-sha2-nistp256",
    {1, 3, 132, 0, 34} => :"ecdsa-sha2-nistp384",
    {1, 3, 132, 0, 35} => :"ecdsa-sha2-nistp521"
  }

  @doc "Decodes one OpenSSH public key line (a trailing comment is allowed)."
  def decode(line) when is_binary(line) do
    case :ssh_file.decode(String.trim(line), :openssh_key) do
      [{key, _attrs}] -> if algorithms(key) == [], do: :error, else: {:ok, key}
      _ -> :error
    end
  end

  def decode(_), do: :error

  @doc "The line to store: type and key, without the comment."
  def normalize(line) do
    with {:ok, key} <- decode(line), do: {:ok, encode(key)}
  end

  @doc "Encodes a public key as an OpenSSH line."
  def encode(key), do: [{key, []}] |> :ssh_file.encode(:openssh_key) |> String.trim()

  @doc "`SHA256:...`, as `ssh-keygen -lf` prints it, or nil if the line isn't a key."
  def fingerprint(line) do
    case decode(line) do
      {:ok, key} -> key |> then(&:ssh.hostkey_fingerprint(:sha256, &1)) |> to_string()
      :error -> nil
    end
  end

  @doc "The host key algorithms that can present `key`, so the server is asked for it."
  def algorithms({:RSAPublicKey, _, _}), do: [:"rsa-sha2-512", :"rsa-sha2-256"]
  def algorithms({{:ECPoint, _}, {:namedCurve, @ed25519}}), do: [:"ssh-ed25519"]

  def algorithms({{:ECPoint, _}, {:namedCurve, curve}}),
    do: @ecdsa |> Map.get(curve) |> List.wrap()

  def algorithms(_), do: []
end
