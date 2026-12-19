defmodule SSHClient.KeyCallback do
  @moduledoc false
  # `:ssh_client_key_api` callback: offers the client key it was given and
  # accepts only the pinned host key, or any key when it is `:any`. Never adds
  # host keys.
  @behaviour :ssh_client_key_api

  @ed25519 {1, 3, 101, 112}
  @ecdsa_curves %{
    :"ecdsa-sha2-nistp256" => {1, 2, 840, 10045, 3, 1, 7},
    :"ecdsa-sha2-nistp384" => {1, 3, 132, 0, 34},
    :"ecdsa-sha2-nistp521" => {1, 3, 132, 0, 35}
  }
  @rsa_algs [:"rsa-sha2-512", :"rsa-sha2-256", :"ssh-rsa"]

  @impl true
  def is_host_key(key, _host, _port, _alg, opts) do
    case opts |> private() |> Keyword.fetch!(:host_key) do
      :any -> true
      pinned -> key == pinned
    end
  end

  @impl true
  def add_host_key(_host, _port, _key, _opts), do: {:error, :unknown_host_key}

  @impl true
  def user_key(alg, opts) do
    key = (opts |> private() |> Keyword.fetch!(:user_key)).()
    if matches?(key, alg), do: {:ok, key}, else: {:error, :key_algorithm_mismatch}
  end

  @doc "Decodes the private key from `{:path, path}` or `{:pem, contents}`."
  def load_private_key({:path, path}) do
    with {:ok, pem} <- File.read(path), do: load_private_key({:pem, pem})
  end

  def load_private_key({:pem, pem}) do
    Enum.find_value(decode(pem), {:error, :no_private_key}, fn
      {key, _attrs} when elem(key, 0) in [:ECPrivateKey, :RSAPrivateKey] -> {:ok, key}
      _ -> nil
    end)
  rescue
    # Malformed or passphrase-protected. The exception could quote the key.
    _ -> {:error, :no_private_key}
  end

  defp private(opts), do: Keyword.fetch!(opts, :key_cb_private)

  defp decode(pem) do
    case :ssh_file.decode(pem, :openssh_key_v1) do
      {:error, _} -> decode_pem(pem)
      keys -> keys
    end
  end

  defp decode_pem(pem) do
    pem |> :public_key.pem_decode() |> Enum.map(&{:public_key.pem_entry_decode(&1), []})
  end

  defp matches?(key, alg) when elem(key, 0) == :RSAPrivateKey, do: alg in @rsa_algs

  defp matches?(key, alg) when elem(key, 0) == :ECPrivateKey do
    {:namedCurve, curve} = elem(key, 3)

    case alg do
      :"ssh-ed25519" -> curve == @ed25519
      _ -> Map.get(@ecdsa_curves, alg) == curve
    end
  end
end
