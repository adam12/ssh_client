defmodule SSHClient.KeyCallbackTest do
  use ExUnit.Case, async: true

  alias SSHClient.KeyCallback

  @moduletag :tmp_dir

  # {name, ssh-keygen arguments, the key's algorithm, another algorithm}
  for {name, args, alg, other} <- [
        {"OpenSSH RSA", ~w(-t rsa -b 2048), :"rsa-sha2-256", :"ssh-ed25519"},
        {"PEM RSA", ~w(-t rsa -b 2048 -m PEM), :"rsa-sha2-256", :"ssh-ed25519"},
        {"PKCS8 RSA", ~w(-t rsa -b 2048 -m PKCS8), :"rsa-sha2-256", :"ssh-ed25519"},
        {"OpenSSH ECDSA", ~w(-t ecdsa -b 384), :"ecdsa-sha2-nistp384", :"ssh-ed25519"},
        {"OpenSSH Ed25519", ~w(-t ed25519), :"ssh-ed25519", :"rsa-sha2-256"}
      ] do
    test "offers a #{name} key only for its own algorithm", %{tmp_dir: dir} do
      path = Path.join(dir, "key")
      {_, 0} = System.cmd("ssh-keygen", ["-q", "-N", "", "-f", path | unquote(args)])
      assert {:ok, key} = KeyCallback.load_private_key({:path, path})

      opts = [key_cb_private: [user_key: fn -> key end]]
      assert {:ok, ^key} = KeyCallback.user_key(unquote(alg), opts)

      assert {:error, _} = KeyCallback.user_key(unquote(other), opts)
    end
  end

  test "loads a PEM ECDSA key" do
    key = :public_key.generate_key({:namedCurve, :secp256r1})
    pem = :public_key.pem_encode([:public_key.pem_entry_encode(:ECPrivateKey, key)])
    assert {:ok, loaded} = KeyCallback.load_private_key({:pem, pem})

    opts = [key_cb_private: [user_key: fn -> loaded end]]
    assert {:ok, ^loaded} = KeyCallback.user_key(:"ecdsa-sha2-nistp256", opts)
    assert {:error, _} = KeyCallback.user_key(:"ecdsa-sha2-nistp384", opts)
  end
end
