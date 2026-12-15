defmodule SSHClient.HostKeyTest do
  use ExUnit.Case, async: true

  alias SSHClient.HostKey

  @tag :tmp_dir
  test "normalizes a key line and fingerprints it as ssh-keygen does", %{tmp_dir: dir} do
    path = Path.join(dir, "key")

    {_, 0} =
      System.cmd("ssh-keygen", ~w(-q -t ed25519 -N) ++ ["", "-C", "root@web-1", "-f", path])

    line = File.read!(path <> ".pub")
    [type, key, "root@web-1\n"] = String.split(line, " ")

    assert {:ok, normal} = HostKey.normalize("  " <> line)
    assert normal == "#{type} #{key}"

    {out, 0} = System.cmd("ssh-keygen", ["-lf", path <> ".pub"])
    [_bits, fingerprint | _] = String.split(out, " ")
    assert HostKey.fingerprint(normal) == fingerprint
  end

  test "rejects anything but one supported key" do
    for bad <- [nil, "", "not a key", "ssh-ed25519 AAAA"] do
      assert HostKey.decode(bad) == :error
      assert HostKey.fingerprint(bad) == nil
    end
  end
end
