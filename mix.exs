defmodule SSHClient.MixProject do
  use Mix.Project

  @source_url "https://github.com/adam12/ssh_client"
  @version "2026.12.1"

  def project do
    [
      app: :ssh_client,
      version: @version,
      elixir: "~> 1.17",
      name: "SSHClient",
      deps: deps(),
      package: package(),
      docs: docs()
    ]
  end

  def application do
    [
      extra_applications: [:crypto, :public_key, :ssh]
    ]
  end

  defp deps do
    [
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false}
    ]
  end

  defp package do
    [
      description: "An SSH client with host key pinning, safe quoting and a test fake.",
      maintainers: ["Adam Daniels"],
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url}
    ]
  end

  defp docs do
    [
      extras: ["CHANGELOG.md", {:"LICENSE.md", title: "License"}, "README.md"],
      main: "readme",
      source_url: @source_url,
      source_ref: "v#{@version}"
    ]
  end
end
