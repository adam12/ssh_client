defmodule SSHClient.Terminal do
  @moduledoc false
  # One interactive session over SSH (see `c:SSHClient.Transport.open_terminal/3`):
  # a channel with a pty running the command, relayed to its owner. Closing
  # the channel hangs up the pty, which ends the remote command.
  #
  # Output is sent in batches (every 10 ms, or at 32 KiB), and the SSH
  # window is only reopened once a batch is sent, so a flood of output
  # (`yes`) waits on the remote side rather than piling up here.

  @open_timeout 15_000
  @flush_ms 10
  @flush_bytes 32_768

  def start(conn, command, opts) do
    owner = Keyword.fetch!(opts, :owner)
    parent = self()
    ref = make_ref()

    pid =
      spawn(fn ->
        owner_ref = Process.monitor(owner)
        conn_ref = Process.monitor(conn)

        case open(conn, command, opts) do
          {:ok, channel} ->
            send(parent, {ref, :ok})

            loop(%{
              conn: conn,
              channel: channel,
              owner: owner,
              owner_ref: owner_ref,
              conn_ref: conn_ref,
              opts: opts,
              status: nil,
              buffer: [],
              buffered: 0,
              timer: nil
            })

          {:error, reason} ->
            send(parent, {ref, {:error, reason}})
        end
      end)

    receive do
      {^ref, :ok} -> {:ok, pid}
      {^ref, error} -> error
    after
      @open_timeout + 1_000 ->
        Process.exit(pid, :kill)
        {:error, :timeout}
    end
  end

  defp open(conn, command, opts) do
    pty = [
      term: ~c"xterm-256color",
      width: Keyword.get(opts, :cols, 80),
      height: Keyword.get(opts, :rows, 24)
    ]

    with {:ok, channel} <- :ssh_connection.session_channel(conn, @open_timeout),
         :success <- :ssh_connection.ptty_alloc(conn, channel, pty, @open_timeout),
         :success <-
           :ssh_connection.exec(conn, channel, String.to_charlist(command), @open_timeout) do
      {:ok, channel}
    else
      :failure -> {:error, :exec_failed}
      {:error, reason} -> {:error, reason}
      other -> {:error, other}
    end
  end

  defp loop(%{conn: conn, channel: channel} = s) do
    receive do
      {:input, data} ->
        :ssh_connection.send(conn, channel, data)
        loop(s)

      {:resize, cols, rows} ->
        :ssh_connection.window_change(conn, channel, cols, rows)
        loop(s)

      :close ->
        :ssh_connection.close(conn, channel)
        finish(s, :closed)

      {:DOWN, ref, :process, _, _} when ref == s.owner_ref ->
        :ssh_connection.close(conn, channel)
        SSHClient.Transport.terminal_closed(s.opts, :owner_down)

      {:DOWN, ref, :process, _, _} when ref == s.conn_ref ->
        finish(s, :connection_lost)

      {:ssh_cm, ^conn, {:data, ^channel, _type, data}} ->
        s = %{s | buffer: [s.buffer | data], buffered: s.buffered + byte_size(data)}

        cond do
          s.buffered >= @flush_bytes -> loop(flush(s))
          s.timer -> loop(s)
          true -> loop(%{s | timer: Process.send_after(self(), :flush, @flush_ms)})
        end

      :flush ->
        loop(flush(%{s | timer: nil}))

      {:ssh_cm, ^conn, {:exit_status, ^channel, status}} ->
        loop(%{s | status: status})

      {:ssh_cm, ^conn, {:closed, ^channel}} ->
        finish(s, {:exited, s.status})

      {:ssh_cm, ^conn, _other} ->
        loop(s)
    end
  end

  defp flush(%{buffered: 0} = s), do: s

  defp flush(s) do
    if s.timer, do: Process.cancel_timer(s.timer)
    send(s.owner, {:terminal_output, self(), IO.iodata_to_binary(s.buffer)})
    :ssh_connection.adjust_window(s.conn, s.channel, s.buffered)
    %{s | buffer: [], buffered: 0, timer: nil}
  end

  defp finish(s, reason) do
    flush(s)
    SSHClient.Transport.terminal_closed(s.opts, reason)
  end
end
