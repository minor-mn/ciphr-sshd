require "ciphr-ssh/data_channel"
require "ciphr-ssh/public_key"

module Ciphr::SSHD
  # A command or shell that a client has started, over TCP or HTTP/3.
  #
  # It is an `IO`: reading returns the standard input of the client, and writing
  # goes to its standard output. Reading returns the end of the file and writing
  # raises `IO::Error` once the client is gone.
  abstract class Session < IO
    # The sizes of the window and of the data in a packet, for sessions over
    # TCP.
    WINDOW_SIZE   = SSH::DataChannel::WINDOW_SIZE
    MAX_DATA_SIZE = SSH::DataChannel::MAX_DATA_SIZE

    # The name of the authenticated user.
    getter user : String

    # The key that the user authenticated with.
    getter public_key : SSH::PublicKey

    # The command from the client, or `nil` if it asked for a shell or a
    # subsystem.
    getter command : String?

    # The subsystem that the client asked for. Always `nil` unless
    # `Server#subsystems=` is set.
    getter subsystem : String?

    # The terminal of the client, or `nil` if it did not ask for one. Always
    # `nil` unless `Server#terminals=` is set.
    getter terminal : SSH::Terminal?

    # The variables `LANG` and `LC_*` of the client.
    getter env = {} of String => String

    # Writes to the standard error of the client.
    abstract def stderr : IO

    # The exit status for the client.
    property exit_status : Int32 = 0

    # The name of the signal that ended the process, like `KILL`, or an empty
    # string. Clients over HTTP/3 get it instead of the exit status.
    property exit_signal : String = ""

    # :nodoc:
    getter? started = false

    @on_resize : (SSH::Terminal ->)?

    # :nodoc:
    def initialize(@user : String, @public_key : SSH::PublicKey)
    end

    # :nodoc:
    def start(@command, @subsystem = nil) : Nil
      @started = true
    end

    # Sets a block to call when the client resizes its terminal.
    def on_resize(&@on_resize : SSH::Terminal ->) : Nil
    end

    # Sets a block to call, in its own fiber, when the client is gone.
    abstract def on_close(&block : ->) : Nil

    # :nodoc:
    def open_terminal(@terminal : SSH::Terminal) : Nil
    end

    # :nodoc:
    def resize(columns : UInt32, rows : UInt32) : Nil
      return unless terminal = @terminal
      @terminal = terminal = terminal.copy_with(columns: columns, rows: rows)
      @on_resize.try &.call(terminal)
    end
  end

  # A `Session` in a channel of SSH over TCP.
  #
  # :nodoc:
  class ChannelSession < Session
    @channel : Channel

    def initialize(transport : SSH::Transport, peer_id : UInt32, user : String, public_key : SSH::PublicKey,
                   window : UInt32, max_packet_size : UInt32)
      super(user, public_key)
      @channel = Channel.new(transport, peer_id, window, max_packet_size)
    end

    delegate peek, flush, close, closed?, to: @channel
    # As of `IO::Buffered`
    delegate :sync?, :sync=, :flush_on_newline?, :flush_on_newline=, :read_buffering?, :read_buffering=,
      :buffer_size, :buffer_size=, to: @channel

    def stderr : IO
      @channel.stderr
    end

    delegate receive, discard, receive_window_adjust, receive_eof, receive_close, close_received?, reply, to: @channel

    def read(slice : Bytes) : Int32
      @channel.read(slice)
    end

    def write(slice : Bytes) : Nil
      @channel.write(slice)
    end

    def on_close(&block : ->) : Nil
      @channel.on_close(&block)
    end

    # Ends the session after the handler returned.
    def finish : Nil
      @channel.finish(exit_status)
    end
  end

  # The channel of a `ChannelSession`.
  #
  # :nodoc:
  class Channel < SSH::DataChannel
    getter stderr : IO { ErrorOutput.new(self) }

    @on_close : (->)?

    def initialize(transport : SSH::Transport, peer_id : UInt32, window : UInt32, max_packet_size : UInt32)
      super(transport)
      open(peer_id, window, max_packet_size)
    end

    # Sets a block to call, in its own fiber, when the client is gone.
    def on_close(&block : ->) : Nil
      gone = @monitor.synchronize do
        @on_close = block
        @close_received
      end
      block.call if gone
    end

    # The channel is closed when the handler returns.
    private def unbuffered_close : Nil
    end

    # Ends the channel with *exit_status* for the client.
    def finish(exit_status : Int32) : Nil
      begin
        flush
      rescue IO::Error
      end

      unless stop_writing
        @transport.send(message(SSH::Message::CHANNEL_EOF))
        @transport.send(SSH::Writer.build(SSH::Message::CHANNEL_REQUEST) do |w|
          w.uint32(@peer_id)
          w.string("exit-status")
          w.bool(false)
          w.uint32(exit_status.to_u32!)
        end)
      end
      send_close
    rescue IO::Error
      # The connection is gone.
    end

    # :nodoc:
    def close_received? : Bool
      @monitor.synchronize { @close_received }
    end

    # :nodoc:
    def receive_close : Nil
      callback = @monitor.synchronize do
        next if @close_received
        mark_closed
        @on_close
      end
      spawn { callback.call } if callback
    end

    private class ErrorOutput < IO
      def initialize(@session : Channel)
      end

      def read(slice : Bytes) : Int32
        raise IO::Error.new("not opened for reading")
      end

      def write(slice : Bytes) : Nil
        @session.send_data(slice, error: true)
      end
    end
  end
end
