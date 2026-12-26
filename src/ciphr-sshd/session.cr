require "ciphr-ssh/data_channel"
require "ciphr-ssh/public_key"

module Ciphr::SSHD
  # A command or shell that a client has started.
  #
  # It is an `IO`: reading returns the standard input of the client, and writing
  # goes to its standard output. Reading returns the end of the file and writing
  # raises `IO::Error` once the client is gone.
  class Session < SSH::DataChannel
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
    getter stderr : IO { ErrorOutput.new(self) }

    # The exit status for the client.
    property exit_status : Int32 = 0

    # :nodoc:
    getter? started = false

    @on_resize : (SSH::Terminal ->)?
    @on_close : (->)?

    # :nodoc:
    def initialize(transport : SSH::Transport, peer_id : UInt32, @user, @public_key, window : UInt32, max_packet_size : UInt32)
      super(transport)
      open(peer_id, window, max_packet_size)
    end

    # :nodoc:
    def start(@command, @subsystem = nil) : Nil
      @started = true
    end

    # Sets a block to call when the client resizes its terminal.
    def on_resize(&@on_resize : SSH::Terminal ->) : Nil
    end

    # Sets a block to call, in its own fiber, when the client is gone.
    def on_close(&block : ->) : Nil
      gone = @monitor.synchronize do
        @on_close = block
        @close_received
      end
      block.call if gone
    end

    # :nodoc:
    def open_terminal(@terminal : SSH::Terminal) : Nil
    end

    # :nodoc:
    def resize(columns : UInt32, rows : UInt32) : Nil
      return unless terminal = @terminal
      @terminal = terminal = terminal.copy_with(columns: columns, rows: rows)
      @on_resize.try &.call(terminal)
    end

    # The channel is closed when the handler returns.
    private def unbuffered_close : Nil
    end

    # Ends the session after the handler returned.
    #
    # :nodoc:
    def finish : Nil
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
          w.uint32(@exit_status.to_u32!)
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
      def initialize(@session : Session)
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
