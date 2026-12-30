require "log4cr"
require "ciphr-quic"
require "ciphr-ssh/ssh3/v0_1_7"
require "./ssh3"

module Ciphr::SSHD
  # One client over HTTP/3: gives its requests and its streams to a
  # `SSH3::Conversation`.
  #
  # :nodoc:
  class HTTP3
    include Log4cr::Loggable

    private alias Wire = SSH::SSH3::V0_1_7

    # A stream whose first bytes were read to see what it is for: they are
    # read once more.
    #
    # What is read and written counts as a sign of life of the client.
    private class Replayed < IO
      def initialize(@stream : QUIC::Stream, @start : Bytes, @owner : HTTP3)
      end

      def read(slice : Bytes) : Int32
        if @start.empty?
          count = @stream.read(slice)
          @owner.touch if count > 0
          return count
        end
        size = Math.min(slice.size, @start.size)
        @start[0, size].copy_to(slice)
        @start += size
        size
      end

      def write(slice : Bytes) : Nil
        @stream.write(slice)
        @owner.touch
      end

      def close : Nil
        @stream.close
      end

      # Gives up both directions at once. A fiber that waits to write gets
      # an error.
      def abort : Nil
        @stream.reset(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
        @stream.stop_reading(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
      end
    end

    # When the client has last sent or taken data of a channel.
    getter last_activity : Time::Instant = Time.instant

    # Closed when the client has logged in, and when the connection has
    # ended: nothing waits longer than that, and keeps all of this.
    @logged_in = ::Channel(Nil).new
    @ended = ::Channel(Nil).new

    def initialize(@connection : QUIC::Connection, @conversation : SSH3::Conversation, @peer : String)
      @http = QUIC::HTTP3::Connection.new(@connection)
    end

    def touch : Nil
      @last_activity = Time.instant
    end

    def authenticated? : Bool
      @conversation.authenticated?
    end

    def closed? : Bool
      @http.closed?
    end

    # Ends the connection.
    def close : Nil
      @ended.close
      @http.close
    end

    # Returns when the connection has ended. A client that has not logged in
    # after *login_timeout* is not waited for any longer. One that has, and
    # then neither sends nor takes data of a channel for *idle_timeout*, is
    # disconnected, unless that is zero.
    def run(login_timeout : Time::Span, idle_timeout : Time::Span = Time::Span.zero) : Nil
      exporter = @connection.export(Wire::EXPORTER_LABEL, Bytes.empty, Wire::EXPORTER_SIZE)
      spawn do
        select
        when @logged_in.receive?
        when @ended.receive?
        when timeout(login_timeout)
          # Not one that has logged in at this moment
          unless @conversation.authenticated?
            logger.info("No login over HTTP/3 from {}, closed the connection", @peer)
            close
          end
        end
      end
      spawn { accept_streams }

      loop do
        request = @http.accept
        answer = @conversation.authorize(request.method, request.protocol, request.path, request.headers,
          exporter, request.stream.id)
        request.respond(answer.status, answer.headers)
        case answer
        in SSH3::Accepted
          @logged_in.close
          touch
          spawn { watch(request.stream) }
          spawn { watch_idle(idle_timeout) } if idle_timeout > Time::Span.zero
        in SSH3::Rejected
          request.stream.close
          if answer.close
            @http.close
            break
          end
        end
      end
    rescue ex : IO::Error
      logger.debug("Connection over HTTP/3 from {} ended: {}", @peer, ex.message)
    ensure
      @conversation.close
      close
    end

    # The stream of the accepted request stays open as long as the client is
    # there: its end is the end of everything (RFC 9220).
    private def watch(stream : QUIC::Stream) : Nil
      buffer = Bytes.new(1024)
      # Nothing is to come on it. What does is dropped.
      while stream.read(buffer) > 0
      end
      logger.debug("The client {} has ended its request", @peer)
    rescue IO::Error
    ensure
      @conversation.close
      close
    end

    private def watch_idle(idle : Time::Span) : Nil
      loop do
        remaining = idle - (Time.instant - @last_activity)
        if remaining <= Time::Span.zero
          logger.info("Idle timeout, closed connection from {}", @peer)
          close
          break
        end
        select
        when @ended.receive?
          break
        when timeout(remaining)
        end
      end
    end

    private def accept_streams : Nil
      loop do
        type, stream = @http.accept_stream
        spawn { serve(type, stream) }
      end
    rescue IO::Error
    end

    private def serve(type : UInt64, stream : QUIC::Stream) : Nil
      unless type == Wire::SIGNAL
        stream.reset(QUIC::HTTP3::ErrorCode::RequestRejected.value)
        stream.stop_reading(QUIC::HTTP3::ErrorCode::RequestRejected.value)
        return
      end
      @conversation.accept(Replayed.new(stream, QUIC::Writer.build(&.varint(type)), self))
    rescue ex
      logger.error("Channel over HTTP/3 from #{@peer} failed", exception: ex)
      stream.close rescue nil
    end
  end
end
