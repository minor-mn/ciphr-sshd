require "base64"
require "http/headers"
require "json"
require "log4cr"
require "uri"
require "ciphr-ssh/ssh3/v0_1_7"
require "ciphr-ssh/wire"
require "./connection"
require "./session"

module Ciphr::SSHD
  # SSH over HTTP/3, as the program ssh3 has it in its version 0.1.7: what
  # happens on the connection of one client, without the connection itself.
  #
  # The layer for HTTP/3 calls `Conversation#authorize` for each request with
  # the method CONNECT, `Conversation#accept` for each stream that the client
  # opens after its request was accepted, and `Conversation#close` at the end.
  #
  # :nodoc:
  module SSH3
    private alias Wire = SSH::SSH3::V0_1_7

    # The name of this server in the header `server`.
    SOFTWARE = Wire::HALF_CLOSE_SERVER

    # In a request without `authorization`: a public key as Base64, to ask
    # whether the user may log in with it. In the answer: `ok` or `rejected`.
    # A client may so find the key to ask a passphrase for.
    PROBE_HEADER   = "ssh-pubkey-probe"
    PROBE_OK       = "ok"
    PROBE_REJECTED = "rejected"

    # Requests without a login, as for connections over TCP.
    MAX_FAILURES = Connection::MAX_FAILURES

    MAX_SESSIONS = Connection::MAX_SESSIONS

    # Questions about a key on one connection. Each reads the keys of the user,
    # also when the answer is `ok`. Further ones count as failures.
    MAX_PROBES = 32

    # The most bytes of a token. Those of ssh3 have about 350.
    MAX_TOKEN_SIZE = 4096

    # Reason codes of a rejected channel, as in RFC 4254, section 5.1.
    UNKNOWN_CHANNEL_TYPE = 3_u64
    RESOURCE_SHORTAGE    = 4_u64

    # Returns the keys that a user may log in with. A token does not tell which
    # key has signed it.
    alias Keys = String -> Array(SSH::PublicKey)

    # The answer to a request: the status and the headers to send. After
    # `Accepted`, the client opens streams for its channels. With *close*, the
    # connection is to be ended after the answer.
    record Accepted, headers : HTTP::Headers do
      def status : Int32
        200
      end
    end

    record Rejected, status : Int32, headers : HTTP::Headers, close : Bool = false

    # One client over HTTP/3, from its requests to the end of its connection.
    class Conversation
      include Log4cr::Loggable

      # An empty string before the login
      getter user = ""

      getter? authenticated = false

      @key : SSH::PublicKey?
      @failures = 0
      @probes = 0
      @stream = 0_u64
      @sessions = [] of StreamSession
      @mutex = Mutex.new
      @closed = false

      def initialize(@authenticator : Connection::Authenticator, @keys : Keys, @handler : Connection::Handler,
                     @terminals : Bool = false, @subsystems : Enumerable(String) = [] of String,
                     *, @limits : Connection::Limits, @peer : String = "unknown", @path : String = Wire::DEFAULT_PATH)
      end

      # Decides about a request. *target* is its path with the query, *stream*
      # the number of its stream, and *exporter* what the TLS connection gives
      # for `EXPORTER_LABEL`.
      #
      # Requests of one connection may arrive at the same time: they are decided
      # one after the other, so that only one can log in.
      def authorize(method : String, protocol : String, target : String, headers : HTTP::Headers,
                    exporter : Bytes, stream : UInt64, now : Time = Time.utc) : Accepted | Rejected
        @mutex.synchronize { decide(method, protocol, target, headers, exporter, stream, now) }
      end

      private def decide(method : String, protocol : String, target : String, headers : HTTP::Headers,
                         exporter : Bytes, stream : UInt64, now : Time) : Accepted | Rejected
        answer = HTTP::Headers.new
        Wire.add_version(answer, Wire::Side::Server, SOFTWARE, VERSION)
        uri = parse(target)
        return Rejected.new(404, answer) unless uri.path == @path
        return Rejected.new(403, answer) unless Wire.read_version(headers, Wire::Side::Client).supported?
        # One login per connection
        return Rejected.new(400, answer) if authenticated?

        answer["www-authenticate"] = "Bearer"
        user = uri.query_params.fetch(Wire::USER_PARAMETER, "")
        authorization = headers.fetch("authorization", "")
        if !authorization.empty?
          token = authorization.lchop("Bearer ")
          keys = user.empty? || token == authorization ? [] of SSH::PublicKey : @keys.call(user)
          keys.each do |key|
            next unless signed?(token, key, user, exporter, now) && @authenticator.call(user, key)
            return accept(method, protocol, user, key, stream, answer)
          end
          logger.info("Rejected a token for {} from {}", user.inspect, @peer)
        elsif headers.has_key?(PROBE_HEADER)
          @probes += 1
          if !user.empty? && @probes <= MAX_PROBES && probe(headers[PROBE_HEADER], user)
            # Not a failure: the client now asks for the passphrase.
            answer[PROBE_HEADER] = PROBE_OK
            return Rejected.new(401, answer)
          end
          answer[PROBE_HEADER] = PROBE_REJECTED
        end

        @failures += 1
        if @failures > MAX_FAILURES
          logger.info("Too many authentication failures from {}", @peer)
          return Rejected.new(401, answer, close: true)
        end
        Rejected.new(401, answer)
      end

      # Runs the channel of a stream that the client has opened, and returns
      # when it has ended. Closes *stream*.
      def accept(stream : IO) : Nil
        header = Wire.read_channel_header(stream)
        unless authenticated? && header.conversation == @stream
          raise SSH::ProtocolError.new("a channel without a login")
        end
        unless header.type == "session"
          return refuse(stream, UNKNOWN_CHANNEL_TYPE, "unknown channel type")
        end

        key = @key || raise SSH::ProtocolError.new("a channel without a login")
        session = StreamSession.new(stream, user, key, header.max_packet_size)
        return refuse(stream, RESOURCE_SHORTAGE, "too many sessions") unless add(session)
        begin
          run(stream, session)
        ensure
          remove(session)
        end
      rescue ex : SSH::ProtocolError
        logger.info("Protocol error from {}: {}", @peer, ex.message)
        stream.close rescue nil
      rescue ex : IO::Error
        logger.debug("Stream from {} lost: {}", @peer, ex.message)
        stream.close rescue nil
      end

      # To be called when the connection has ended.
      def close : Nil
        sessions = @mutex.synchronize do
          return if @closed
          @closed = true
          @sessions.dup
        end
        sessions.each(&.receive_close)
        if authenticated?
          @limits.release_connection(user)
          logger.info("Disconnected {} from {}", user.inspect, @peer)
        end
      end

      private def parse(target : String) : URI
        URI.parse(target)
      rescue URI::Error
        URI.new
      end

      # After the login, as ssh3 does. With the lock of `#authorize`.
      private def accept(method : String, protocol : String, user : String, key : SSH::PublicKey,
                         stream : UInt64, answer : HTTP::Headers) : Accepted | Rejected
        answer.delete("www-authenticate")
        return Rejected.new(400, answer) unless method == "CONNECT" && protocol == Wire::PROTOCOL
        unless @limits.acquire_connection(user)
          logger.info("Too many connections, rejected {} from {}", user.inspect, @peer)
          return Rejected.new(503, answer, close: true)
        end
        if @closed
          @limits.release_connection(user)
          return Rejected.new(503, answer, close: true)
        end

        @user = user
        @key = key
        @stream = stream
        @authenticated = true
        logger.info("Accepted {} for {} from {} over HTTP/3", key.fingerprint, user.inspect, @peer)
        Accepted.new(answer)
      end

      # Whether *token*, a JSON Web Token (RFC 7519), is for this connection and
      # signed with *key*.
      private def signed?(token : String, key : SSH::PublicKey, user : String, exporter : Bytes, now : Time) : Bool
        return false unless key.type == SSH::PublicKey::ED25519 && token.bytesize <= MAX_TOKEN_SIZE
        parts = token.split('.')
        return false unless parts.size == 3 && algorithm(String.new(Base64.decode(parts[0]))) == "EdDSA"
        return false unless Wire.claims_valid?(String.new(Base64.decode(parts[1])), user, exporter, now)

        signature = Base64.decode(parts[2])
        encoded = SSH::Writer.build do |writer|
          writer.string(SSH::PublicKey::ED25519)
          writer.string(signature)
        end
        key.verify("#{parts[0]}.#{parts[1]}".to_slice, encoded)
      rescue Base64::Error
        false
      end

      private def algorithm(header : String) : String
        result = ""
        parser = JSON::PullParser.new(header)
        parser.read_object do |name|
          if name == "alg" && parser.kind.string?
            result = parser.read_string
          else
            parser.skip
          end
        end
        result
      rescue JSON::ParseException
        ""
      end

      private def probe(value : String, user : String) : Bool
        key = SSH::PublicKey.new(Base64.decode(value))
        # Only keys that a token is tried with
        key.type == SSH::PublicKey::ED25519 && @keys.call(user).includes?(key) && @authenticator.call(user, key)
      rescue Base64::Error | SSH::InvalidKey
        false
      end

      private def add(session : StreamSession) : Bool
        @mutex.synchronize do
          return false if @closed || @sessions.size >= MAX_SESSIONS || !@limits.acquire_session
          @sessions << session
          true
        end
      end

      private def remove(session : StreamSession) : Nil
        @mutex.synchronize { @sessions.delete(session) }
        @limits.release_sessions
      end

      private def refuse(stream : IO, reason : UInt64, message : String) : Nil
        Wire.write_message(stream, Wire::Failure.new(reason, message))
        stream.flush
        stream.close
      end

      private def run(stream : IO, session : StreamSession) : Nil
        session.send(Wire::Confirmation.new)
        handler = ::Channel(Nil).new(1)
        begin
          loop do
            case message = Wire.read_message(stream)
            in Wire::EndOfStream
              # The end of the input. The command goes on.
              session.receive_eof
              break
            in Wire::Data
              session.receive(message.bytes) if message.type == 0
            in Wire::Request
              spawn { run_handler(session, handler) } if request(session, message.body)
            in Wire::Confirmation, Wire::Failure
            end
          end
        rescue ex : SSH::ProtocolError
          logger.info("Protocol error from {}: {}", @peer, ex.message)
          give_up(stream, session)
        rescue IO::Error
          # The client is gone, or the session has ended.
          give_up(stream, session)
        end

        # Not before the handler has returned: the session counts against the
        # limits as long as its command runs.
        if session.started?
          handler.receive
        else
          session.finish
        end
      end

      # Tells the session that the client is gone, and gives up its stream at
      # once, also for a handler that waits to write to it, if it is one that
      # can be given up. Not after the end of the session: then the stream
      # still has its last output to send.
      private def give_up(stream : IO, session : StreamSession) : Nil
        return if session.finished?
        session.receive_close
        if stream.responds_to?(:abort)
          stream.abort
        else
          stream.close
        end
      rescue IO::Error
      end

      # Returns whether to start the handler.
      private def request(session : StreamSession, body : Wire::RequestBody) : Bool
        case body
        in Wire::Exec
          return false if session.started?
          session.start(body.command)
          true
        in Wire::Shell
          return false if session.started?
          session.start(nil)
          true
        in Wire::Subsystem
          return false if session.started?
          # There is no answer to a request, so the session ends.
          raise SSH::ProtocolError.new("unknown subsystem") unless @subsystems.includes?(body.name)
          session.start(nil, body.name)
          true
        in Wire::Pty
          # Without a terminal, the client echoes and edits lines itself.
          if @terminals && !session.started?
            session.open_terminal(SSH::Terminal.new(body.term, number(body.columns), number(body.rows)))
          end
          false
        in Wire::WindowChange
          session.resize(number(body.columns), number(body.rows))
          false
        in Wire::Signal, Wire::ExitStatus, Wire::ExitSignal
          false
        end
      end

      private def number(value : UInt64) : UInt32
        Math.min(value, UInt32::MAX.to_u64).to_u32
      end

      private def run_handler(session : StreamSession, done : ::Channel(Nil)) : Nil
        begin
          @handler.call(session)
        rescue ex : IO::Error
          # Usually because the client is gone
          logger.debug("I/O error in a session", exception: ex)
          session.exit_status = 1
        rescue ex
          logger.error("Unhandled exception in a session", exception: ex)
          session.exit_status = 1
        end
        session.finish
      ensure
        done.send(nil)
      end
    end

    # A `Session` in a stream of HTTP/3.
    class StreamSession < Session
      include IO::Buffered

      # Parts of the input that may wait for the command. More wait in the
      # stream, which the client can then not fill further.
      private INPUT = 16

      # Room for the type and the sizes in a message with data
      private OVERHEAD = 16

      getter stderr : IO { ErrorOutput.new(self) }

      @input = ::Channel(Bytes).new(INPUT)
      @rest = Bytes.empty
      @write_mutex = Mutex.new
      @mutex = Mutex.new
      @on_close : (->)?
      @gone = false
      @finished = false
      @chunk : Int32

      def initialize(@stream : IO, user : String, public_key : SSH::PublicKey, max_packet_size : UInt64)
        super(user, public_key)
        @chunk = Math.max(Math.min(max_packet_size, Wire::MAX_PACKET_SIZE).to_i - OVERHEAD, 1)
        # As over TCP: what is written is sent at once.
        self.sync = true
      end

      def on_close(&block : ->) : Nil
        gone = @mutex.synchronize do
          @on_close = block
          @gone
        end
        block.call if gone
      end

      # Takes data from the client. Waits while the command does not read.
      def receive(data : Bytes) : Nil
        @input.send(data) unless data.empty?
      rescue ::Channel::ClosedError
      end

      # The client has ended its input.
      def receive_eof : Nil
        @input.close
      end

      # The client is gone.
      def receive_close : Nil
        callback = @mutex.synchronize do
          next if @gone || @finished
          @gone = true
          @on_close
        end
        @input.close
        spawn { callback.call } if callback
      end

      # Whether the handler has returned and the exit status was sent.
      def finished? : Bool
        @mutex.synchronize { @finished }
      end

      # Sends *message*. Raises `IO::Error` once the session is over.
      def send(message : Wire::Message) : Nil
        buffer = IO::Memory.new
        Wire.write_message(buffer, message)
        @write_mutex.synchronize do
          raise IO::Error.new("the session is over") if @mutex.synchronize { @finished || @gone }
          @stream.write(buffer.to_slice)
          @stream.flush
        end
      end

      # Sends the output of the command in messages that the client takes.
      def send_data(data : Bytes, type : UInt64) : Nil
        until data.empty?
          part = data[0, Math.min(data.size, @chunk)]
          send(Wire::Data.new(part, type))
          data += part.size
        end
      end

      # Ends the session after the handler returned: the client gets the exit
      # status, and then the end of the stream.
      def finish : Nil
        begin
          flush
        rescue IO::Error
          # Also when the handler has closed the session
        end
        begin
          body = exit_signal.empty? ? Wire::ExitStatus.new(exit_status.to_u32!.to_u64) : Wire::ExitSignal.new(exit_signal, false, "")
          send(Wire::Request.new(body))
        rescue IO::Error
        end
        # After a message that is being sent, and with the lock of `@gone`
        @write_mutex.synchronize { @mutex.synchronize { @finished = true } }
        @input.close
        @stream.close
      rescue IO::Error
        # The connection is gone.
      end

      private def unbuffered_read(slice : Bytes) : Int32
        if @rest.empty?
          @rest = @input.receive? || return 0
        end
        size = Math.min(slice.size, @rest.size)
        @rest[0, size].copy_to(slice)
        @rest += size
        size
      end

      private def unbuffered_write(slice : Bytes) : Nil
        send_data(slice, 0_u64)
      end

      private def unbuffered_flush : Nil
      end

      # The stream is closed when the handler returns.
      private def unbuffered_close : Nil
      end

      private def unbuffered_rewind : Nil
        raise IO::Error.new("cannot rewind a session")
      end

      private class ErrorOutput < IO
        def initialize(@session : StreamSession)
        end

        def read(slice : Bytes) : Int32
          raise IO::Error.new("not opened for reading")
        end

        def write(slice : Bytes) : Nil
          @session.send_data(slice, Wire::STDERR)
        end
      end
    end
  end
end
