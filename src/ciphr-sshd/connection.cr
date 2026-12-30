require "ciphr-ssh/public_key"
require "ciphr-ssh/transport"
require "log4cr"
require "./session"

module Ciphr::SSHD
  # Authenticates the client of one connection (RFC 4252) and runs its sessions
  # (RFC 4254).
  #
  # :nodoc:
  class Connection
    include Log4cr::Loggable

    alias Authenticator = String, SSH::PublicKey -> Bool
    alias Handler = Session -> Nil

    # Failed authentication requests, as recommended by RFC 4252.
    MAX_FAILURES = 20

    MAX_SESSIONS = 10

    # Environment variables per session.
    MAX_VARIABLES = 20

    # Reason codes of a rejected channel (RFC 4254, section 5.1).
    private UNKNOWN_CHANNEL_TYPE = 3
    private RESOURCE_SHORTAGE    = 4

    # Reason code of a rejected connection (RFC 4253, section 11.1).
    private TOO_MANY_CONNECTIONS = 12_u32

    # Tracks open connections and sessions across a `Server`.
    #
    # :nodoc:
    class Limits
      @mutex = Mutex.new
      @connections = 0
      @user_connections = Hash(String, Int32).new(0)
      @sessions = 0

      def initialize(
        @max_connections : -> Int32,
        @max_connections_per_user : -> Int32?,
        @max_sessions : -> Int32,
      )
      end

      def acquire_connection(user : String) : Bool
        @mutex.synchronize do
          return false if @connections >= @max_connections.call
          if per_user = @max_connections_per_user.call
            return false if @user_connections[user] >= per_user
          end
          @connections += 1
          @user_connections[user] += 1
          true
        end
      end

      def release_connection(user : String) : Nil
        @mutex.synchronize do
          @connections -= 1
          count = @user_connections[user] - 1
          count <= 0 ? @user_connections.delete(user) : (@user_connections[user] = count)
        end
      end

      def acquire_session : Bool
        @mutex.synchronize do
          return false if @sessions >= @max_sessions.call
          @sessions += 1
          true
        end
      end

      def release_sessions(count : Int32 = 1) : Nil
        return if count <= 0
        @mutex.synchronize { @sessions -= count }
      end
    end

    getter? authenticated = false

    # Closed after the login, or when the connection ends before.
    getter login_ended = ::Channel(Nil).new

    # Closed when the connection ends.
    getter ended = ::Channel(Nil).new

    @sessions = {} of UInt32 => ChannelSession
    @running_handlers = Set(UInt32).new
    @connection_ended = false
    @sessions_mutex = Mutex.new
    @next_id = 0_u32

    def initialize(
      @transport : SSH::Transport, @authenticator : Authenticator, @handler : Handler,
      @terminals : Bool = false, @subsystems : Enumerable(String) = [] of String,
      *, @peer : String = "unknown", @limits : Limits? = nil,
    )
    end

    # Returns when the connection ends.
    def run : Nil
      acquired_user = nil
      @transport.handshake
      user, key = authenticate
      acquired_user = user
      @login_ended.close
      logger.info("Accepted {} for {} from {}", key.fingerprint, user.inspect, @peer)
      loop { dispatch(@transport.read, user, key) }
    rescue SSH::Disconnected
    rescue ex : SSH::ProtocolError
      logger.info("Protocol error from {}: {}", @peer, ex.message)
      begin
        @transport.disconnect(ex.reason, ex.message || "")
      rescue IO::Error
      end
    rescue ex : IO::Error
      logger.debug("Connection from {} lost: {}", @peer, ex.message)
    ensure
      @login_ended.close
      @ended.close
      @transport.close
      logger.info("Disconnected {} from {}", acquired_user.inspect, @peer) if acquired_user
      sessions, released = @sessions_mutex.synchronize do
        @connection_ended = true
        current = @sessions.values
        removed = 0
        @sessions.reject! do |id, _|
          done = !@running_handlers.includes?(id)
          removed += 1 if done
          done
        end
        {current, removed}
      end
      sessions.each(&.receive_close)
      @limits.try &.release_sessions(released)
      @limits.try &.release_connection(acquired_user) if acquired_user
    end

    private def authenticate : {String, SSH::PublicKey}
      failures = 0
      loop do
        message = @transport.read
        reader = SSH::Reader.new(message[1..])
        case message[0]
        when SSH::Message::SERVICE_REQUEST
          service = reader.text
          raise SSH::ProtocolError.new("unknown service") unless service == "ssh-userauth"
          @transport.reply(SSH::Writer.build(SSH::Message::SERVICE_ACCEPT, &.string(service)))
        when SSH::Message::USERAUTH_REQUEST
          user = reader.text
          raise SSH::ProtocolError.new("unknown service") unless reader.text == "ssh-connection"
          key, signed = check_public_key(user, reader)

          if key && signed
            if limits = @limits
              unless limits.acquire_connection(user)
                logger.info("Too many connections, rejected {} from {}", user.inspect, @peer)
                begin
                  @transport.disconnect(TOO_MANY_CONNECTIONS, "too many connections")
                rescue IO::Error
                end
                raise SSH::Disconnected.new
              end
            end
            @authenticated = true
            @transport.reply(Bytes[SSH::Message::USERAUTH_SUCCESS])
            return {user, key}
          elsif key.nil?
            failures += 1
            if failures > MAX_FAILURES
              raise SSH::ProtocolError.new("too many authentication failures", SSH::ProtocolError::NO_MORE_AUTH)
            end
            @transport.reply(SSH::Writer.build(SSH::Message::USERAUTH_FAILURE) do |w|
              w.string("publickey")
              w.bool(false)
            end)
          end
        when .>=(80)
          raise SSH::ProtocolError.new("not authenticated")
        else
          @transport.unimplemented
        end
      end
    end

    # Handles the rest of an authentication request. Returns the key if the user
    # may log in with it, and whether the request was signed. If not, the client
    # has been told to sign.
    private def check_public_key(user : String, reader : SSH::Reader) : {SSH::PublicKey?, Bool}
      rejected = {nil, false}
      return rejected unless reader.text == "publickey"

      signed = reader.bool
      algorithm = reader.text
      blob = reader.string
      unless algorithm == SSH::PublicKey::ED25519
        logger.info("Rejected a key of the type {} for {} from {}", algorithm.inspect, user.inspect, @peer)
        return rejected
      end

      key = begin
        SSH::PublicKey.new(blob)
      rescue SSH::InvalidKey
        return rejected
      end

      if signed
        signature = reader.string
        message = SSH::Writer.build do |w|
          w.string(@transport.session_id)
          w.byte(SSH::Message::USERAUTH_REQUEST)
          w.string(user)
          w.string("ssh-connection")
          w.string("publickey")
          w.bool(true)
          w.string(algorithm)
          w.string(blob)
        end
        unless key.verify(message, signature)
          logger.warn("Wrong signature of {} for {} from {}", key.fingerprint, user.inspect, @peer)
          return rejected
        end
      end

      unless @authenticator.call(user, key)
        logger.info("Rejected {} for {} from {}", key.fingerprint, user.inspect, @peer)
        return rejected
      end

      unless signed
        @transport.reply(SSH::Writer.build(SSH::Message::USERAUTH_PK_OK) do |w|
          w.string(algorithm)
          w.string(blob)
        end)
      end
      {key, signed}
    end

    private def dispatch(message : Bytes, user : String, key : SSH::PublicKey) : Nil
      reader = SSH::Reader.new(message[1..])
      case message[0]
      when SSH::Message::USERAUTH_REQUEST
        # To be ignored after the authentication
      when SSH::Message::GLOBAL_REQUEST
        reader.string
        @transport.reply(Bytes[SSH::Message::REQUEST_FAILURE]) if reader.bool
      when SSH::Message::CHANNEL_OPEN
        open_channel(reader, user, key)
      when SSH::Message::CHANNEL_WINDOW_ADJUST
        session(reader).receive_window_adjust(reader.uint32)
      when SSH::Message::CHANNEL_DATA
        session(reader).receive(reader.string)
      when SSH::Message::CHANNEL_EXTENDED_DATA
        session = session(reader)
        reader.uint32
        session.discard(reader.string)
      when SSH::Message::CHANNEL_EOF
        session(reader).receive_eof
      when SSH::Message::CHANNEL_CLOSE
        close_channel(reader)
      when SSH::Message::CHANNEL_REQUEST
        id = reader.uint32
        handle_request(id, session(id), reader)
      else
        @transport.unimplemented
      end
    end

    private def open_channel(reader : SSH::Reader, user : String, key : SSH::PublicKey) : Nil
      type = reader.text
      peer_id = reader.uint32
      window = reader.uint32
      max_packet_size = reader.uint32

      return reject_channel(peer_id, UNKNOWN_CHANNEL_TYPE, "unknown channel type") unless type == "session"

      session = ChannelSession.new(@transport, peer_id, user, key, window, max_packet_size)
      id = @sessions_mutex.synchronize do
        next nil if @connection_ended || @sessions.size >= MAX_SESSIONS
        next nil if (limits = @limits) && !limits.acquire_session
        allocated = @next_id
        @next_id &+= 1
        @sessions[allocated] = session
        allocated
      end
      return reject_channel(peer_id, RESOURCE_SHORTAGE, "too many sessions") unless id

      @transport.reply(SSH::Writer.build(SSH::Message::CHANNEL_OPEN_CONFIRMATION) do |w|
        w.uint32(peer_id)
        w.uint32(id)
        w.uint32(ChannelSession::WINDOW_SIZE)
        w.uint32(ChannelSession::MAX_DATA_SIZE)
      end)
    end

    private def reject_channel(peer_id : UInt32, reason : Int32, description : String) : Nil
      @transport.reply(SSH::Writer.build(SSH::Message::CHANNEL_OPEN_FAILURE) do |w|
        w.uint32(peer_id)
        w.uint32(reason)
        w.string(description)
        w.string("")
      end)
    end

    private def close_channel(reader : SSH::Reader) : Nil
      id = reader.uint32
      session = session(id)
      session.receive_close
      removed = @sessions_mutex.synchronize do
        !@running_handlers.includes?(id) && !@sessions.delete(id).nil?
      end
      @limits.try &.release_sessions if removed
      spawn { session.finish } unless session.started?
    end

    private def handle_request(id : UInt32, session : ChannelSession, reader : SSH::Reader) : Nil
      type = reader.text
      wants_reply = reader.bool

      accepted = !session.started? && case type
      when "exec"
        session.start(reader.text)
        true
      when "shell"
        session.start(nil)
        true
      when "subsystem"
        name = reader.text
        known = @subsystems.includes?(name)
        session.start(nil, name) if known
        known
      when "pty-req"
        # Without a terminal, the client echoes and edits lines itself.
        session.open_terminal(SSH::Terminal.new(reader.text, reader.uint32, reader.uint32)) if @terminals
        @terminals
      when "env"
        name, value = reader.text, reader.text
        allowed = (name == "LANG" || name.starts_with?("LC_")) && session.env.size < MAX_VARIABLES
        session.env[name] = value if allowed
        allowed
      else
        false
      end
      session.resize(reader.uint32, reader.uint32) if type == "window-change"

      session.reply(accepted) if wants_reply
      if accepted && session.started?
        should_run = @sessions_mutex.synchronize do
          if @sessions[id]?.same?(session)
            @running_handlers.add(id)
            true
          else
            false
          end
        end
        spawn { run_handler(id, session) } if should_run
      end
    end

    private def run_handler(id : UInt32, session : ChannelSession) : Nil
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
      removed = @sessions_mutex.synchronize do
        @running_handlers.delete(id)
        (@connection_ended || session.close_received?) && !@sessions.delete(id).nil?
      end
      @limits.try &.release_sessions if removed
    end

    private def session(reader : SSH::Reader) : ChannelSession
      session(reader.uint32)
    end

    private def session(id : UInt32) : ChannelSession
      @sessions_mutex.synchronize { @sessions[id]? } || raise SSH::ProtocolError.new("unknown channel")
    end
  end
end
