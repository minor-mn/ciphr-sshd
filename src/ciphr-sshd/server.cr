require "log4cr"
require "socket"
require "./connection"
require "./server_transport"

module Ciphr::SSHD
  # An SSH server for clients with Ed25519 keys.
  #
  # ```
  # server = Ciphr::SSHD::Server.new(host_key) # a Ciphr::SSH::HostKey
  #
  # server.authenticate do |user, key|
  #   user == "me" && key == my_key
  # end
  #
  # server.handle do |session|
  #   session.puts "You sent: #{session.command}"
  # end
  #
  # server.listen("127.0.0.1", 2222)
  # ```
  class Server
    include Log4cr::Loggable

    # Time for clients to authenticate.
    LOGIN_TIMEOUT = 2.minutes

    # Connections that have not logged in yet. A further one ends the oldest, so
    # that nobody can use up the open files of the process and keep others out.
    MAX_LOGINS = 100

    # Clients that vanish are noticed after 15 minutes without a sign of life,
    # but a computer may sleep for a while.
    private KEEPALIVE_IDLE     = 5 * 60
    private KEEPALIVE_INTERVAL = 60
    private KEEPALIVE_COUNT    = 10

    @authenticator : Connection::Authenticator?
    @handler : Connection::Handler?
    @listener : TCPServer?

    # The oldest first
    @logins = [] of {ServerTransport, Connection}
    @logins_mutex = Mutex.new
    @limits : Connection::Limits?

    # Whether clients may request a terminal. They then send each key as it is
    # typed and leave echo and line editing to the block of `#handle`.
    property? terminals = false

    # The names of the subsystems that clients may request, like `sftp`. See
    # `Session#subsystem`.
    property subsystems = [] of String

    # Maximum number of authenticated connections at the same time.
    property max_connections = 10

    # Maximum number of authenticated connections per user, or `nil` for no
    # separate per-user limit.
    property max_connections_per_user : Int32? = nil

    # Maximum number of open sessions across all connections at the same time.
    property max_sessions = 20

    # Time without traffic after which an authenticated connection is closed, or
    # `nil` for no limit.
    property idle_timeout : Time::Span? = nil

    # Clients remember the public key of *host_key*, so keep it.
    def initialize(@host_key : SSH::HostKey)
      @limits = Connection::Limits.new(
        -> { @max_connections },
        -> { @max_connections_per_user },
        -> { @max_sessions },
      )
    end

    # Sets the block that decides whether *user* may log in with a key. The
    # server itself verifies that the client owns the key.
    #
    # The block may be called several times per login.
    def authenticate(&block : String, SSH::PublicKey -> Bool) : Nil
      @authenticator = block
    end

    # Sets the block that runs each command or shell, in its own fiber. The
    # session ends when it returns.
    def handle(&block : Session -> _) : Nil
      @handler = Connection::Handler.new { |session| block.call(session); nil }
    end

    # Accepts connections until `#close` is called.
    def listen(host : String, port : Int) : Nil
      listen(TCPServer.new(host, port))
    end

    # :ditto:
    def listen(listener : TCPServer) : Nil
      authenticator = @authenticator || raise ArgumentError.new("no authenticate block")
      handler = @handler || raise ArgumentError.new("no handle block")
      @listener = listener

      loop do
        begin
          socket = listener.accept? || break
        rescue ex : IO::Error
          # For example too many open files
          logger.error("Cannot accept a connection", exception: ex)
          sleep 0.1.seconds
          next
        end
        spawn serve(socket, authenticator, handler)
      end
    end

    # Stops accepting connections. Open ones continue.
    def close : Nil
      @listener.try &.close
    end

    private def serve(socket : TCPSocket, authenticator, handler) : Nil
      socket.tcp_nodelay = true
      socket.keepalive = true
      socket.tcp_keepalive_idle = KEEPALIVE_IDLE
      socket.tcp_keepalive_interval = KEEPALIVE_INTERVAL
      socket.tcp_keepalive_count = KEEPALIVE_COUNT
      transport = ServerTransport.new(socket, @host_key)
      peer = socket.remote_address.to_s
      connection = Connection.new(transport, authenticator, handler, terminals?, subsystems, peer: peer, limits: @limits)

      watch_connection(transport, connection, peer)
      connection.run
    rescue ex
      logger.error("Connection failed", exception: ex)
      socket.close
    end

    private def watch_connection(transport : ServerTransport, connection : Connection, peer : String) : Nil
      oldest = @logins_mutex.synchronize do
        @logins << {transport, connection}
        @logins.shift if @logins.size > MAX_LOGINS
      end
      if oldest && !oldest[1].authenticated?
        logger.info("Too many connections without a login, closed the oldest")
        oldest[0].close
      end

      spawn do
        select
        when connection.login_ended.receive?
        when timeout(LOGIN_TIMEOUT)
          transport.close
        end
        @logins_mutex.synchronize { @logins.reject! { |_, other| other.same?(connection) } }

        if (idle = @idle_timeout) && connection.authenticated?
          watch_idle(transport, connection, idle, peer)
        end
      end
    end

    private def watch_idle(transport : ServerTransport, connection : Connection, idle : Time::Span, peer : String) : Nil
      loop do
        elapsed = Time.instant - transport.last_activity
        remaining = idle - elapsed
        if remaining <= Time::Span.zero
          logger.info("Idle timeout, closed connection from {}", peer)
          transport.close
          break
        end

        select
        when connection.ended.receive?
          break
        when timeout(remaining)
        end
      end
    end
  end
end
