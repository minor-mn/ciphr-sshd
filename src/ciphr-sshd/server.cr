require "log4cr"
require "socket"
require "./connection"
require "./server_transport"
require "./ssh3"
require "./certificate"
require "./http3"
require "ciphr-tls/certificate"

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
    @keys : SSH3::Keys?
    @listener : TCPServer?
    @http3 : QUIC::Server?
    @self_signed = [] of Bytes

    # The clients over HTTP/3 that have not logged in yet, the oldest first
    @http3_logins = [] of HTTP3
    @identity_failed = Time::Span.zero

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

    # Sets the block that returns the keys that *user* may log in with, for
    # clients over HTTP/3. They do not tell which key they have, so that the
    # server tries these. The block of `#authenticate` is asked about each, too.
    def authorized_keys(&block : String -> Array(SSH::PublicKey)) : Nil
      @keys = block
    end

    # The name in the certificate that the server signs itself. Clients of ssh3
    # ask for it.
    SELF_SIGNED_NAME = "selfsigned.ssh3"

    # Returns the certificates and the key for TLS, for each new connection
    # over HTTP/3: those of *configured*, or else a certificate for the host
    # key that is the same each time, so that clients can remember it.
    #
    # :nodoc:
    def tls_identity(configured : Certificate = Certificate.none) : {Array(Bytes), P256::PrivateKey}
      return {configured.chain, P256::PrivateKey.new(configured.key)} unless configured.empty?
      key = P256::PrivateKey.new(@host_key.to_slice)
      @self_signed = [TLS::Certificate.self_signed(key, [SELF_SIGNED_NAME])] if @self_signed.empty?
      {@self_signed, key}
    end

    # Returns what handles the requests and the streams of one client over
    # HTTP/3, with the limits of this server. Connections over TCP are not
    # affected by what happens there.
    #
    # :nodoc:
    def conversation(peer : String) : SSH3::Conversation
      authenticator = @authenticator || raise ArgumentError.new("no authenticate block")
      handler = @handler || raise ArgumentError.new("no handle block")
      keys = @keys || raise ArgumentError.new("no authorized_keys block")
      limits = @limits || raise ArgumentError.new("no limits")
      SSH3::Conversation.new(authenticator, keys, handler, terminals?, subsystems, limits: limits, peer: peer)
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

    # Stops accepting connections. Open ones over TCP continue, those over
    # HTTP/3 end with their socket.
    def close : Nil
      @listener.try &.close
      @http3.try &.close
    end

    # Takes clients over HTTP/3 on *socket* until `#close` is called, beside
    # those of `#listen`: nothing that happens here ends or refuses a
    # connection over TCP, and the connections over TCP do not count against
    # those that have not logged in here.
    #
    # The block returns the certificate for each new client, see
    # `Config.certificate`. Without one, the server signs a certificate
    # itself. If the block raises, that client gets no answer.
    #
    # Raises `IO::Error` if the CPU has no AES, which QUIC needs.
    def listen_http3(socket : UDPSocket, &certificate : -> Certificate) : Nil
      raise ArgumentError.new("no authorized_keys block") unless @keys
      conversation("unknown") # raises without the other blocks
      # Room for those that have logged in, those that have not, and as many
      # whose handshake is not complete: these are gone after ten seconds.
      quic = QUIC::Server.new(socket, [QUIC::HTTP3::PROTOCOL], 2 * MAX_LOGINS + max_connections) do
        identity(certificate)
      end
      @http3 = quic
      loop do
        connection = begin
          quic.accept
        rescue IO::Error
          break
        end
        spawn serve_http3(quic, connection)
      end
    end

    # :ditto:
    def listen_http3(socket : UDPSocket) : Nil
      listen_http3(socket) { Certificate.none }
    end

    private def identity(certificate : -> Certificate) : {Array(Bytes), P256::PrivateKey}
      tls_identity(certificate.call)
    rescue ex
      # Not for each packet of each client
      now = Time.instant - STARTED
      if @identity_failed == Time::Span.zero || now - @identity_failed > 1.minute
        @identity_failed = now
        logger.error("No certificate for HTTP/3, clients over TCP are not affected", exception: ex)
      end
      raise ex
    end

    private STARTED = Time.instant

    private def serve_http3(quic : QUIC::Server, connection : QUIC::Connection) : Nil
      peer = begin
        quic.address(connection).to_s
      rescue IO::Error
        "unknown"
      end
      http = HTTP3.new(connection, conversation(peer), peer)
      watch_http3(http)
      begin
        http.run(LOGIN_TIMEOUT, @idle_timeout || Time::Span.zero)
      ensure
        @logins_mutex.synchronize { @http3_logins.reject!(&.same?(http)) }
      end
    rescue ex
      logger.error("Connection over HTTP/3 failed", exception: ex)
      connection.close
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

    # As `#watch_connection`: a further client without a login ends the
    # oldest one, so that nobody can keep the others out.
    private def watch_http3(http : HTTP3) : Nil
      oldest = @logins_mutex.synchronize do
        @http3_logins.reject! { |other| other.authenticated? || other.closed? }
        @http3_logins << http
        @http3_logins.shift if @http3_logins.size > MAX_LOGINS
      end
      if oldest && !oldest.authenticated?
        logger.info("Too many connections over HTTP/3 without a login, closed the oldest")
        oldest.close
      end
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
          # Not one that has logged in at this moment
          transport.close unless connection.authenticated?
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
