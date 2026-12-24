require "socket"
require "./connection"
require "./server_transport"

module Ciphr::SSHD
  # An SSH server for clients with Ed25519 keys.
  #
  # ```
  # server = Ciphr::SSHD::Server.new(host_key) # a Ciphr::P256::PrivateKey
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
    # Time for clients to authenticate.
    LOGIN_TIMEOUT = 2.minutes

    @authenticator : Connection::Authenticator?
    @handler : Connection::Handler?
    @listener : TCPServer?

    # Whether clients may request a terminal. They then send each key as it is
    # typed and leave echo and line editing to the block of `#handle`.
    property? terminals = false

    # The names of the subsystems that clients may request, like `sftp`. See
    # `Session#subsystem`.
    property subsystems = [] of String

    # Clients remember the public key of *host_key*, so keep it.
    def initialize(host_key : P256::PrivateKey)
      @host_key = HostKey.new(host_key)
    end

    # Sets the block that decides whether *user* may log in with a key. The
    # server itself verifies that the client owns the key.
    #
    # The block may be called several times per login.
    def authenticate(&block : String, Ed25519::PublicKey -> Bool) : Nil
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
          Log.error(exception: ex) { "Cannot accept a connection" }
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
      transport = ServerTransport.new(socket, @host_key)
      connection = Connection.new(transport, authenticator, handler, terminals?, subsystems)

      spawn do
        sleep LOGIN_TIMEOUT
        transport.close unless connection.authenticated?
      end
      connection.run
    rescue ex
      Log.error(exception: ex) { "Connection failed" }
      socket.close
    end
  end
end
