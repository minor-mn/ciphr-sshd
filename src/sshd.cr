require "option_parser"
require "./ciphr-sshd"
require "./ciphr-sshd/config"
require "./ciphr-sshd/login"

Ciphr::SSHD::Login.init

address = "0.0.0.0"
port = Ciphr::SSHD::Config.port
host_key_file = nil
keys_file = nil
permit_root = false
max_connections = 10
max_sessions = 20
log_file = nil
http3 = false

OptionParser.parse do |parser|
  parser.banner = "Usage: ciphr-sshd --host-key FILE [options]"
  parser.on("--host-key FILE", "The host key, created if it does not exist") { |value| host_key_file = value }
  parser.on("-l ADDRESS", "--listen ADDRESS", "Default: #{address}") { |value| address = value }
  parser.on("-p PORT", "--port PORT", "Default: #{port}") { |value| port = value.to_i }
  parser.on("--authorized-keys FILE", "For all users, instead of ~/.ssh/authorized_keys") { |value| keys_file = value }
  parser.on("--permit-root-login", "Allow root to log in") { permit_root = true }
  parser.on("--http3", "Also take clients over HTTP/3, on the UDP port of the same number") { http3 = true }
  parser.on("--max-connections NUMBER", "Default: #{max_connections}") { |value| max_connections = value.to_i }
  parser.on("--max-sessions NUMBER", "Default: #{max_sessions}") { |value| max_sessions = value.to_i }
  parser.on("--log-file FILE", "Archived as FILE.1.gz to FILE.5.gz every 10 MB, default: the output") { |value| log_file = value }
  parser.unknown_args { |args| abort "Unknown argument: #{args.first}" unless args.empty? }
  parser.on("-h", "--help", "Show this help") { puts parser; exit }
end

abort "--max-connections must be positive" unless max_connections > 0
abort "--max-sessions must be positive" unless max_sessions > 0

Log4cr.configure do |config|
  layout = Log4cr::PatternLayout.new("%d %-5p %m%n")
  config.add_appender(
    if file = log_file
      Log4cr::RollingFileAppender.new("log", file, "#{file}.%i.gz", layout,
        policy: Log4cr::SizeBasedTriggeringPolicy.new("10 MB"),
        strategy: Log4cr::DefaultRolloverStrategy.new(max: 5, file_index: :min))
    else
      Log4cr::ConsoleAppender.new("log", layout)
    end
  )
  config.root level: Log4cr::Level::INFO, appenders: ["log"]
end

path = host_key_file
abort "--host-key is required" unless path
host_key = begin
  Ciphr::SSHD::Login.host_key(path)
rescue ex : File::Error | Ciphr::SSH::InvalidKey
  abort "Cannot load host key #{path}: #{ex.message}"
end

server = Ciphr::SSHD::Server.new(host_key)
server.terminals = true
server.subsystems = ["sftp"]
server.max_connections = max_connections
server.max_sessions = max_sessions
server.authenticate { |user, key| Ciphr::SSHD::Login.authorized?(user, key, keys_file, permit_root: permit_root) }
server.authorized_keys { |user| Ciphr::SSHD::Login.authorized_keys(user, keys_file, permit_root: permit_root) }
server.handle { |session| Ciphr::SSHD::Login.run(session) }

listener = TCPServer.new(address, port)
log = Log4cr::LogManager.get_logger("Ciphr::SSHD")
port = listener.local_address.port
log.info("Started on {}:{}, pid {}", address, port, Process.pid)

# Beside TCP, which goes on whatever happens here.
if http3
  spawn do
    # The address and the port that TCP has got: a name may have several
    # addresses, and the port may be 0 for any.
    target = listener.local_address
    socket = UDPSocket.new(target.family)
    begin
      socket.bind(target)
      log.info("HTTP/3 on UDP {}:{}", target.address, target.port)
      server.listen_http3(socket) { Ciphr::SSHD::Config.certificate }
    ensure
      socket.close
    end
  rescue ex
    log.error("HTTP/3 is off, clients over TCP are not affected", exception: ex)
  end
end
puts "Listening on #{address}:#{port}"
STDOUT.flush # scripts/server waits for this line in a file
server.listen(listener)
