require "option_parser"
require "./ciphr-sshd"
require "./ciphr-sshd/login"

Ciphr::SSHD::Login.init

address = "127.0.0.1"
port = 2222
host_key_file = nil
keys_file = nil

OptionParser.parse do |parser|
  parser.banner = "Usage: ciphr-sshd --host-key FILE [options]"
  parser.on("--host-key FILE", "The host key, created if it does not exist") { |value| host_key_file = value }
  parser.on("-l ADDRESS", "--listen ADDRESS", "Default: #{address}") { |value| address = value }
  parser.on("-p PORT", "--port PORT", "Default: #{port}") { |value| port = value.to_i }
  parser.on("--authorized-keys FILE", "For all users, instead of ~/.ssh/authorized_keys") { |value| keys_file = value }
  parser.unknown_args { |args| abort "Unknown argument: #{args.first}" unless args.empty? }
  parser.on("-h", "--help", "Show this help") { puts parser; exit }
end

path = host_key_file
abort "--host-key is required" unless path
unless File.exists?(path)
  File.write(path, Ciphr::P256::PrivateKey.generate.to_slice, perm: 0o600)
end
host_key = Ciphr::P256::PrivateKey.new(File.open(path, &.getb_to_end))

server = Ciphr::SSHD::Server.new(host_key)
server.terminals = true
server.subsystems = ["sftp"]
server.authenticate { |user, key| Ciphr::SSHD::Login.authorized?(user, key, keys_file) }
server.handle { |session| Ciphr::SSHD::Login.run(session) }

listener = TCPServer.new(address, port)
puts "Listening on #{address}:#{port}"
STDOUT.flush # scripts/server waits for this line in a file
server.listen(listener)
