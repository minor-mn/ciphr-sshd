# A server for the key in ~/.ssh/id_ed25519.pub:
#
#   crystal run examples/hello.cr
#   ssh -p 2222 localhost hello world
#   ssh -T -p 2222 localhost
require "../src/ciphr-sshd"

# Keep the host key, because clients remember it.
path = "#{__DIR__}/host.key"
unless File.exists?(path)
  File.write(path, Ciphr::P256::PrivateKey.generate.to_slice, perm: 0o600)
end
host_key = Ciphr::P256::PrivateKey.new(File.open(path, &.getb_to_end))

allowed = Ciphr::SSHD.parse_public_key(File.read(ARGV[0]? || Path.home / ".ssh/id_ed25519.pub"))

server = Ciphr::SSHD::Server.new(host_key)
server.authenticate { |_user, key| key == allowed }

server.handle do |session|
  if command = session.command
    session.puts "#{session.user} sent: #{command}"
  else
    session.print "What is your name? "
    name = session.gets
    session.puts "Hello, #{name}!" if name
  end
end

listener = TCPServer.new("127.0.0.1", 2222)
puts "Listening on port 2222"
STDOUT.flush # scripts/server waits for this line in a file
server.listen(listener)
