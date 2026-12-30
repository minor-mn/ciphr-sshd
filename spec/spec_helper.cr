require "../src/ciphr-sshd"
require "../src/ciphr-sshd/config"
require "../src/ciphr-sshd/login"

# The specs start themselves again to become a shell. This comes before
# requiring "spec", which reads the arguments.
Ciphr::SSHD::Login.init

require "spec"

# A checkout does not keep that only the owner may read them.
Dir.glob("#{__DIR__}/fixtures/tls/key*.pem") { |path| File.chmod(path, 0o600) }
require "./support/*"

def public_key(signer : Ed25519Signer) : Ciphr::SSH::PublicKey
  Ciphr::SSH::PublicKey.new(Ciphr::SSH::Writer.build do |w|
    w.string("ssh-ed25519")
    w.string(signer.public_key)
  end)
end
