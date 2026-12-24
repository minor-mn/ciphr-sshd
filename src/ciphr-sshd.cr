require "log"
require "./ciphr-sshd/server"

# A library for SSH servers whose commands are Crystal code. See `Server`.
module Ciphr::SSHD
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}

  Log = ::Log.for("ciphr.sshd")

  # Parses a public key as in `~/.ssh/id_ed25519.pub` or a line of
  # `authorized_keys` without options: `ssh-ed25519 AAAA... comment`.
  #
  # Raises `ArgumentError` if it is not a valid Ed25519 key.
  def self.parse_public_key(line : String) : Ed25519::PublicKey
    type, encoded = line.split(limit: 3)[0, 2]? || raise ArgumentError.new("malformed public key")
    raise ArgumentError.new("not an ssh-ed25519 key") unless type == SSH::UserKey::TYPE && encoded
    SSH::UserKey.decode(Base64.decode(encoded))
  rescue ex : Base64::Error | SSH::ProtocolError | Ed25519::InvalidPublicKey | IndexError
    raise ArgumentError.new("malformed public key: #{ex.message}")
  end
end
