require "log"
require "./ciphr-sshd/server"

# A library for SSH servers whose commands are Crystal code. See `Server`.
module Ciphr::SSHD
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}

  Log = ::Log.for("ciphr.sshd")
end
