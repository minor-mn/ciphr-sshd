module Ciphr::SSHD
  # Configuration for the `ciphr-sshd` binary.
  module Config
    DEFAULT_PORT = 2222

    # Set to a non-zero port number to override `DEFAULT_PORT`.
    PORT = 0

    def self.port(configured : Int32 = PORT) : Int32
      configured == 0 ? DEFAULT_PORT : configured
    end
  end
end
