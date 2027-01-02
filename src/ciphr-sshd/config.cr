require "./certificate"

module Ciphr::SSHD
  # Configuration for the `ciphr-sshd` binary.
  module Config
    DEFAULT_PORT = 2222

    # Set to a non-zero port number to override `DEFAULT_PORT`.
    PORT = 0

    def self.port(configured : Int32 = PORT) : Int32
      configured == 0 ? DEFAULT_PORT : configured
    end

    # Set to the path of a certificate with its chain in PEM format, like
    # fullchain.pem of Let's Encrypt, to use it instead of a self-signed one.
    CERTIFICATE = ""

    # The path of the private key of `CERTIFICATE`, like privkey.pem: an ECDSA
    # key on the curve P-256 or P-384 without a passphrase. Set both or none.
    CERTIFICATE_KEY = ""

    # Returns the configured certificate with its private key, for each new
    # handshake. It is empty if none is configured: then the server signs a
    # certificate itself.
    #
    # The files are read again when they have changed, see
    # `Certificate.current`. Raises `File::Error` or `ArgumentError` if they can
    # not be used and there is no certificate from before.
    def self.certificate(path : String = CERTIFICATE, key_path : String = CERTIFICATE_KEY) : Certificate
      Certificate.current(path, key_path)
    end
  end
end
