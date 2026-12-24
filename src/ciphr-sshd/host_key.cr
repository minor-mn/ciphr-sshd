require "ciphr/p256/private_key"
require "ciphr-ssh/wire"

module Ciphr::SSHD
  # The host key in the formats of RFC 5656, section 3.1.
  #
  # :nodoc:
  struct HostKey
    TYPE = "ecdsa-sha2-nistp256"

    # The encoded public key.
    getter blob : Bytes

    def initialize(@key : P256::PrivateKey)
      public_key = @key.public_key
      @blob = SSH::Writer.build do |w|
        w.string(TYPE)
        w.string("nistp256")
        w.uint32(65)
        w.byte(4_u8) # uncompressed point
        w.bytes(public_key.x)
        w.bytes(public_key.y)
      end
    end

    def sign(message : Bytes) : Bytes
      signature = @key.sign(message)
      SSH::Writer.build do |w|
        w.string(TYPE)
        w.string(SSH::Writer.build do |inner|
          inner.mpint(signature[0, 32])
          inner.mpint(signature[32, 32])
        end)
      end
    end
  end
end
