require "ciphr-ssh/host_key"
require "ciphr-ssh/transport"

module Ciphr::SSHD
  # The transport layer of the server.
  #
  # :nodoc:
  class ServerTransport < SSH::Transport
    IDENTIFICATION = "SSH-2.0-ciphr_sshd"

    getter last_activity : Time::Instant = Time.instant

    def initialize(io : IO, @host_key : SSH::HostKey, rekey_after : Int64 = REKEY_AFTER)
      super(io, rekey_after)
    end

    def read : Bytes
      super.tap { @last_activity = Time.instant }
    end

    def send(message : Bytes) : Nil
      @last_activity = Time.instant
      super
    end

    private def client? : Bool
      false
    end

    private def identification : String
      IDENTIFICATION
    end

    private def host_key_types : Enumerable(String)
      {@host_key.public_key.type}
    end

    private def agree(name : String, host_key_type : String, peer_init : Bytes) : {Bytes, Bytes}
      client_public = SSH::Reader.new(read_key_exchange_message(SSH::Message::KEX_ECDH_INIT)[1..]).string
      server_public, secret = SSH::KeyExchange.respond(name, client_public)
      hash = exchange_hash(peer_init, @host_key.public_key.blob, client_public, server_public, secret)

      reply = SSH::Writer.build(SSH::Message::KEX_ECDH_REPLY) do |w|
        w.string(@host_key.public_key.blob)
        w.string(server_public)
        w.string(@host_key.sign(hash))
      end
      @monitor.synchronize { write_packet(reply) }
      {secret, hash}
    end
  end
end
