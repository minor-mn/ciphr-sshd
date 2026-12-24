require "ciphr/mlkem768/private_key"
require "socket"

# A minimal SSH client that lets specs send any message at any time.
class TestClient
  include Ciphr::SSH

  # A message other than the expected one, or the end of the connection.
  class Error < Exception
  end

  getter session_id = Bytes.empty
  getter host_key = Bytes.empty
  getter key_exchanges = 0

  @send_cipher : PacketCipher?
  @receive_cipher : PacketCipher?
  @server_identification = ""
  @client_init = Bytes.empty

  @send_sequence = 0_u32
  @receive_sequence = 0_u32

  def initialize(
    @io : IO, @strict = true, @identification = "SSH-2.0-test",
    @key_exchange = "curve25519-sha256", @cipher = "aes256-gcm@openssh.com",
  )
  end

  def handshake : Nil
    identify
    exchange_keys
  end

  def identify : Nil
    @io.write("#{@identification}\r\n".to_slice)
    @server_identification = @io.gets('\n', chomp: true).not_nil!.chomp
  end

  def send_init(key_exchange = @key_exchange, host_key = "ecdsa-sha2-nistp256", cipher = @cipher, guessed = false) : Nil
    key_exchange += ",kex-strict-c-v00@openssh.com" if @strict
    @client_init = Writer.build(Message::KEXINIT) do |w|
      w.bytes(Bytes.new(16))
      {key_exchange, host_key, cipher, cipher, "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}.each { |names| w.string(names) }
      w.bool(guessed)
      w.uint32(0)
    end
    write_packet(@client_init)
  end

  # Runs a key exchange, starting it unless *server_init* has been received.
  def exchange_keys(server_init : Bytes? = nil, wrong_guess = false) : Nil
    wrong_guess ? send_init("other,curve25519-sha256", guessed: true) : send_init
    write_packet(Writer.build(Message::KEX_ECDH_INIT, &.string("ignore me"))) if wrong_guess

    server_init ||= expect(Message::KEXINIT)
    key = Ciphr::X25519::PrivateKey.generate
    post_quantum_key = Ciphr::MLKEM768::PrivateKey.generate if @key_exchange.starts_with?("mlkem")
    client_public = key.public_key
    client_public = post_quantum_key.public_key.to_slice + client_public if post_quantum_key
    write_packet(Writer.build(Message::KEX_ECDH_INIT, &.string(client_public)))

    reader = Reader.new(expect(Message::KEX_ECDH_REPLY)[1..])
    @host_key, server_public, signature = reader.string, reader.string, reader.string
    secret = if post_quantum_key
               both = post_quantum_key.decapsulate(server_public[0, 1088]) + key.shared_secret(server_public + 1088)
               Writer.build(&.string(Ciphr::Digest::SHA256.digest(both)))
             else
               Writer.build(&.mpint(key.shared_secret(server_public)))
             end
    hash = Ciphr::Digest::SHA256.digest(Writer.build do |w|
      {@identification, @server_identification, @client_init, server_init, @host_key, client_public, server_public}.each { |part| w.string(part) }
      w.bytes(secret)
    end)
    verify_host(hash, signature)
    @session_id = hash if @session_id.empty?

    write_packet(Bytes[Message::NEWKEYS])
    @send_cipher = cipher(secret, hash, 'C', 'A')
    @send_sequence = 0_u32 if @strict
    expect(Message::NEWKEYS)
    @receive_cipher = cipher(secret, hash, 'D', 'B')
    @receive_sequence = 0_u32 if @strict
    @key_exchanges += 1
  end

  def login(signer : Ed25519Signer, user = "me") : Nil
    request_authentication
    write_packet(signed_request(signer, user))
    expect(Message::USERAUTH_SUCCESS)
  end

  def request_authentication : Nil
    write_packet(Writer.build(Message::SERVICE_REQUEST, &.string("ssh-userauth")))
    expect(Message::SERVICE_ACCEPT)
  end

  def signed_request(signer, user = "me", session_id = @session_id) : Bytes
    request = public_key_request(signer.public_key, user, signed: true)
    signature = signer.sign(Writer.build do |w|
      w.string(session_id)
      w.bytes(request)
    end)
    Writer.build do |w|
      w.bytes(request)
      w.string(Writer.build do |inner|
        inner.string("ssh-ed25519")
        inner.string(signature)
      end)
    end
  end

  def public_key_request(public_key : Bytes, user = "me", signed = false) : Bytes
    Writer.build(Message::USERAUTH_REQUEST) do |w|
      {user, "ssh-connection", "publickey"}.each { |part| w.string(part) }
      w.bool(signed)
      w.string("ssh-ed25519")
      w.string(Writer.build do |inner|
        inner.string("ssh-ed25519")
        inner.string(public_key)
      end)
    end
  end

  # Opens a session channel and returns the number of the server for it.
  def open_session(id = 0, window = 1 << 20, max_packet_size = 1 << 15) : UInt32
    write_packet(Writer.build(Message::CHANNEL_OPEN) do |w|
      w.string("session")
      {id, window, max_packet_size}.each { |value| w.uint32(value) }
    end)
    reader = Reader.new(expect(Message::CHANNEL_OPEN_CONFIRMATION)[1..])
    reader.uint32.should eq id
    reader.uint32
  end

  # Requests a terminal and returns the type of the reply.
  def request_terminal(channel : UInt32, columns = 100, rows = 30) : UInt8
    request(channel, "pty-req") do |w|
      w.string("xterm-test")
      {columns, rows, 0, 0}.each { |value| w.uint32(value) }
      w.string("")
    end
    read[0]
  end

  def exec(channel : UInt32, command : String) : Nil
    request(channel, "exec", &.string(command))
    expect(Message::CHANNEL_SUCCESS)
  end

  def request(channel : UInt32, type : String, &) : Nil
    write_packet(Writer.build(Message::CHANNEL_REQUEST) do |w|
      w.uint32(channel)
      w.string(type)
      w.bool(true)
      yield w
    end)
  end

  def send(number : UInt8, channel : UInt32, data : Bytes | String | Nil = nil) : Nil
    write_packet(Writer.build(number) do |w|
      w.uint32(channel)
      w.string(data) if data
    end)
  end

  # Reads until the server closes the channel. Returns the standard output, the
  # standard error and the exit status.
  def finish : {String, String, UInt32?}
    output, error = IO::Memory.new, IO::Memory.new
    status = nil
    loop do
      message = read
      reader = Reader.new(message[1..])
      reader.uint32
      case message[0]
      when Message::CHANNEL_DATA          then output.write(reader.string)
      when Message::CHANNEL_EXTENDED_DATA then reader.uint32; error.write(reader.string)
      when Message::CHANNEL_REQUEST
        reader.text.should eq "exit-status"
        reader.bool
        status = reader.uint32
      when Message::CHANNEL_CLOSE then break
      when Message::CHANNEL_EOF, Message::CHANNEL_WINDOW_ADJUST
      else raise Error.new("unexpected message #{message[0]}")
      end
    end
    {output.to_s, error.to_s, status}
  end

  def expect(number : UInt8) : Bytes
    message = read_packet
    raise Error.new("expected message #{number}, got #{message[0]}") unless message[0] == number
    message
  end

  # Returns the reason code of the disconnect message that follows.
  def disconnect_reason : UInt32
    Reader.new(expect(Message::DISCONNECT)[1..]).uint32
  end

  # Reads a message, running key exchanges that the server starts.
  def read : Bytes
    loop do
      message = read_packet
      return message unless message[0] == Message::KEXINIT
      exchange_keys(message)
    end
  end

  def read_packet : Bytes
    length_bytes = Bytes.new(4)
    @io.read_fully(length_bytes)
    if cipher = @receive_cipher
      packet = Bytes.new(4 + cipher.decrypt_length(@receive_sequence, length_bytes))
      length_bytes.copy_to(packet)
      @io.read_fully(packet + 4)
      tag = Bytes.new(16)
      @io.read_fully(tag)
      packet = cipher.decrypt(@receive_sequence, packet, tag)
    else
      packet = Bytes.new(IO::ByteFormat::BigEndian.decode(UInt32, length_bytes))
      @io.read_fully(packet)
    end
    @receive_sequence &+= 1
    packet[1, packet.size - 1 - packet[0]]
  rescue ex : IO::Error
    raise Error.new("connection closed")
  end

  def write_packet(payload : Bytes) : Nil
    cipher = @send_cipher
    size = cipher ? 1 + payload.size : 5 + payload.size
    padding = 16 - size % 16
    padding += 16 if padding < 4
    packet = Bytes.new(5 + payload.size + padding)
    IO::ByteFormat::BigEndian.encode((packet.size - 4).to_u32, packet)
    packet[4] = padding.to_u8
    payload.copy_to(packet + 5)
    write_raw(packet, cipher)
  end

  # Writes a packet, optionally damaged after its encryption.
  def write_raw(packet : Bytes, cipher = @send_cipher, damage = false) : Nil
    packet = cipher.encrypt(@send_sequence, packet) if cipher
    packet[-1] ^= 1 if damage
    @send_sequence &+= 1
    @io.write(packet)
    @io.flush
  end

  def close : Nil
    @io.close
  end

  private def verify_host(hash, signature) : Nil
    key = Reader.new(@host_key)
    key.text.should eq "ecdsa-sha2-nistp256"
    key.text.should eq "nistp256"
    point = key.string
    point[0].should eq 4

    reader = Reader.new(signature)
    reader.text.should eq "ecdsa-sha2-nistp256"
    inner = Reader.new(reader.string)
    numbers = Bytes.new(64)
    2.times do |i|
      number = inner.string
      number += 1 if number.size == 33
      number.copy_to(numbers + (32 * (i + 1) - number.size))
    end
    Ciphr::P256::PublicKey.new(point[1, 32], point[33, 32]).verify(hash, numbers).should be_true
  end

  private def cipher(secret, hash, key_letter, nonce_letter) : PacketCipher
    PacketCipher.create(@cipher) do |purpose, size|
      letter = purpose == :key ? key_letter : nonce_letter
      first = Ciphr::Digest::SHA256.digest(secret + hash + Bytes[letter.ord.to_u8] + @session_id)
      (first + Ciphr::Digest::SHA256.digest(secret + hash + first))[0, size]
    end
  end
end
