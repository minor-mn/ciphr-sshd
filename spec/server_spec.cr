require "./spec_helper"

private HOST_KEY = Ciphr::SSH::HostKey.new(Bytes.new(32, 7_u8))
private SIGNER   = Ed25519Signer.new(Bytes.new(32, 1_u8))
private STRANGER = Ed25519Signer.new(Bytes.new(32, 2_u8))

private def handle(session : Ciphr::SSHD::Session) : Nil
  case command = session.command
  when "cat"    then IO.copy(session, session)
  when "zeros"  then session.write(Bytes.new(100_000))
  when "fail"   then session.stderr.puts "oops"; session.exit_status = 3
  when "raise"  then raise "boom"
  when "buffer" then session.sync = false; session.print "buffered"
  when nil
    session.print "name? "
    session.puts "Hello, #{session.gets}!"
  else session.puts "#{session.user}: #{command}"
  end
end

# Yields a client that is connected to a server.
private def with_client(strict = true, key_exchange = "curve25519-sha256", cipher = "aes256-gcm@openssh.com", &)
  server = Ciphr::SSHD::Server.new(HOST_KEY)
  allowed = public_key(SIGNER)
  server.authenticate { |user, key| user == "me" && key == allowed }
  server.handle { |session| handle(session) }

  listener = TCPServer.new("127.0.0.1", 0)
  spawn { server.listen(listener) }
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  socket.tcp_nodelay = true
  socket.read_timeout = 5.seconds
  client = TestClient.new(socket, strict, key_exchange: key_exchange, cipher: cipher)
  begin
    yield client
  ensure
    client.close
    server.close
  end
end

private def with_login(&)
  with_client do |client|
    client.handshake
    client.login(SIGNER)
    yield client
  end
end

private alias Message = Ciphr::SSH::Message

# Returns what is logged during the block.
private def logged(&) : String
  output = IO::Memory.new
  Log4cr.configure do |config|
    config.add_appender Log4cr::OutputStreamAppender.new("spec", output, Log4cr::PatternLayout.new("%p %m%n"))
    config.root level: Log4cr::Level::INFO, appenders: ["spec"]
  end
  yield
  20.times { output.to_s.includes?("Disconnected") ? break : sleep(10.milliseconds) }
  output.to_s
ensure
  Log4cr::Configurator.configure(Log4cr::DefaultConfiguration.new)
end

describe Ciphr::SSHD::Config do
  it "uses the default port when configured as 0" do
    Ciphr::SSHD::Config.port(0).should eq 2222
    Ciphr::SSHD::Config.port(20022).should eq 20022
  end
end

describe Ciphr::SSHD::Server do
  it "logs logins and rejected keys" do
    log = logged do
      with_client do |client|
        client.handshake
        client.request_authentication
        client.write_packet(client.signed_request(STRANGER, "evil\nuser"))
        client.expect(Message::USERAUTH_FAILURE)
        client.login(SIGNER)
      end
    end
    log.should match(/^INFO Rejected #{Regex.escape(public_key(STRANGER).fingerprint)} for "evil\\nuser" from 127\.0\.0\.1:\d+$/m)
    log.should match(/^INFO Accepted #{Regex.escape(public_key(SIGNER).fingerprint)} for "me" from 127\.0\.0\.1:\d+$/m)
    log.should match(/^INFO Disconnected "me" from 127\.0\.0\.1:\d+$/m)
  end

  it "runs a command" do
    with_login do |client|
      client.exec(client.open_session, "hello")
      client.finish.should eq({"me: hello\n", "", 0})
    end
  end

  it "runs a shell without a terminal" do
    with_login do |client|
      channel = client.open_session
      client.request(channel, "pty-req") { }
      client.expect(Message::CHANNEL_FAILURE)
      client.request(channel, "shell") { }
      client.expect(Message::CHANNEL_SUCCESS)
      client.send(Message::CHANNEL_DATA, channel, "Bob\nrest")
      client.finish.should eq({"name? Hello, Bob!\n", "", 0})
    end
  end

  it "sends the standard error and the exit status" do
    with_login do |client|
      client.exec(client.open_session, "fail")
      client.finish.should eq({"", "oops\n", 3})
    end
  end

  it "reports an exception as exit status 1 and keeps the connection" do
    with_login do |client|
      client.exec(client.open_session, "raise")
      client.finish.should eq({"", "", 1})
      client.exec(client.open_session(1), "hello")
      client.finish[0].should eq "me: hello\n"
    end
  end

  it "flushes a buffered session" do
    with_login do |client|
      client.exec(client.open_session, "buffer")
      client.finish.should eq({"buffered", "", 0})
    end
  end

  it "copies input to output until the end of the input" do
    with_login do |client|
      channel = client.open_session
      client.exec(channel, "cat")
      client.send(Message::CHANNEL_DATA, channel, "first ")
      client.send(Message::CHANNEL_DATA, channel, "second")
      client.send(Message::CHANNEL_EOF, channel)
      client.finish.should eq({"first second", "", 0})
    end
  end

  it "respects the window and the packet size of the client" do
    with_login do |client|
      channel = client.open_session(window: 50_000, max_packet_size: 20_000)
      client.exec(channel, "zeros")
      sizes = Array.new(3) { client.expect(Message::CHANNEL_DATA).size - 9 }
      sizes.should eq [20_000, 20_000, 10_000]

      client.write_packet(Ciphr::SSH::Writer.build(Message::CHANNEL_WINDOW_ADJUST) do |w|
        w.uint32(channel)
        w.uint32(50_000)
      end)
      client.finish[0].bytesize.should eq 50_000
    end
  end

  it "reopens the window while the input is read" do
    with_login do |client|
      channel = client.open_session(window: 100 << 20)
      client.exec(channel, "cat")
      chunk = Bytes.new(32_000, 1_u8)
      sent = received = 0
      window = Ciphr::SSHD::Session::WINDOW_SIZE
      while sent < 2 * Ciphr::SSHD::Session::WINDOW_SIZE
        client.send(Message::CHANNEL_DATA, channel, chunk)
        sent += chunk.size
        window -= chunk.size
        while received < sent
          message = client.read
          reader = Ciphr::SSH::Reader.new(message[1..])
          reader.uint32
          if message[0] == Message::CHANNEL_WINDOW_ADJUST
            window += reader.uint32
          else
            received += reader.string.size
          end
        end
        window.should be >= chunk.size
      end
    end
  end

  it "ends the oldest connection if too many have not logged in" do
    with_login do |client| # stays, because it has logged in
      address = client.@io.as(TCPSocket).remote_address
      waiting = Array.new(Ciphr::SSHD::Server::MAX_LOGINS + 2) do
        TCPSocket.new(address.address, address.port).tap do |socket|
          socket.read_timeout = 5.seconds
          socket.gets.should eq "SSH-2.0-ciphr_sshd"
        end
      end
      # The server sends its first key exchange message, and then only the end.
      waiting.first(2).each { |socket| socket.gets_to_end }
      waiting[2].read_timeout = 50.milliseconds
      expect_raises(IO::TimeoutError) { waiting[2].gets_to_end }
      client.exec(client.open_session, "hello")
      client.finish[0].should eq "me: hello\n"
    ensure
      waiting.try &.each(&.close)
    end
  end

  it "disconnects a client that exceeds the window" do
    with_login do |client|
      channel = client.open_session
      (Ciphr::SSHD::Session::WINDOW_SIZE // 32_000 + 1).times { client.send(Message::CHANNEL_DATA, channel, Bytes.new(32_000)) }
      client.disconnect_reason.should eq 2
    end
  end

  it "runs sessions at the same time, but not too many" do
    with_login do |client|
      first = client.open_session(0)
      client.exec(first, "cat")
      client.exec(client.open_session(1), "hello")
      client.finish[0].should eq "me: hello\n"
      client.send(Message::CHANNEL_CLOSE, 1_u32)

      # The first one is still open.
      9.times { |i| client.open_session(i + 2) }
      expect_raises(TestClient::Error, "got 92") { client.open_session(11) }
      client.send(Message::CHANNEL_EOF, first)
      client.finish[2].should eq 0
    end
  end

  it "limits authenticated connections in total and per user" do
    server = Ciphr::SSHD::Server.new(HOST_KEY)
    server.max_connections = 2
    server.max_connections_per_user = 1
    allowed = public_key(SIGNER)
    server.authenticate { |user, key| user.in?("alice", "bob", "carol") && key == allowed }
    server.handle { |session| handle(session) }
    listener = TCPServer.new("127.0.0.1", 0)
    spawn { server.listen(listener) }

    connect = ->(user : String) do
      socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
      socket.tcp_nodelay = true
      socket.read_timeout = 5.seconds
      TestClient.new(socket).tap do |client|
        client.handshake
        client.request_authentication
        client.write_packet(client.signed_request(SIGNER, user))
      end
    end

    clients = [] of TestClient
    begin
      alice = connect.call("alice")
      clients << alice
      alice.expect(Message::USERAUTH_SUCCESS)

      # Per-user limit (1)
      alice2 = connect.call("alice")
      clients << alice2
      alice2.disconnect_reason.should eq 12

      bob = connect.call("bob")
      clients << bob
      bob.expect(Message::USERAUTH_SUCCESS)

      # Server-wide limit (2)
      carol = connect.call("carol")
      clients << carol
      carol.disconnect_reason.should eq 12

      # Releasing alice lets alice log in again.
      alice.close
      20.times do
        sleep 10.milliseconds
        retry_alice = connect.call("alice")
        clients << retry_alice
        message = retry_alice.read_packet
        if message[0] == Message::USERAUTH_SUCCESS
          retry_alice.exec(retry_alice.open_session, "ok")
          retry_alice.finish[0].should eq "alice: ok\n"
          break
        end
        raise "failed to reconnect after slot release" if clients.size > 15
      end
    ensure
      clients.each(&.close)
      server.close
    end
  end

  it "limits total sessions across connections and releases them on close or disconnect" do
    server = Ciphr::SSHD::Server.new(HOST_KEY)
    server.max_sessions = 3
    allowed = public_key(SIGNER)
    server.authenticate { |_, key| key == allowed }
    server.handle { |session| handle(session) }
    listener = TCPServer.new("127.0.0.1", 0)
    spawn { server.listen(listener) }

    connect = -> do
      socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
      socket.tcp_nodelay = true
      socket.read_timeout = 5.seconds
      TestClient.new(socket).tap do |client|
        client.handshake
        client.login(SIGNER)
      end
    end

    first = second = nil
    begin
      first = connect.call
      second = connect.call

      cat_channel = first.open_session(0)
      first.exec(cat_channel, "cat")
      first.open_session(1) # unstarted session
      second.open_session(0)

      expect_raises(TestClient::Error, "got 92") { second.open_session(1) }

      # Abruptly drop `first` without CHANNEL_CLOSE; both its started and
      # unstarted session slots must be reclaimed.
      first.close
      opened = false
      40.times do
        sleep 10.milliseconds
        second.write_packet(Ciphr::SSH::Writer.build(Message::CHANNEL_OPEN) do |w|
          w.string("session")
          {1, 1 << 20, 1 << 15}.each { |v| w.uint32(v) }
        end)
        reply = second.read
        if reply[0] == Message::CHANNEL_OPEN_CONFIRMATION
          opened = true
          break
        end
      end
      opened.should be_true
      second.open_session(2)
      expect_raises(TestClient::Error, "got 92") { second.open_session(3) }
    ensure
      first.try &.close
      second.try &.close
      server.close
    end
  end

  it "closes idle authenticated connections when idle_timeout is set" do
    server = Ciphr::SSHD::Server.new(HOST_KEY)
    server.idle_timeout = 80.milliseconds
    allowed = public_key(SIGNER)
    server.authenticate { |_, key| key == allowed }
    server.handle { |session| handle(session) }
    listener = TCPServer.new("127.0.0.1", 0)
    spawn { server.listen(listener) }

    socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
    socket.tcp_nodelay = true
    socket.read_timeout = 2.seconds
    client = TestClient.new(socket)
    begin
      client.handshake
      client.login(SIGNER)
      sleep 150.milliseconds
      expect_raises(TestClient::Error, "connection closed") { client.read_packet }
    ensure
      client.close
      server.close
    end
  end

  it "rejects other channels and requests" do
    with_login do |client|
      client.write_packet(Ciphr::SSH::Writer.build(Message::CHANNEL_OPEN) do |w|
        w.string("direct-tcpip")
        3.times { w.uint32(1000) }
      end)
      client.expect(Message::CHANNEL_OPEN_FAILURE)

      client.write_packet(Ciphr::SSH::Writer.build(Message::GLOBAL_REQUEST) do |w|
        w.string("tcpip-forward")
        w.bool(true)
      end)
      client.expect(Message::REQUEST_FAILURE)

      client.request(client.open_session, "subsystem", &.string("sftp"))
      client.expect(Message::CHANNEL_FAILURE)

      client.write_packet(Bytes[200])
      client.expect(Message::UNIMPLEMENTED)
    end
  end

  describe "authentication" do
    it "accepts a key before the client signs" do
      with_client do |client|
        client.handshake
        client.request_authentication
        client.write_packet(client.public_key_request(SIGNER.public_key))
        client.expect(Message::USERAUTH_PK_OK)
        client.write_packet(client.signed_request(SIGNER))
        client.expect(Message::USERAUTH_SUCCESS)
      end
    end

    it "rejects unknown keys and users, wrong signatures and other methods" do
      with_client do |client|
        client.handshake
        client.request_authentication
        wrong_session = client.signed_request(SIGNER, session_id: Bytes.new(32))
        wrong_key = client.signed_request(SIGNER)
        # The last byte of the public key
        wrong_key[wrong_key.size - 88] ^= 1
        none = Ciphr::SSH::Writer.build(Message::USERAUTH_REQUEST) do |w|
          {"me", "ssh-connection", "none"}.each { |part| w.string(part) }
        end
        {
          none, wrong_session, wrong_key,
          client.public_key_request(STRANGER.public_key),
          client.signed_request(STRANGER),
          client.signed_request(SIGNER, "you"),
        }.each do |request|
          client.write_packet(request)
          client.expect(Message::USERAUTH_FAILURE)
        end
        client.login(SIGNER)
      end
    end

    it "limits the attempts" do
      with_client do |client|
        client.handshake
        client.request_authentication
        20.times do
          client.write_packet(client.public_key_request(STRANGER.public_key))
          client.expect(Message::USERAUTH_FAILURE)
        end
        client.write_packet(client.public_key_request(STRANGER.public_key))
        client.disconnect_reason.should eq 14
      end
    end

    it "is needed to open a session" do
      with_client do |client|
        client.handshake
        expect_raises(TestClient::Error, "got 1") { client.open_session }
      end
    end
  end

  describe "transport" do
    it "keeps the host key" do
      with_client do |client|
        client.handshake
        client.host_key.should eq HOST_KEY.public_key.blob
      end
    end

    {"mlkem768x25519-sha256", "curve25519-sha256"}.each do |key_exchange|
      {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"}.each do |cipher|
        it "works with #{key_exchange} and #{cipher}" do
          with_client(key_exchange: key_exchange, cipher: cipher) do |client|
            client.handshake
            client.login(SIGNER)
            channel = client.open_session
            client.exec(channel, "cat")
            3.times do |i|
              data = Bytes.new(1 + 9999 * i, 5_u8)
              client.send(Message::CHANNEL_DATA, channel, data)
              Ciphr::SSH::Reader.new(client.expect(Message::CHANNEL_DATA)[5..]).string.should eq data
              client.exchange_keys
            end

            packet = Bytes.new(20)
            packet[3] = 16
            packet[4] = 10
            packet[5] = Message::IGNORE
            client.write_raw(packet, damage: true)
            client.disconnect_reason.should eq 5
          end
        end
      end
    end

    it "requires strict key exchange for ChaCha20-Poly1305" do
      with_client(strict: false, cipher: "chacha20-poly1305@openssh.com") do |client|
        client.identify
        client.send_init
        client.expect(Message::KEXINIT)
        client.disconnect_reason.should eq 3
      end
    end

    it "works without strict key exchange" do
      with_client(strict: false) do |client|
        client.identify
        client.write_packet(Bytes[Message::IGNORE, 0, 0, 0, 0])
        client.exchange_keys
        client.login(SIGNER)
      end
    end

    it "ignores a message for a wrong guess" do
      with_client do |client|
        client.identify
        client.exchange_keys(wrong_guess: true)
        client.login(SIGNER)
      end
    end

    it "rejects messages before a strict key exchange" do
      with_client do |client|
        client.identify
        client.expect(Message::KEXINIT)
        client.write_packet(Bytes[Message::IGNORE, 0, 0, 0, 0])
        client.send_init
        client.disconnect_reason.should eq 2
      end
    end

    it "rejects clients without common algorithms" do
      {
        {"other", "ecdsa-sha2-nistp256", "aes256-gcm@openssh.com"},
        {"curve25519-sha256", "ssh-rsa", "aes256-gcm@openssh.com"},
        {"curve25519-sha256", "ecdsa-sha2-nistp256", "aes128-ctr"},
      }.each do |key_exchange, host_key, cipher|
        with_client do |client|
          client.identify
          client.send_init(key_exchange, host_key, cipher)
          client.expect(Message::KEXINIT)
          client.disconnect_reason.should eq 3
        end
      end
    end

    it "rejects invalid public keys" do
      {
        {"curve25519-sha256", Bytes.new(32)}, # of low order
        {"mlkem768x25519-sha256", Bytes.new(32)},
        {"mlkem768x25519-sha256", Bytes.new(1184)},
        {"mlkem768x25519-sha256", Bytes.new(1216)},
        {"mlkem768x25519-sha256", Bytes.new(1216, 0xff_u8)},
      }.each do |key_exchange, public_key|
        with_client(key_exchange: key_exchange) do |client|
          client.identify
          client.send_init
          client.write_packet(Ciphr::SSH::Writer.build(Message::KEX_ECDH_INIT, &.string(public_key)))
          client.expect(Message::KEXINIT)
          client.disconnect_reason.should eq 3
        end
      end
    end

    it "rejects malformed and oversized packets" do
      {"00000005" + "00" * 5, "7ffffffc" + "00" * 8, "0000000c" + "ff" * 12, "0000000c" + "00" * 12}.each do |packet|
        with_client do |client|
          client.identify
          client.write_raw(packet.hexbytes)
          client.expect(Message::KEXINIT)
          client.disconnect_reason.should eq 2
        end
      end
    end

    it "lets the client replace the keys during a session" do
      with_login do |client|
        session_id = client.session_id
        channel = client.open_session
        client.exec(channel, "cat")
        3.times do
          client.send(Message::CHANNEL_DATA, channel, "a")
          client.expect(Message::CHANNEL_DATA)
          client.exchange_keys
        end
        client.send(Message::CHANNEL_DATA, channel, "b")
        client.send(Message::CHANNEL_EOF, channel)
        client.finish.should eq({"b", "", 0})
        client.session_id.should eq session_id
      end
    end

    it "replaces the keys after a number of bytes" do
      server, socket = UNIXSocket.pair
      socket.read_timeout = 5.seconds
      transport = Ciphr::SSHD::ServerTransport.new(server, HOST_KEY, rekey_after: 100_000_i64)
      connection = Ciphr::SSHD::Connection.new(
        transport,
        Ciphr::SSHD::Connection::Authenticator.new { true },
        Ciphr::SSHD::Connection::Handler.new { |session| handle(session) },
      )
      spawn { connection.run }

      client = TestClient.new(socket)
      client.handshake
      client.login(SIGNER)
      10.times do |i|
        client.exec(client.open_session(i, window: 200_000), "zeros")
        client.finish[0].bytesize.should eq 100_000
      end
      client.key_exchanges.should be > 5
      client.close
    end
  end
end
