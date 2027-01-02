require "./spec_helper"

private alias QUIC = Ciphr::QUIC
private alias Wire = Ciphr::SSH::SSH3::V0_1_7

private HOST_KEY = Ciphr::SSH::HostKey.new(Bytes.new(32, 7_u8))
private SIGNER   = Ed25519Signer.new(Bytes.new(32, 1_u8))
private STRANGER = Ed25519Signer.new(Bytes.new(32, 2_u8))
private AGENT    = "SSH 3.0 test 0.1.7 experimental_spec_version=alpha-00"
private NO_ROOTS = Ciphr::TLS::TrustStore.new([] of Ciphr::TLS::Certificate)

private FLOOD = Channel(Nil).new(1)

private def encode(bytes : Bytes) : String
  Base64.urlsafe_encode(bytes, padding: false)
end

private def token(exporter : Bytes, signer = SIGNER, user = "me") : String
  content = "#{encode(%({"alg":"EdDSA","typ":"JWT"}).to_slice)}.#{encode(Wire.claims(user, exporter, Time.utc).to_slice)}"
  "#{content}.#{encode(signer.sign(content.to_slice))}"
end

private def within(span = 10.seconds, &block : -> T) : T forall T
  result = Channel({T} | Exception).new(1)
  spawn do
    result.send({block.call})
  rescue error
    result.send(error)
  end
  select
  when value = result.receive
    raise value if value.is_a?(Exception)
    value[0]
  when timeout(span)
    fail "nothing after #{span}"
  end
end

# A server on the TCP port and the UDP port of one number. Yields it with
# the port.
private def with_server(certificate : -> Ciphr::SSHD::Certificate = -> { Ciphr::SSHD::Certificate.none }, &)
  server = Ciphr::SSHD::Server.new(HOST_KEY)
  allowed = public_key(SIGNER)
  server.authenticate { |user, key| user == "me" && key == allowed }
  server.authorized_keys { |user| user == "me" ? [public_key(STRANGER), allowed] : [] of Ciphr::SSH::PublicKey }
  server.handle do |session|
    case command = session.command
    when "cat"  then IO.copy(session, session)
    when "fail" then session.stderr.print "oops"; session.exit_status = 3
    when "flood"
      # Output that nobody reads, until the stream is given up
      begin
        loop { session.write(Bytes.new(60_000, 1_u8)) }
      rescue IO::Error
        FLOOD.send(nil)
      end
    else session.print "#{session.user}: #{command}"
    end
  end

  listener = TCPServer.new("127.0.0.1", 0)
  port = listener.local_address.port
  socket = UDPSocket.new
  socket.bind("127.0.0.1", port)
  spawn { server.listen(listener) }
  spawn { server.listen_http3(socket, &certificate) }
  begin
    yield server, port
  ensure
    server.close
  end
end

private def connect(port : Int32) : QUIC::HTTP3::Connection
  quic = QUIC::Client.connect("127.0.0.1", port, [QUIC::HTTP3::PROTOCOL], NO_ROOTS,
    ->(_certificate : Ciphr::TLS::Certificate, _error : Ciphr::TLS::CertificateError) { true })
  QUIC::HTTP3::Connection.new(quic)
end

private def log_in(http : QUIC::HTTP3::Connection, port : Int32, signer = SIGNER) : QUIC::HTTP3::Response
  exporter = http.quic.export(Wire::EXPORTER_LABEL, Bytes.empty, Wire::EXPORTER_SIZE)
  http.connect("127.0.0.1:#{port}", "/ssh3-term?user=me", Wire::PROTOCOL,
    HTTP::Headers{"user-agent" => AGENT, "authorization" => "Bearer #{token(exporter, signer)}"})
end

# Runs *command* on a new channel, and returns the output, the error output
# and the exit status.
private def run(http : QUIC::HTTP3::Connection, conversation : UInt64, command : String, input = "") : {String, String, UInt64}
  stream = http.quic.open_stream
  Wire.write_channel_header(stream, Wire::ChannelHeader.new(conversation, "session", Wire::MAX_PACKET_SIZE))
  Wire.write_message(stream, Wire::Request.new(Wire::Exec.new(command), want_reply: true))
  rest = input.to_slice
  until rest.empty?
    part = rest[0, Math.min(rest.size, 16_384)]
    Wire.write_message(stream, Wire::Data.new(part))
    rest += part.size
  end
  stream.close_write
  output, error = IO::Memory.new, IO::Memory.new
  status = UInt64::MAX
  loop do
    case message = Wire.read_message(stream)
    in Wire::EndOfStream then break
    in Wire::Data        then (message.type == 0 ? output : error).write(message.bytes)
    in Wire::Request
      body = message.body
      status = body.status if body.is_a?(Wire::ExitStatus)
    in Wire::Confirmation, Wire::Failure
    end
  end
  {output.to_s, error.to_s, status}
end

private def tcp_login(port : Int32) : {String, String, UInt32?}
  socket = TCPSocket.new("127.0.0.1", port)
  socket.read_timeout = 5.seconds
  client = TestClient.new(socket, true, key_exchange: "curve25519-sha256", cipher: "chacha20-poly1305@openssh.com")
  client.handshake
  client.login(SIGNER)
  client.exec(client.open_session, "hello")
  client.finish
ensure
  client.try &.close
end

describe "Ciphr::SSHD::Server over HTTP/3" do
  it "logs a client in with a token and runs its commands on streams" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |server, port|
      within do
        http = connect(port)
        certificate = Ciphr::TLS::Certificate.new(http.quic.peer_certificate)
        certificate.dns_names.should eq(["selfsigned.ssh3"])
        http.quic.peer_certificate.should eq(server.tls_identity[0][0])

        response = log_in(http, port)
        response.status.should eq(200)
        Wire.read_version(response.headers, Wire::Side::Server).half_close?.should be_true

        id = response.stream.id
        run(http, id, "hello").should eq({"me: hello", "", 0_u64})
        run(http, id, "fail").should eq({"", "oops", 3_u64})
        run(http, id, "cat", "x" * 200_000).should eq({"x" * 200_000, "", 0_u64})
        results = Channel({String, String, UInt64}).new(5)
        5.times { |index| spawn { results.send(run(http, id, "cat", "channel #{index}")) } }
        Array.new(5) { results.receive[0] }.sort.should eq(Array.new(5) { |index| "channel #{index}" })
        http.close
      end
    end
  end

  it "answers without a login, and gives no channel then" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |_server, port|
      within do
        http = connect(port)
        log_in(http, port, STRANGER).status.should eq(401)

        probe = Base64.strict_encode(public_key(SIGNER).blob)
        response = http.connect("127.0.0.1:#{port}", "/ssh3-term?user=me", Wire::PROTOCOL,
          HTTP::Headers{"user-agent" => AGENT, Ciphr::SSHD::SSH3::PROBE_HEADER => probe})
        response.status.should eq(401)
        response.headers[Ciphr::SSHD::SSH3::PROBE_HEADER].should eq("ok")
        http.connect("127.0.0.1:#{port}", "/other", Wire::PROTOCOL, HTTP::Headers{"user-agent" => AGENT}).status.should eq(404)
        http.connect("127.0.0.1:#{port}", "/ssh3-term?user=me", Wire::PROTOCOL, HTTP::Headers{"user-agent" => "curl"}).status.should eq(403)

        stream = http.quic.open_stream
        Wire.write_channel_header(stream, Wire::ChannelHeader.new(0_u64, "session", Wire::MAX_PACKET_SIZE))
        stream.gets_to_end.should eq("")

        # After that, the login on the same connection
        response = log_in(http, port)
        response.status.should eq(200)
        run(http, response.stream.id, "hello")[0].should eq("me: hello")
        http.close
      end
    end
  end

  it "serves a configured certificate with a key on P-384" do
    next unless Ciphr::AES128GCM.supported?
    configured = Ciphr::SSHD::Certificate.load("#{__DIR__}/fixtures/tls/cert_p384.pem", "#{__DIR__}/fixtures/tls/key_p384.pem")
    with_server(-> { configured }) do |_server, port|
      within do
        http = connect(port)
        http.quic.peer_certificate.should eq(configured.chain[0])
        Ciphr::TLS::Certificate.new(http.quic.peer_certificate).public_key.should be_a(Ciphr::P384::PublicKey)
        log_in(http, port).status.should eq(200)
        http.close
      end
    end
  end

  it "keeps TCP whatever happens to HTTP/3" do
    next unless Ciphr::AES128GCM.supported?
    broken = true
    certificate = -> do
      raise File::NotFoundError.new("no certificate", file: "fullchain.pem") if broken
      Ciphr::SSHD::Certificate.none
    end
    with_server(certificate) do |server, port|
      # No certificate: clients over HTTP/3 get no answer.
      spawn do
        connect(port)
      rescue IO::Error
      end
      junk = UDPSocket.new
      junk.connect("127.0.0.1", port)
      20.times { junk.send(Random::Secure.random_bytes(1250)) }
      sleep 50.milliseconds
      within { tcp_login(port) }.should eq({"me: hello", "", 0})

      # With it again, and many clients that do not log in
      broken = false
      within(20.seconds) do
        idle = Array.new(12) { connect(port) }
        tcp_login(port).should eq({"me: hello", "", 0})
        http = connect(port)
        response = log_in(http, port)
        run(http, response.stream.id, "hello")[0].should eq("me: hello")
        tcp_login(port).should eq({"me: hello", "", 0})
        idle.each(&.close)
        http.close
      end

      # Without the UDP socket
      server.@http3.try &.close
      within { tcp_login(port) }.should eq({"me: hello", "", 0})
    end
  end

  it "ends a command that waits to write when its stream has a protocol error" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |_server, port|
      within do
        http = connect(port)
        response = log_in(http, port)
        stream = http.quic.open_stream
        Wire.write_channel_header(stream, Wire::ChannelHeader.new(response.stream.id, "session", Wire::MAX_PACKET_SIZE))
        Wire.write_message(stream, Wire::Request.new(Wire::Exec.new("flood"), want_reply: true))
        # The command fills the stream, which is not read.
        sleep 300.milliseconds
        select
        when FLOOD.receive then fail "the command has ended by itself"
        else
        end
        stream.write(Bytes[0x3f]) # not a message
        FLOOD.receive
        error = expect_raises(QUIC::Error) { stream.getb_to_end }
        error.code.should eq(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
        # The other streams go on.
        run(http, response.stream.id, "hello")[0].should eq("me: hello")
        http.close
      end
    end
  end

  it "ends everything of a client when its request ends" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |server, port|
      server.max_connections = 1
      within do
        http = connect(port)
        response = log_in(http, port)
        run(http, response.stream.id, "hello")[0].should eq("me: hello")
        response.stream.close_write
        loop { break if http.quic.closed?; sleep 1.millisecond }
        http.quic.error.remote?.should be_true

        # A request that is given up, and the place of the first is free.
        http = connect(port)
        response = log_in(http, port)
        response.status.should eq(200)
        response.stream.reset(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
        loop { break if http.quic.closed?; sleep 1.millisecond }
      end
    end
  end

  it "disconnects a client that has logged in and does nothing for too long" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |server, port|
      server.idle_timeout = 300.milliseconds
      within do
        http = connect(port)
        response = log_in(http, port)
        started = Time.instant
        # Not while it runs commands
        4.times do
          sleep 150.milliseconds
          run(http, response.stream.id, "hello")[0].should eq("me: hello")
        end
        http.quic.closed?.should be_false
        loop { break if http.quic.closed?; sleep 5.milliseconds }
        (Time.instant - started).should be >= 850.milliseconds

        # Without a login, it has the time for that.
        http = connect(port)
        sleep 500.milliseconds
        log_in(http, port).status.should eq(200)
        http.close
      end
    end
  end

  it "ends the oldest client without a login for a further one" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |_server, port|
      within(60.seconds) do
        logged_in = connect(port)
        log_in(logged_in, port).status.should eq(200)
        clients = Array.new(Ciphr::SSHD::Server::MAX_LOGINS) { connect(port) }
        sleep 50.milliseconds
        clients.none?(&.closed?).should be_true

        further = connect(port)
        loop { break if clients[0].closed?; sleep 1.millisecond }
        clients[1..].none?(&.closed?).should be_true
        logged_in.closed?.should be_false
        log_in(further, port).status.should eq(200)
        (clients + [logged_in, further]).each(&.close)
      end
    end
  end

  it "counts the connections over HTTP/3 and over TCP together" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |server, port|
      server.max_connections = 1
      within do
        first = connect(port)
        log_in(first, port).status.should eq(200)
        second = connect(port)
        log_in(second, port).status.should eq(503)
        first.close
        loop do
          third = connect(port)
          status = log_in(third, port).status
          third.close
          break if status == 200
          sleep 10.milliseconds
        end
      end
    end
  end
end
