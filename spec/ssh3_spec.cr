require "./spec_helper"
require "file_utils"

private alias SSH3 = Ciphr::SSHD::SSH3
private alias Wire = Ciphr::SSH::SSH3::V0_1_7

private SIGNER   = Ed25519Signer.new(Bytes.new(32, 7_u8))
private KEY      = public_key(SIGNER)
private STRANGER = Ed25519Signer.new(Bytes.new(32, 8_u8))
private EXPORTER = Bytes.new(32, 9_u8)
private TARGET   = "/ssh3-term?user=me"
private STREAM   = 4_u64

# One direction of a stream: what is written at one end is read at the other.
private class Pipe < IO
  @parts = Channel(Bytes).new(1024)
  @rest = Bytes.empty

  def read(slice : Bytes) : Int32
    if @rest.empty?
      @rest = @parts.receive? || return 0
    end
    size = Math.min(slice.size, @rest.size)
    @rest[0, size].copy_to(slice)
    @rest += size
    size
  end

  def write(slice : Bytes) : Nil
    @parts.send(slice.dup) unless slice.empty?
  rescue Channel::ClosedError
    raise IO::Error.new("closed")
  end

  def close : Nil
    @parts.close
  end
end

# One end of a stream of QUIC. `#close_write` ends only what this end sends.
private class TestStream < IO
  def initialize(@input : Pipe, @output : Pipe)
  end

  def self.pair : {TestStream, TestStream}
    first, second = Pipe.new, Pipe.new
    {new(first, second), new(second, first)}
  end

  def read(slice : Bytes) : Int32
    @input.read(slice)
  end

  def write(slice : Bytes) : Nil
    @output.write(slice)
  end

  def close_write : Nil
    @output.close
  end

  def close : Nil
    @output.close
    @input.close
  end
end

private def encode(bytes : Bytes) : String
  Base64.urlsafe_encode(bytes, padding: false)
end

private def token(signer = SIGNER, user = "me", exporter = EXPORTER, now = Time.utc, algorithm = "EdDSA") : String
  content = "#{encode(%({"alg":"#{algorithm}","typ":"JWT"}).to_slice)}.#{encode(Wire.claims(user, exporter, now).to_slice)}"
  "#{content}.#{encode(signer.sign(content.to_slice))}"
end

private def request(authorization = "", probe = "", agent = "SSH 3.0 test 0.1.7 experimental_spec_version=alpha-00") : HTTP::Headers
  headers = HTTP::Headers.new
  headers["user-agent"] = agent unless agent.empty?
  headers["authorization"] = authorization unless authorization.empty?
  headers[SSH3::PROBE_HEADER] = probe unless probe.empty?
  headers
end

private def limits(connections = 10, sessions = 20) : Ciphr::SSHD::Connection::Limits
  Ciphr::SSHD::Connection::Limits.new(-> { connections }, -> { nil.as(Int32?) }, -> { sessions })
end

private def handle(session : Ciphr::SSHD::Session) : Nil
  case session.command
  when "echo"
    IO.copy(session, session)
  when "both"
    session.print "out"
    session.stderr.print "err"
    session.exit_status = 3
  when "killed"
    session.exit_status = 137
    session.exit_signal = "KILL"
  when "big"
    session.write(Bytes.new(100_000, 1_u8))
  when "size"
    resized = Channel(Nil).new(1)
    session.on_resize { resized.send(nil) }
    resized.receive
    session.print "#{session.terminal.try(&.columns)}x#{session.terminal.try(&.rows)}"
  when "hold"
    # A command that goes on when the client is gone
    HOLD.receive
  when "wait"
    gone = Channel(Nil).new(1)
    session.on_close { gone.send(nil) }
    gone.receive
    GONE.send(nil)
  when nil
    session.print(session.subsystem || "shell #{session.terminal.try(&.type)}")
  end
end

private GONE = Channel(Nil).new(1)
private HOLD = Channel(Nil).new(1)

private def conversation(limits = limits(), terminals = true) : SSH3::Conversation
  SSH3::Conversation.new(
    ->(user : String, key : Ciphr::SSH::PublicKey) { user == "me" && key == KEY },
    ->(user : String) { user == "me" ? [public_key(STRANGER), KEY] : [] of Ciphr::SSH::PublicKey },
    Ciphr::SSHD::Connection::Handler.new { |session| handle(session); nil },
    terminals, ["sftp"], limits: limits)
end

private def log_in(conversation : SSH3::Conversation) : Nil
  conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}"), EXPORTER, STREAM).should be_a(SSH3::Accepted)
end

# Opens a channel and returns the end of the client.
private def open(conversation : SSH3::Conversation, type = "session", stream = STREAM, max_packet_size = Wire::MAX_PACKET_SIZE) : TestStream
  client, server = TestStream.pair
  Wire.write_channel_header(client, Wire::ChannelHeader.new(stream, type, max_packet_size))
  spawn { conversation.accept(server) }
  client
end

private def send(stream : IO, body : Wire::RequestBody) : Nil
  Wire.write_message(stream, Wire::Request.new(body, want_reply: true))
end

# Reads to the end of the stream.
private def result(stream : IO) : NamedTuple(out: String, err: String, requests: Array(Wire::RequestBody), others: Array(Wire::Message), largest: Int32)
  output, error = IO::Memory.new, IO::Memory.new
  requests = [] of Wire::RequestBody
  others = [] of Wire::Message
  largest = 0
  loop do
    case message = Wire.read_message(stream)
    in Wire::EndOfStream then break
    in Wire::Data
      largest = Math.max(largest, message.bytes.size)
      (message.type == 0 ? output : error).write(message.bytes)
    in Wire::Request                     then requests << message.body
    in Wire::Confirmation, Wire::Failure then others << message
    end
  end
  {out: output.to_s, err: error.to_s, requests: requests, others: others, largest: largest}
end

describe Ciphr::SSHD::SSH3::Conversation do
  describe "#authorize" do
    it "accepts a token that a key of the user has signed" do
      conversation = conversation()
      answer = conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}"), EXPORTER, STREAM)
      answer.should be_a(SSH3::Accepted)
      answer.status.should eq(200)
      version = Wire.read_version(answer.headers, Wire::Side::Server)
      version.half_close?.should be_true
      version.release.should eq(Ciphr::SSHD::VERSION)
      answer.headers.has_key?("www-authenticate").should be_false
      conversation.authenticated?.should be_true
      conversation.user.should eq("me")
    end

    it "rejects other tokens" do
      {
        token(signer: STRANGER),
        token(user: "you"),
        token(exporter: Bytes.new(32, 1_u8)),
        token(now: Time.utc - 1.minute),
        token(now: Time.utc + 1.minute),
        token(algorithm: "none"),
        token.rchop,
        "#{token}.x",
        "x" * 5000,
        "!",
      }.each do |value|
        conversation = conversation()
        answer = conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{value}"), EXPORTER, STREAM)
        answer.should be_a(SSH3::Rejected)
        answer.status.should eq(401)
        answer.headers["www-authenticate"].should eq("Bearer")
        answer.headers.has_key?(SSH3::PROBE_HEADER).should be_false
        conversation.authenticated?.should be_false
      end
      conversation = conversation()
      conversation.authorize("CONNECT", "ssh3", TARGET, request("Basic #{token}"), EXPORTER, STREAM).status.should eq(401)
      conversation.authorize("CONNECT", "ssh3", "/ssh3-term", request("Bearer #{token}"), EXPORTER, STREAM).status.should eq(401)
      conversation.authorize("CONNECT", "ssh3", "/ssh3-term?user=you", request("Bearer #{token(user: "you")}"), EXPORTER, STREAM).status.should eq(401)
    end

    it "answers as ssh3 does to other requests" do
      conversation = conversation()
      bearer = request("Bearer #{token}")
      conversation.authorize("CONNECT", "ssh3", "/other?user=me", bearer, EXPORTER, STREAM).status.should eq(404)
      conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}", agent: ""), EXPORTER, STREAM).status.should eq(403)
      conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}", agent: "curl/8"), EXPORTER, STREAM).status.should eq(403)
      conversation.authorize("GET", "ssh3", TARGET, bearer, EXPORTER, STREAM).status.should eq(400)
      conversation.authorize("CONNECT", "websocket", TARGET, bearer, EXPORTER, STREAM).status.should eq(400)
      conversation.authenticated?.should be_false
      log_in(conversation)
      # Only once
      conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}"), EXPORTER, 8_u64).status.should eq(400)
    end

    it "tells whether a key would be accepted" do
      conversation = conversation()
      answer = conversation.authorize("CONNECT", "ssh3", TARGET, request(probe: Base64.strict_encode(KEY.blob)), EXPORTER, STREAM)
      answer.status.should eq(401)
      answer.headers[SSH3::PROBE_HEADER].should eq("ok")
      answer.headers["www-authenticate"].should eq("Bearer")

      {Base64.strict_encode(public_key(STRANGER).blob), "!", "AAAA"}.each do |probe|
        answer = conversation.authorize("CONNECT", "ssh3", TARGET, request(probe: probe), EXPORTER, STREAM)
        answer.status.should eq(401)
        answer.headers[SSH3::PROBE_HEADER].should eq("rejected")
      end
      # As ssh3 answers, which does not know the header
      conversation.authorize("CONNECT", "ssh3", TARGET, request, EXPORTER, STREAM).headers.has_key?(SSH3::PROBE_HEADER).should be_false
      conversation.authenticated?.should be_false
    end

    it "ends the connection after too many failures" do
      conversation = conversation()
      probe = request(probe: Base64.strict_encode(KEY.blob))
      SSH3::MAX_PROBES.times do
        answer = conversation.authorize("CONNECT", "ssh3", TARGET, probe, EXPORTER, STREAM).as(SSH3::Rejected)
        answer.headers[SSH3::PROBE_HEADER].should eq("ok")
        answer.close.should be_false
      end
      # Further ones are failures.
      conversation.authorize("CONNECT", "ssh3", TARGET, probe, EXPORTER, STREAM).headers[SSH3::PROBE_HEADER].should eq("rejected")
      (SSH3::MAX_FAILURES - 1).times do
        conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer x"), EXPORTER, STREAM).as(SSH3::Rejected).close.should be_false
      end
      conversation.authorize("CONNECT", "ssh3", TARGET, request, EXPORTER, STREAM).as(SSH3::Rejected).close.should be_true
    end

    it "asks about the keys that a token is tried with only" do
      listed = [] of Ciphr::SSH::PublicKey
      conversation = SSH3::Conversation.new(
        ->(_user : String, _key : Ciphr::SSH::PublicKey) { true },
        ->(_user : String) { listed },
        Ciphr::SSHD::Connection::Handler.new { |_session| nil }, limits: limits)
      probe = request(probe: Base64.strict_encode(KEY.blob))
      conversation.authorize("CONNECT", "ssh3", TARGET, probe, EXPORTER, STREAM).headers[SSH3::PROBE_HEADER].should eq("rejected")
      listed << KEY
      conversation.authorize("CONNECT", "ssh3", TARGET, probe, EXPORTER, STREAM).headers[SSH3::PROBE_HEADER].should eq("ok")
    end

    it "lets only one of the requests at the same time log in" do
      limits = limits(connections: 5)
      started = Channel(Nil).new(2)
      conversation = SSH3::Conversation.new(
        ->(_user : String, _key : Ciphr::SSH::PublicKey) { true },
        # Like reading a file: other fibers run meanwhile.
        ->(_user : String) { started.send(nil); sleep 20.milliseconds; [KEY] },
        Ciphr::SSHD::Connection::Handler.new { |_session| nil }, limits: limits)
      answers = Channel(Int32).new(2)
      2.times do |i|
        spawn { answers.send(conversation.authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}"), EXPORTER, 4_u64 * i).status) }
      end
      [answers.receive, answers.receive].sort!.should eq([200, 400])
      conversation.close
      # No connection is left taken.
      5.times { limits.acquire_connection("me").should be_true }
      limits.acquire_connection("me").should be_false
    end

    it "keeps the limit of connections, and gives them back" do
      limits = limits(connections: 1)
      first = conversation(limits)
      log_in(first)
      answer = conversation(limits).authorize("CONNECT", "ssh3", TARGET, request("Bearer #{token}"), EXPORTER, STREAM)
      answer.status.should eq(503)
      first.close
      first.close
      log_in(conversation(limits))
    end
  end

  describe "#accept" do
    it "sends what is written at once" do
      conversation = SSH3::Conversation.new(
        ->(_user : String, _key : Ciphr::SSH::PublicKey) { true },
        ->(_user : String) { [KEY] },
        Ciphr::SSHD::Connection::Handler.new { |session| session.print "name? "; session.puts "hello #{session.gets}"; nil },
        limits: limits)
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Shell.new)
      Wire.read_message(stream).should eq(Wire::Confirmation.new)
      Wire.read_message(stream).should eq(Wire::Data.new("name? ".to_slice))
      Wire.write_message(stream, Wire::Data.new("me\n".to_slice))
      result(stream)[:out].should eq("hello me\n")
    end

    it "runs a command and ends the stream after the exit status" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Exec.new("both"))
      result = result(stream)
      result[:out].should eq("out")
      result[:err].should eq("err")
      result[:requests].should eq([Wire::ExitStatus.new(3_u64)])
      result[:others].should eq([Wire::Confirmation.new])
    end

    it "keeps the place of a session until its command has ended, also after a protocol error" do
      limits = limits(sessions: 1)
      conversation = conversation(limits)
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Exec.new("hold"))
      Wire.read_message(stream).should eq(Wire::Confirmation.new)
      # Not a message
      stream.write(Bytes[0x3f])
      sleep 20.milliseconds

      3.times do
        other = open(conversation)
        result(other)[:others].should eq([Wire::Failure.new(SSH3::RESOURCE_SHORTAGE, "too many sessions")])
      end
      limits.acquire_session.should be_false

      HOLD.send(nil)
      sleep 20.milliseconds
      other = open(conversation)
      send(other, Wire::Exec.new("both"))
      result(other)[:out].should eq("out")
    end

    it "takes the end of the stream for the end of the input only" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Exec.new("echo"))
      Wire.write_message(stream, Wire::Data.new("hello ".to_slice))
      Wire.write_message(stream, Wire::Data.new("ignored".to_slice, Wire::STDERR))
      Wire.write_message(stream, Wire::Data.new("world".to_slice))
      stream.close_write
      result = result(stream)
      result[:out].should eq("hello world")
      result[:requests].should eq([Wire::ExitStatus.new(0_u64)])
    end

    it "tells the signal that ended a command" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Exec.new("killed"))
      result(stream)[:requests].should eq([Wire::ExitSignal.new("KILL", false, "")])
    end

    it "sends no more in a message than the client takes" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation, max_packet_size: 1000_u64)
      send(stream, Wire::Exec.new("big"))
      result = result(stream)
      result[:out].bytesize.should eq(100_000)
      (900..1000).should contain(result[:largest])
    end

    it "opens and resizes a terminal" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Pty.new("xterm", 80_u64, 24_u64, 0_u64, 0_u64, Bytes.empty))
      send(stream, Wire::Exec.new("size"))
      # Until the command waits for the new size
      sleep 50.milliseconds
      send(stream, Wire::WindowChange.new(100_u64, 30_u64, 0_u64, 0_u64))
      result(stream)[:out].should eq("100x30")

      stream = open(conversation)
      send(stream, Wire::Pty.new("vt100", 80_u64, 24_u64, 0_u64, 0_u64, Bytes.empty))
      send(stream, Wire::Shell.new)
      result(stream)[:out].should eq("shell vt100")

      other = conversation(terminals: false)
      log_in(other)
      stream = open(other)
      send(stream, Wire::Pty.new("vt100", 80_u64, 24_u64, 0_u64, 0_u64, Bytes.empty))
      send(stream, Wire::Shell.new)
      result(stream)[:out].should eq("shell ")
    end

    it "runs the subsystems of the server only" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Subsystem.new("sftp"))
      result(stream)[:out].should eq("sftp")

      stream = open(conversation)
      send(stream, Wire::Subsystem.new("other"))
      result = result(stream)
      result[:out].should eq("")
      result[:requests].empty?.should be_true
    end

    it "refuses other channels, and channels without a login" do
      conversation = conversation()
      result(open(conversation))[:others].empty?.should be_true
      log_in(conversation)
      result(open(conversation, stream: 8_u64))[:others].empty?.should be_true
      result(open(conversation, type: "direct-tcp"))[:others].should eq([Wire::Failure.new(3_u64, "unknown channel type")])
    end

    it "keeps the limit of sessions, and gives them back" do
      conversation = conversation(limits(sessions: 1))
      log_in(conversation)
      first = open(conversation)
      send(first, Wire::Exec.new("echo"))
      Wire.read_message(first).should eq(Wire::Confirmation.new)
      result(open(conversation))[:others].should eq([Wire::Failure.new(4_u64, "too many sessions")])
      first.close_write
      result(first)
      Fiber.yield
      second = open(conversation)
      send(second, Wire::Exec.new("both"))
      result(second)[:out].should eq("out")
    end

    it "tells the command when the client is gone" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      send(stream, Wire::Exec.new("wait"))
      Wire.read_message(stream).should eq(Wire::Confirmation.new)
      conversation.close
      select
      when GONE.receive
      when timeout(5.seconds)
        fail "the command was not told"
      end
    end

    it "ends a channel without a command at the end of its stream" do
      conversation = conversation()
      log_in(conversation)
      stream = open(conversation)
      stream.close_write
      result(stream)[:requests].should eq([Wire::ExitStatus.new(0_u64)])
    end
  end
end

describe Ciphr::SSHD::Server do
  it "signs a certificate for its host key, the same each time" do
    host_key = Ciphr::SSH::HostKey.generate
    server = Ciphr::SSHD::Server.new(host_key)
    chain, key = server.tls_identity
    chain.should eq(Ciphr::SSHD::Server.new(host_key).tls_identity[0])
    key.to_slice.should eq(host_key.to_slice)
    certificate = Ciphr::TLS::Certificate.new(chain[0])
    certificate.dns_names.should eq(["selfsigned.ssh3"])
    certificate.public_key.should eq(key.public_key)
  end

  it "uses the configured certificate instead" do
    configured = Ciphr::SSHD::Certificate.load("#{__DIR__}/fixtures/tls/chain1.pem", "#{__DIR__}/fixtures/tls/key1.pem")
    chain, key = Ciphr::SSHD::Server.new(Ciphr::SSH::HostKey.generate).tls_identity(configured)
    chain.should eq(configured.chain)
    key.to_slice.should eq(configured.key)

    # Also one with a key on P-384
    configured = Ciphr::SSHD::Certificate.load("#{__DIR__}/fixtures/tls/cert_p384.pem", "#{__DIR__}/fixtures/tls/key_p384.pem")
    chain, key = Ciphr::SSHD::Server.new(Ciphr::SSH::HostKey.generate).tls_identity(configured)
    chain.should eq(configured.chain)
    key.should be_a(Ciphr::P384::PrivateKey)
    key.to_slice.should eq(configured.key)
  end

  it "needs the block for the keys before it serves HTTP/3" do
    server = Ciphr::SSHD::Server.new(Ciphr::SSH::HostKey.generate)
    server.authenticate { |_user, _key| true }
    server.handle { |_session| }
    expect_raises(ArgumentError) { server.conversation("peer") }
    server.authorized_keys { |_user| [KEY] }
    server.conversation("peer").should be_a(SSH3::Conversation)
  end
end

describe Ciphr::SSHD::Login do
  it "lists the Ed25519 keys of a user" do
    other = public_key(STRANGER)
    directory = File.tempname.tap { |path| Dir.mkdir(path, 0o700) }
    path = File.join(directory, "keys")
    File.write(path, "# comment\nssh-rsa AAAA x\nno-pty #{KEY}\n#{KEY} me\n\n#{other}\nssh-ed25519 !\n", perm: 0o600)
    user = System::User.find_by(id: LibC.getuid.to_s).username

    Ciphr::SSHD::Login.authorized_keys(user, path, permit_root: true).should eq([KEY, other])
    Ciphr::SSHD::Login.authorized_keys("no-such-user", path).empty?.should be_true

    # Comments in another encoding, a key twice, and no end of the last line
    File.open(path, "w", perm: 0o600) do |file|
      file.write("# caf\xe9\n".to_slice)
      file.write("  #{KEY} \xff\xfe me\n#{KEY}\n\t#{other}\tother \x80\nssh-ed25519 \xff\xff\n#{KEY}".to_slice)
    end
    Ciphr::SSHD::Login.authorized_keys(user, path, permit_root: true).should eq([KEY, other])
    Ciphr::SSHD::Login.authorized?(user, KEY, path, permit_root: true).should be_true

    File.write(path, Array.new(40) { |index| public_key(Ed25519Signer.new(Bytes.new(32, (index + 20).to_u8))).to_s }.join("\n"), perm: 0o600)
    Ciphr::SSHD::Login.authorized_keys(user, path, permit_root: true).size.should eq(Ciphr::SSHD::Login::MAX_KEYS)
    File.chmod(path, 0o622)
    Ciphr::SSHD::Login.authorized_keys(user, path, permit_root: true).empty?.should be_true
  ensure
    FileUtils.rm_rf(directory) if directory
  end
end
