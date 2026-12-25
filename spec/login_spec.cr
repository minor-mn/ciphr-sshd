require "./spec_helper"
require "file_utils"

private alias Login = Ciphr::SSHD::Login
private alias Message = Ciphr::SSH::Message

private USER   = `id -un`.chomp
private ROOT   = `id -u`.chomp == "0"
private SIGNER = Ed25519Signer.new(Bytes.new(32, 1_u8))
private KEY    = public_key(SIGNER)

private def key_line(signer = SIGNER) : String
  blob = Ciphr::SSH::Writer.build do |w|
    w.string("ssh-ed25519")
    w.string(signer.public_key)
  end
  "ssh-ed25519 #{Base64.strict_encode(blob)} me@host"
end

private def with_login(user = USER, &)
  server = Ciphr::SSHD::Server.new(Ciphr::SSH::HostKey.new(Bytes.new(32, 7_u8)))
  server.terminals = true
  server.subsystems = ["sftp"]
  server.authenticate { |_, key| key == KEY }
  server.handle { |session| Login.run(session) }
  listener = TCPServer.new("127.0.0.1", 0)
  spawn { server.listen(listener) }
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  socket.tcp_nodelay = true
  socket.read_timeout = 10.seconds
  client = TestClient.new(socket)
  begin
    client.handshake
    client.login(SIGNER, user)
    yield client
  ensure
    client.close
    server.close
  end
end

private def wait_until(&) : Nil
  100.times do
    return if yield
    sleep 0.05.seconds
  end
  fail "timed out"
end

# Creates a user with a home directory. Only in throwaway containers.
private def create_user(name) : String
  Process.run("useradd", ["-m", "-s", "/bin/bash", name]).success?.should be_true
  "/home/#{name}"
end

describe Ciphr::SSHD::Login do
  it "runs a command with separate outputs and its exit status" do
    with_login do |client|
      client.exec(client.open_session, "echo out; echo err >&2; exit 7")
      client.finish.should eq({"out\n", "err\n", 7})
    end
  end

  it "passes the input on" do
    with_login do |client|
      channel = client.open_session
      client.exec(channel, "wc -c")
      40.times { client.send(Message::CHANNEL_DATA, channel, Bytes.new(20_000)) }
      client.send(Message::CHANNEL_EOF, channel)
      client.finish[0].strip.should eq "800000"
    end
  end

  it "sets the environment" do
    with_login do |client|
      channel = client.open_session
      {"LANG" => Message::CHANNEL_SUCCESS, "LD_PRELOAD" => Message::CHANNEL_FAILURE}.each do |name, reply|
        client.request(channel, "env") do |w|
          w.string(name)
          w.string("ja_JP.UTF-8")
        end
        client.expect(reply)
      end
      client.exec(channel, %(echo "$USER $LANG $LD_PRELOAD"; pwd))
      home = System::User.find_by(name: USER).home_directory
      client.finish[0].should eq "#{USER} ja_JP.UTF-8 \n#{home}\n"
    end
  end

  it "reports a signal as in shells" do
    with_login do |client|
      client.exec(client.open_session, "kill -TERM $$")
      client.finish[2].should eq 143
    end
  end

  it "restores ignored signals" do
    with_login do |client|
      client.exec(client.open_session, "(kill -PIPE $BASHPID 2>/dev/null || sh -c 'kill -PIPE $$'); echo $?")
      client.finish[0].should eq "141\n"
    end
  end

  it "does not pass the sockets of the server on" do
    with_login do |client|
      client.exec(client.open_session, "for fd in /dev/fd/*; do test -S $fd && echo $fd; done; echo end")
      client.finish[0].should eq "end\n"
    end
  end

  it "runs a command in a terminal" do
    with_login do |client|
      channel = client.open_session
      client.request_terminal(channel).should eq Message::CHANNEL_SUCCESS
      client.exec(channel, "test -t 0 && test -t 1 && test -t 2 && echo $TERM; stty size </dev/tty; exit 5")
      client.finish.should eq({"xterm-test\r\n30 100\r\n", "", 5})
    end
  end

  it "sends all output of a terminal" do
    with_login do |client|
      channel = client.open_session(window: 10 << 20)
      client.request_terminal(channel)
      client.exec(channel, "seq 100000")
      client.finish[0].lines.size.should eq 100_000
    end
  end

  it "resizes the terminal and echoes the input" do
    with_login do |client|
      channel = client.open_session
      client.request_terminal(channel)
      client.exec(channel, "read x; stty size; echo got $x")
      client.write_packet(Ciphr::SSH::Writer.build(Message::CHANNEL_REQUEST) do |w|
        w.uint32(channel)
        w.string("window-change")
        w.bool(false)
        {120, 40, 0, 0}.each { |value| w.uint32(value) }
      end)
      client.send(Message::CHANNEL_DATA, channel, "hi\r")
      client.finish[0].should eq "hi\r\n40 120\r\ngot hi\r\n"
    end
  end

  it "does not wait for background processes with the terminal" do
    with_login do |client|
      channel = client.open_session
      client.request_terminal(channel)
      client.exec(channel, "trap '' HUP; sleep 5 & echo done")
      client.finish[0].should eq "done\r\n"
    end
  end

  it "ends the shell when the client disappears" do
    path = File.tempname
    with_login do |client|
      channel = client.open_session
      client.request_terminal(channel)
      client.exec(channel, "echo $$ > #{path}; cat")
      wait_until { File.exists?(path) && !File.empty?(path) }
    end
    pid = File.read(path).to_i64
    wait_until { !Process.exists?(pid) }
  ensure
    File.delete?(path) if path
  end

  it "ends a command without a terminal when the client disappears" do
    path = File.tempname
    with_login do |client|
      client.exec(client.open_session, "(sleep 1; echo child >> #{path}) & echo $$ > #{path}; wait; echo shell >> #{path}")
      wait_until { File.exists?(path) && !File.empty?(path) }
    end
    pid = File.read(path).to_i64
    wait_until { !Process.exists?(pid) }
    sleep 1.2.seconds
    File.read(path).should eq "#{pid}\n"
  ensure
    File.delete?(path) if path
  end

  it "lets a command go on that ignores the end of the client" do
    path = File.tempname
    with_login do |client|
      client.exec(client.open_session, "trap '' HUP; touch #{path}; sleep 0.5; echo done > #{path}")
      wait_until { File.exists?(path) }
    end
    wait_until { File.read(path) == "done\n" }
  ensure
    File.delete?(path) if path
  end

  it "serves files to sftp" do
    with_login do |client|
      channel = client.open_session
      client.request(channel, "subsystem", &.string("other"))
      client.expect(Message::CHANNEL_FAILURE)
      client.request(channel, "subsystem", &.string("sftp"))
      client.expect(Message::CHANNEL_SUCCESS)
      # Version 3, and the path of the current directory
      client.send(Message::CHANNEL_DATA, channel, Bytes[0, 0, 0, 5, 1, 0, 0, 0, 3, 0, 0, 0, 10, 16, 0, 0, 0, 1, 0, 0, 0, 1, 46])
      client.send(Message::CHANNEL_EOF, channel)
      output, error, status = client.finish
      output.should contain "posix-rename@openssh.com"
      output.should contain System::User.find_by(name: USER).home_directory
      {error, status}.should eq({"", 0})
    end
  end

  it "takes the place of scp" do
    path = File.tempname("with space")
    with_login do |client|
      channel = client.open_session
      client.exec(channel, "scp -p -t '#{path}'; echo $?")
      client.send(Message::CHANNEL_DATA, channel, "C0600 5 name\nhello\0")
      client.send(Message::CHANNEL_EOF, channel)
      client.finish.should eq({"\0\0\u00000\n", "", 0})
      File.read(path).should eq "hello"

      channel = client.open_session(1)
      # The shell expands the name.
      client.exec(channel, "scp -f #{path.sub("with space", "with*")}")
      client.send(Message::CHANNEL_DATA, channel, "\0\0\0")
      client.finish[0].should eq "C0600 5 #{File.basename(path)}\nhello\0"
    end
  ensure
    File.delete?(path) if path
  end

  describe ".authorized?" do
    it "reads a file of keys" do
      stranger = Ed25519Signer.new(Bytes.new(32, 2_u8))
      file = File.tempfile("keys", &.print("# comment\n\nssh-rsa AAAA x\ncommand=\"x\" #{key_line(stranger)}\n#{key_line}\n"))
      Login.authorized?(USER, KEY, file.path).should be_true
      Login.authorized?(USER, public_key(stranger), file.path).should be_false
      Login.authorized?("no-such-user", KEY, file.path).should be_false
      Login.authorized?("", KEY, file.path).should be_false
      Login.authorized?("root", KEY, file.path).should be_false unless ROOT
    ensure
      file.try &.delete
    end

    it "does not wait for a named pipe" do
      path = File.tempname("keys")
      Process.run("mkfifo", [path]).success?.should be_true
      Login.authorized?(USER, KEY, path).should be_false
      Login.authorized?(USER, KEY, "#{path}-missing").should be_false
    ensure
      File.delete?(path) if path
    end
  end

  # These run in a container, see README.md.
  if ROOT && ENV["CREATE_USERS"]?
    it "logs in other users without the rights of root" do
      create_user("alice")
      with_login("alice") do |client|
        channel = client.open_session
        client.request_terminal(channel)
        client.exec(channel, "id -un; id -Gn; stat -c %U $(tty); cat /etc/shadow >/dev/null 2>&1 || echo denied; pwd")
        client.finish[0].should eq "alice\r\nalice\r\nalice\r\ndenied\r\n/home/alice\r\n"

        channel = client.open_session(1)
        client.request_terminal(channel)
        client.request(channel, "shell") { }
        client.expect(Message::CHANNEL_SUCCESS)
        client.send(Message::CHANNEL_DATA, channel, "shopt login_shell; echo $0; exit 4\r")
        output, _, status = client.finish
        # The emulation of Rosetta replaces the name of a program by its path.
        if `bash -c 'exec -a probe bash -c "echo \\$0"'`.chomp == "probe"
          output.should match /login_shell\s+on\r\n.*-bash\r\n/m
        end
        status.should eq 4
      end
    end

    it "serves files with the rights of the user, if the shell allows it" do
      create_user("carol")
      create_user("dave")
      # A shell whose configuration prints something
      create_user("erin")
      Dir.mkdir("/opt/noisy")
      File.write("/opt/noisy/bash", "#!/bin/bash\necho noise\nexec /bin/bash \"$@\"\n", perm: 0o755)
      Process.run("usermod", ["-s", "/opt/noisy/bash", "erin"])
      Process.run("usermod", ["-s", "/usr/sbin/nologin", "dave"])
      requests = IO::Memory.new
      {
        Bytes[1, 0, 0, 0, 3],
        Ciphr::SSH::Writer.build(3_u8) do |w|
          w.uint32(1)
          w.string("/etc/shadow")
          w.uint32(1)
          w.uint32(0)
        end,
      }.each do |request|
        requests.write_bytes(request.size.to_u32, IO::ByteFormat::BigEndian)
        requests.write(request)
      end

      {"carol" => "Permission denied", "erin" => "Permission denied", "dave" => "not available"}.each do |user, answer|
        with_login(user) do |client|
          channel = client.open_session
          client.request(channel, "subsystem", &.string("sftp"))
          client.expect(Message::CHANNEL_SUCCESS)
          client.send(Message::CHANNEL_DATA, channel, requests.to_slice)
          client.send(Message::CHANNEL_EOF, channel)
          output = client.finish[0].scrub
          output.should contain answer
          output.should_not contain "noise"
        end
      end
    end

    it "checks the owner and permissions of authorized_keys" do
      home = create_user("bob")
      Login.authorized?("bob", KEY).should be_false
      Dir.mkdir("#{home}/.ssh", 0o700)
      File.write("#{home}/.ssh/authorized_keys", key_line, perm: 0o600)
      Process.run("chown", ["-R", "bob", "#{home}/.ssh"])
      Login.authorized?("bob", KEY).should be_true

      {home, "#{home}/.ssh", "#{home}/.ssh/authorized_keys"}.each do |path|
        mode = File.info(path).permissions
        File.chmod(path, mode.value | 0o020)
        Login.authorized?("bob", KEY).should be_false
        File.chmod(path, mode)
      end
      Login.authorized?("bob", KEY).should be_true
      Process.run("chown", ["daemon", "#{home}/.ssh/authorized_keys"])
      Login.authorized?("bob", KEY).should be_false
    end
  end
end
