require "./spec_helper"
require "file_utils"

private alias Reader = Ciphr::SSH::Reader
private alias Writer = Ciphr::SSH::Writer

private OK          = 0
private EOF         = 1
private NO_FILE     = 2
private DENIED      = 3
private FAILURE     = 4
private BAD_MESSAGE = 5
private UNSUPPORTED = 8

private class SFTPClient
  @id = 0_u32

  def initialize(@io : IO)
    write(Writer.build(1_u8, &.uint32(3)))
    read[0, 5].should eq Bytes[2, 0, 0, 0, 3]
  end

  # Returns the type of the reply and a reader for the rest.
  def request(type : Int, & : Writer ->) : {UInt8, Reader}
    @id += 1
    write(Writer.build(type.to_u8) do |w|
      w.uint32(@id)
      yield w
    end)
    reader = Reader.new(read)
    reply = reader.byte
    reader.uint32.should eq @id
    {reply, reader}
  end

  def status(type : Int, & : Writer ->) : UInt32
    reply, reader = request(type) { |w| yield w }
    reply.should eq 101
    reader.uint32
  end

  def handle(type : Int, & : Writer ->) : Bytes
    reply, reader = request(type) { |w| yield w }
    reply.should eq 102
    reader.string
  end

  def open(path : String, flags : Int, mode : Int? = nil) : Bytes
    handle(3) { |w| open_arguments(w, path, flags, mode) }
  end

  def open_arguments(w, path, flags, mode = nil) : Nil
    w.string(path)
    w.uint32(flags)
    w.uint32(mode ? 4 : 0)
    w.uint32(mode) if mode
  end

  def close(handle : Bytes) : UInt32
    status(4, &.string(handle))
  end

  def write_file(handle : Bytes, offset : Int, data : Bytes | String) : UInt32
    status(6) do |w|
      w.string(handle)
      w.uint64(offset)
      w.string(data)
    end
  end

  def read_file(handle : Bytes, offset : Int, size : Int) : Bytes?
    reply, reader = request(5) do |w|
      w.string(handle)
      w.uint64(offset)
      w.uint32(size)
    end
    return reader.string if reply == 103
    reader.uint32.should eq EOF
    nil
  end

  def name(type : Int, & : Writer ->) : String
    reply, reader = request(type) { |w| yield w }
    reply.should eq 104
    reader.uint32.should eq 1
    reader.text
  end

  private def write(message : Bytes) : Nil
    @io.write_bytes(message.size.to_u32, IO::ByteFormat::BigEndian)
    @io.write(message)
    @io.flush
  end

  private def read : Bytes
    packet = Bytes.new(@io.read_bytes(UInt32, IO::ByteFormat::BigEndian))
    @io.read_fully(packet)
    packet
  end
end

# Yields a client and an empty directory.
private def with_sftp(&)
  directory = File.realpath(File.tempname.tap { |path| Dir.mkdir(path) })
  server, socket = UNIXSocket.pair
  socket.read_timeout = 5.seconds
  spawn do
    Ciphr::SSHD::SFTP.new(server, server).run
  ensure
    server.close
  end
  yield SFTPClient.new(socket), directory
ensure
  socket.try &.close
  FileUtils.rm_rf(directory) if directory
end

describe Ciphr::SSHD::SFTP do
  it "writes and reads files" do
    with_sftp do |client, directory|
      path = File.join(directory, "file")
      handle = client.open(path, 0x02 | 0x08 | 0x10, 0o640)
      client.write_file(handle, 5, "world").should eq OK
      client.write_file(handle, 0, "hello").should eq OK
      client.close(handle).should eq OK
      client.close(handle).should eq FAILURE
      File.read(path).should eq "helloworld"
      File.info(path).permissions.value.should eq 0o640

      handle = client.open(path, 0x01)
      client.read_file(handle, 3, 4).should eq "lowo".to_slice
      client.read_file(handle, 8, 100).should eq "ld".to_slice
      client.read_file(handle, 10, 100).should be_nil
      client.write_file(handle, 0, "x").should_not eq OK
      client.close(handle).should eq OK
    end
  end

  it "respects the flags to open files" do
    with_sftp do |client, directory|
      path = File.join(directory, "file")
      client.status(3) { |w| client.open_arguments(w, path, 0x02) }.should eq NO_FILE
      File.write(path, "0123")
      client.status(3) { |w| client.open_arguments(w, path, 0x02 | 0x08 | 0x20) }.should eq FAILURE

      handle = client.open(path, 0x01 | 0x02)
      client.write_file(handle, 1, "x").should eq OK
      client.read_file(handle, 0, 10).should eq "0x23".to_slice
      client.close(handle)

      client.close(client.open(path, 0x02 | 0x10))
      File.size(path).should eq 0
    end
  end

  it "limits the size of reads and reuses the read buffer safely" do
    with_sftp do |client, directory|
      path = File.join(directory, "file")
      expected = Bytes.new(600_000) { |i| ((i * 31 + 7) & 0xff).to_u8 }
      File.write(path, expected)

      handle = client.open(path, 0x01)
      first = client.read_file(handle, 0, UInt32::MAX).not_nil!
      first.size.should eq 255 * 1024
      first.should eq expected[0, 255 * 1024]

      small = client.read_file(handle, 123, 77).not_nil!
      small.should eq expected[123, 77]

      tail_offset = 600_000 - 1024
      tail = client.read_file(handle, tail_offset, 50_000).not_nil!
      tail.should eq expected[tail_offset, 1024]

      client.read_file(handle, 600_000, 100).should be_nil
      client.close(handle).should eq OK
    end
  end

  it "limits open file and directory handles" do
    with_sftp do |client, directory|
      file_path = File.join(directory, "file")
      File.write(file_path, "x")

      handles = Array.new(50) { client.open(file_path, 0x01) }
      handles.concat(Array.new(50) { client.handle(11, &.string(directory)) })

      client.status(3) { |w| client.open_arguments(w, file_path, 0x01) }.should eq FAILURE
      client.status(11, &.string(directory)).should eq FAILURE

      client.close(handles.pop).should eq OK
      extra = client.handle(11, &.string(directory))
      client.close(extra).should eq OK
      handles.each { |h| client.close(h).should eq OK }
    end
  end

  it "lists directories" do
    with_sftp do |client, directory|
      names = Array.new(250) { |i| "file#{i}" }
      names.each { |name| File.touch(File.join(directory, name)) }
      File.symlink("missing", File.join(directory, "link"))

      handle = client.handle(11, &.string(directory))
      listed = {} of String => String
      loop do
        reply, reader = client.request(12, &.string(handle))
        break reader.uint32.should eq EOF unless reply == 104
        reader.uint32.times do
          name = reader.text
          listed[name] = reader.text
          reader.uint32.should eq 15
          reader.bytes(28)
        end
      end
      listed.keys.sort!.should eq (names + [".", "..", "link"]).sort!
      listed["file1"].should match /\A-rw.{7} .* file1\z/
      listed["link"].should start_with "l"
      listed["."].should start_with "d"
      client.close(handle).should eq OK
      client.status(11, &.string(File.join(directory, "file1"))).should eq NO_FILE
    end
  end

  it "returns and changes attributes" do
    with_sftp do |client, directory|
      path = File.join(directory, "file")
      File.write(path, "12345")
      File.symlink("file", File.join(directory, "link"))

      client.status(9) do |w|
        w.string(path)
        w.uint32(0x01 | 0x04 | 0x08)
        w.uint64(3)
        w.uint32(0o600)
        w.uint32(1_000_000)
        w.uint32(2_000_000)
      end.should eq OK

      {17 => 0o100600, 7 => 0o120000}.each do |type, mode|
        reply, reader = client.request(type, &.string(File.join(directory, "link")))
        reply.should eq 105
        reader.uint32.should eq 15
        size = reader.uint64
        reader.uint64
        actual_mode = reader.uint32
        if type == 17
          {size, actual_mode, reader.uint32, reader.uint32}.should eq({3, mode, 1_000_000, 2_000_000})
        else
          (actual_mode & 0o170000).should eq mode
        end
      end

      handle = client.open(path, 0x02)
      client.status(10) do |w|
        w.string(handle)
        w.uint32(0x01 | 0x04 | 0x08)
        w.uint64(1)
        w.uint32(0o644)
        w.uint32(5)
        w.uint32(7)
      end.should eq OK
      info = File.info(path)
      {info.size, info.permissions.value, info.modification_time.to_unix}.should eq({1, 0o644, 7})
      client.status(17, &.string(path + "x")).should eq NO_FILE
    end
  end

  it "changes the size of a file that may only be written" do
    with_sftp do |client, directory|
      path = File.join(directory, "file")
      File.write(path, "hello", perm: 0o200)
      client.status(9) do |w|
        w.string(path)
        w.uint32(1)
        w.uint64(2)
      end.should eq OK
      File.size(path).should eq 2
    end
  end

  it "creates, renames and removes" do
    with_sftp do |client, directory|
      a, b, c = {"a", "b", "c"}.map { |name| File.join(directory, name) }
      client.status(14) { |w| w.string(a); w.uint32(0) }.should eq OK
      client.status(14) { |w| w.string(a); w.uint32(0) }.should eq FAILURE
      client.status(13, &.string(a)).should eq FAILURE
      File.write(b, "b")
      File.write(c, "c")
      client.status(15, &.string(b)).should eq FAILURE

      client.status(18) { |w| w.string(b); w.string(c) }.should eq FAILURE
      File.read(c).should eq "c"
      client.status(18) { |w| w.string(b); w.string(b + "2") }.should eq OK
      client.status(18) { |w| w.string(a); w.string(a + "2") }.should eq OK
      client.status(200) { |w| w.string("posix-rename@openssh.com"); w.string(b + "2"); w.string(c) }.should eq OK
      File.read(c).should eq "b"
      client.status(200) { |w| w.string("hardlink@openssh.com"); w.string(c); w.string(b) }.should eq OK

      client.status(20) { |w| w.string("target"); w.string(directory + "/link") }.should eq OK
      client.name(19, &.string(directory + "/link")).should eq "target"
      client.status(13, &.string(directory + "/link")).should eq OK
      client.status(13, &.string(b)).should eq OK
      client.status(13, &.string(c)).should eq OK
      client.status(15, &.string(a + "2")).should eq OK
      Dir.empty?(directory).should be_true
    end
  end

  it "resolves paths" do
    with_sftp do |client, directory|
      Dir.mkdir(File.join(directory, "a"))
      client.name(16, &.string("#{directory}/a/../a/.")).should eq "#{directory}/a"
      client.name(16, &.string("#{directory}/new")).should eq "#{directory}/new"
      client.status(16, &.string("#{directory}/new/x")).should eq NO_FILE
      client.name(16, &.string(".")).should eq File.realpath(".")
      client.name(200) { |w| w.string("expand-path@openssh.com"); w.string("~") }.should eq File.realpath(ENV["HOME"])
    end
  end

  it "survives malformed requests" do
    with_sftp do |client, _|
      client.status(99) { }.should eq UNSUPPORTED
      client.status(200, &.string("unknown")).should eq UNSUPPORTED
      client.status(17) { }.should eq BAD_MESSAGE
      client.status(17, &.uint32(UInt32::MAX)).should eq BAD_MESSAGE
      client.status(17, &.string("a\0b")).should eq FAILURE
      client.close(Bytes[1]).should eq FAILURE
      client.close(Bytes[0, 0, 0, 9]).should eq FAILURE
      client.name(16, &.string("/")).should eq "/"
    end
  end
end
