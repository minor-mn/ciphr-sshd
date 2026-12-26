require "system/group"
require "system/user"
require "ciphr-ssh/wire"
require "./posix"

module Ciphr::SSHD
  # The server side of SFTP version 3 (draft-ietf-secsh-filexfer-02), with some
  # extensions of OpenSSH.
  #
  # It runs with the rights of the process, which are the only restriction.
  class SFTP
    # Larger packets end the connection, larger reads are shortened.
    private MAX_PACKET_SIZE  = 256 * 1024
    private MAX_READ_SIZE    = 255 * 1024
    private DATA_HEADER_SIZE = 13

    # Directory entries per reply.
    private MAX_ENTRIES = 100

    # Open files and directories at the same time.
    private MAX_HANDLES = 100

    private EXTENSIONS = {
      "posix-rename@openssh.com" => "1",
      "hardlink@openssh.com"     => "1",
      "fsync@openssh.com"        => "1",
      "expand-path@openssh.com"  => "1",
    }

    private enum Request : UInt8
      Init     =   1
      Open     =   3
      Close    =   4
      Read     =   5
      Write    =   6
      Lstat    =   7
      Fstat    =   8
      Setstat  =   9
      Fsetstat =  10
      Opendir  =  11
      Readdir  =  12
      Remove   =  13
      Mkdir    =  14
      Rmdir    =  15
      Realpath =  16
      Stat     =  17
      Rename   =  18
      Readlink =  19
      Symlink  =  20
      Extended = 200
    end

    private enum Reply : UInt8
      Version =   2
      Status  = 101
      Handle  = 102
      Data    = 103
      Name    = 104
      Attrs   = 105
    end

    private enum Status : UInt32
      Ok               = 0
      Eof              = 1
      NoSuchFile       = 2
      PermissionDenied = 3
      Failure          = 4
      BadMessage       = 5
      Unsupported      = 8
    end

    @[Flags]
    private enum OpenFlags : UInt32
      Read
      Write
      Append
      Create
      Truncate
      Exclusive
    end

    @[Flags]
    private enum AttributeFlags : UInt32
      Size
      Owner
      Permissions
      Times
      Extended    = 0x80000000
    end

    # Attributes in a request, `nil` where absent.
    private record Changes, size : UInt64?, owner : {UInt32, UInt32}?, mode : UInt32?, times : {Int64, Int64}?

    private class RequestError < Exception
      getter status : Status

      def initialize(@status, message)
        super(message)
      end
    end

    # A listing in progress.
    private class Listing
      @dir : Dir
      @eof = false

      def initialize(@path : String)
        @dir = Dir.open(@path)
      end

      def next_entries(max : Int32) : Array(Entry)
        return [] of Entry if @eof
        entries = [] of Entry
        max.times do
          name = @dir.read
          unless name
            @eof = true
            break
          end
          entries << Entry.new(name, Posix.stat?(File.join(@path, name), follow: false))
        end
        entries
      end

      def close : Nil
        @dir.close
      end
    end

    private record Entry, name : String, attributes : Posix::Attributes? do
      # Like `ls -l`, for people
      def long_name(users : Hash(UInt32, String), groups : Hash(UInt32, String)) : String
        return name unless attributes = @attributes
        user = users[attributes.uid] ||= System::User.find_by?(id: attributes.uid.to_s).try(&.username) || attributes.uid.to_s
        group = groups[attributes.gid] ||= System::Group.find_by?(id: attributes.gid.to_s).try(&.name) || attributes.gid.to_s
        time = Time.unix(attributes.mtime).to_local
        recent = -1.day < Time.local - time < 180.days
        date = time.to_s(recent ? "%b %e %H:%M" : "%b %e  %Y")
        "#{mode_string(attributes.mode)}    1 #{user.ljust(8)} #{group.ljust(8)} #{attributes.size.to_s.rjust(8)} #{date} #{name}"
      end

      private def mode_string(mode : UInt32) : String
        type = case mode & LibC::S_IFMT
               when LibC::S_IFDIR  then 'd'
               when LibC::S_IFLNK  then 'l'
               when LibC::S_IFCHR  then 'c'
               when LibC::S_IFBLK  then 'b'
               when LibC::S_IFIFO  then 'p'
               when LibC::S_IFSOCK then 's'
               else                     '-'
               end
        permissions = "rwxrwxrwx".chars.map_with_index { |char, i| mode.bit(8 - i) == 1 ? char : '-' }
        { {11, 2, 's'}, {10, 5, 's'}, {9, 8, 't'} }.each do |bit, index, char|
          next unless mode.bit(bit) == 1
          permissions[index] = permissions[index] == 'x' ? char : char.upcase
        end
        type + permissions.join
      end
    end

    @handles = {} of UInt32 => {Posix::Descriptor, OpenFlags} | Listing
    @next_handle = 0_u32
    @read_buffer : Bytes?
    @users = {} of UInt32 => String
    @groups = {} of UInt32 => String

    def initialize(@input : IO, @output : IO)
    end

    # Answers requests until the end of the input.
    def run : Nil
      loop do
        size = @input.read_bytes(UInt32, IO::ByteFormat::BigEndian)
        raise SSH::ProtocolError.new("invalid SFTP packet size") unless 1 <= size <= MAX_PACKET_SIZE
        packet = Bytes.new(size)
        @input.read_fully(packet)
        process(packet)
      end
    rescue IO::EOFError
    ensure
      @handles.each_value do |handle|
        close_handle(handle)
      rescue File::Error | IO::Error
      end
      @handles.clear
    end

    private def process(packet : Bytes) : Nil
      reader = SSH::Reader.new(packet)
      type = Request.from_value?(reader.byte)
      if type == Request::Init
        write(SSH::Writer.build(Reply::Version.value) do |w|
          w.uint32(3)
          EXTENSIONS.each do |name, version|
            w.string(name)
            w.string(version)
          end
        end)
        return
      end

      id = reader.uint32
      begin
        type ? handle(type, id, reader) : fail(Status::Unsupported, "unknown request")
      rescue ex : RequestError
        reply_status(id, ex.status, ex.message)
      rescue ex : File::Error
        reply_status(id, status(ex), ex.message)
      rescue ex : SSH::ProtocolError
        reply_status(id, Status::BadMessage, ex.message)
      rescue ex : ArgumentError | OverflowError
        # For example a path with a null byte
        reply_status(id, Status::Failure, ex.message)
      end
    end

    private def handle(type : Request, id : UInt32, reader : SSH::Reader) : Nil
      case type
      in .open?     then open(id, reader.text, OpenFlags.new(reader.uint32), read_changes(reader))
      in .close?    then close(id, reader)
      in .read?     then read(id, reader)
      in .write?    then write(id, reader)
      in .lstat?    then reply_attributes(id, Posix.stat(reader.text, follow: false))
      in .stat?     then reply_attributes(id, Posix.stat(reader.text))
      in .fstat?    then reply_attributes(id, file(reader)[0].attributes)
      in .setstat?  then change(id, reader.text, read_changes(reader))
      in .fsetstat? then change(id, file(reader)[0], read_changes(reader))
      in .opendir?
        check_handle_limit
        reply_handle(id, Listing.new(reader.text))
      in .readdir? then read_directory(id, reader)
      in .remove?
        path = reader.text
        fail(Status::Failure, "is a directory") if Posix.stat(path, follow: false).directory?
        File.delete(path)
        reply_status(id)
      in .mkdir?
        path = reader.text
        Dir.mkdir(path, ((read_changes(reader).mode || 0o777) & 0o7777).to_i)
        reply_status(id)
      in .rmdir?
        path = reader.text
        # `Dir.delete` would follow a link on no system, but be explicit.
        fail(Status::Failure, "not a directory") unless Posix.stat(path, follow: false).directory?
        Dir.delete(path)
        reply_status(id)
      in .realpath? then reply_names(id, [Entry.new(real_path(reader.text), nil)])
      in .rename?   then rename(id, reader.text, reader.text)
      in .readlink? then reply_names(id, [Entry.new(File.readlink(reader.text), nil)])
      in .symlink?
        # OpenSSH and its clients have the arguments in this order, unlike the
        # draft.
        target, link = reader.text, reader.text
        File.symlink(target, link)
        reply_status(id)
      in .extended? then extended(id, reader.text, reader)
      in .init?     then fail(Status::BadMessage, "unexpected request")
      end
    end

    private def extended(id : UInt32, name : String, reader : SSH::Reader) : Nil
      case name
      when "posix-rename@openssh.com"
        File.rename(reader.text, reader.text)
        reply_status(id)
      when "hardlink@openssh.com"
        Posix.link(reader.text, reader.text)
        reply_status(id)
      when "fsync@openssh.com"
        file(reader)[0].sync
        reply_status(id)
      when "expand-path@openssh.com"
        reply_names(id, [Entry.new(real_path(expand_home(reader.text)), nil)])
      else
        fail(Status::Unsupported, "unknown extension")
      end
    end

    private def open(id : UInt32, path : String, flags : OpenFlags, changes : Changes) : Nil
      check_handle_limit
      mode = case flags
             when .includes?(OpenFlags::Read | OpenFlags::Write) then LibC::O_RDWR
             when .write?                                        then LibC::O_WRONLY
             else                                                     LibC::O_RDONLY
             end
      mode |= LibC::O_APPEND if flags.append?
      mode |= LibC::O_CREAT if flags.create?
      mode |= LibC::O_TRUNC if flags.truncate?
      mode |= LibC::O_EXCL if flags.exclusive?

      permissions = ((changes.mode || 0o666) & 0o7777).to_i
      reply_handle(id, {Posix::Descriptor.new(path, mode, permissions), flags})
    end

    private def close(id : UInt32, reader : SSH::Reader) : Nil
      number = handle_number(reader)
      handle = @handles.delete(number) || fail(Status::Failure, "invalid handle")
      close_handle(handle)
      reply_status(id)
    end

    private def close_handle(handle : {Posix::Descriptor, OpenFlags} | Listing) : Nil
      handle.is_a?(Tuple) ? handle[0].close : handle.close
    end

    private def check_handle_limit : Nil
      fail(Status::Failure, "too many open handles") if @handles.size >= MAX_HANDLES
    end

    private def read(id : UInt32, reader : SSH::Reader) : Nil
      descriptor, _ = file(reader)
      offset = reader.uint64
      requested = Math.min(reader.uint32, MAX_READ_SIZE.to_u32).to_i
      buffer = @read_buffer ||= Bytes.new(DATA_HEADER_SIZE + MAX_READ_SIZE)
      count = descriptor.read(buffer[DATA_HEADER_SIZE, requested], offset)
      return reply_status(id, Status::Eof) if count == 0

      IO::ByteFormat::BigEndian.encode((9 + count).to_u32, buffer[0, 4])
      buffer[4] = Reply::Data.value
      IO::ByteFormat::BigEndian.encode(id, buffer[5, 4])
      IO::ByteFormat::BigEndian.encode(count.to_u32, buffer[9, 4])
      @output.write(buffer[0, DATA_HEADER_SIZE + count])
      @output.flush
    end

    private def write(id : UInt32, reader : SSH::Reader) : Nil
      descriptor, _ = file(reader)
      offset = reader.uint64
      descriptor.write(reader.string, offset)
      reply_status(id)
    end

    private def read_directory(id : UInt32, reader : SSH::Reader) : Nil
      listing = @handles[handle_number(reader)]?
      fail(Status::Failure, "invalid handle") unless listing.is_a?(Listing)
      entries = listing.next_entries(MAX_ENTRIES)
      return reply_status(id, Status::Eof) if entries.empty?

      reply_names(id, entries)
    end

    private def rename(id : UInt32, from : String, to : String) : Nil
      # Version 3 must not replace a file. A link does not, atomically.
      if Posix.stat(from, follow: false).file?
        begin
          Posix.link(from, to)
          File.delete(from)
          return reply_status(id)
        rescue ex : File::AlreadyExistsError
          raise ex
        rescue File::Error
          # Links are not possible here.
        end
      end
      fail(Status::Failure, "already exists") if Posix.stat?(to, follow: false)
      File.rename(from, to)
      reply_status(id)
    end

    private def change(id : UInt32, target : String | Posix::Descriptor, changes : Changes) : Nil
      if size = changes.size
        target.is_a?(String) ? Posix.truncate(target, size) : target.truncate(size)
      end
      if mode = changes.mode
        target.is_a?(String) ? Posix.chmod(target, mode) : target.chmod(mode)
      end
      if times = changes.times
        target.is_a?(String) ? Posix.set_times(target, *times) : target.set_times(*times)
      end
      if owner = changes.owner
        target.is_a?(String) ? File.chown(target, owner[0].to_i, owner[1].to_i, follow_symlinks: true) : target.chown(*owner)
      end
      reply_status(id)
    end

    # Resolves links and `..`. The last part of the path does not need to exist.
    private def real_path(path : String) : String
      path = "." if path.empty?
      File.realpath(path)
    rescue ex : File::NotFoundError
      directory = File.dirname(path)
      raise ex if Posix.stat?(path, follow: false)
      File.join(File.realpath(directory), File.basename(path))
    end

    private def expand_home(path : String) : String
      return path unless path.starts_with?('~')
      name, _, rest = path[1..].partition('/')
      user = name.empty? ? nil : System::User.find_by?(name: name)
      fail(Status::NoSuchFile, "no such user") if user.nil? && !name.empty?
      home = user ? user.home_directory : ENV["HOME"]
      rest.empty? ? home : File.join(home, rest)
    end

    private def file(reader : SSH::Reader) : {Posix::Descriptor, OpenFlags}
      handle = @handles[handle_number(reader)]?
      fail(Status::Failure, "invalid handle") unless handle.is_a?(Tuple)
      handle
    end

    private def handle_number(reader : SSH::Reader) : UInt32
      bytes = reader.string
      fail(Status::Failure, "invalid handle") unless bytes.size == 4
      IO::ByteFormat::BigEndian.decode(UInt32, bytes)
    end

    private def read_changes(reader : SSH::Reader) : Changes
      flags = AttributeFlags.new(reader.uint32)
      size = reader.uint64 if flags.size?
      owner = {reader.uint32, reader.uint32} if flags.owner?
      mode = reader.uint32 if flags.permissions?
      times = {reader.uint32.to_i64, reader.uint32.to_i64} if flags.times?
      if flags.extended?
        reader.uint32.times { 2.times { reader.string } }
      end
      Changes.new(size, owner, mode, times)
    end

    private def write_attributes(w : SSH::Writer, attributes : Posix::Attributes?) : Nil
      return w.uint32(0) unless attributes
      flags = AttributeFlags::Size | AttributeFlags::Owner | AttributeFlags::Permissions | AttributeFlags::Times
      w.uint32(flags.value)
      w.uint64(attributes.size)
      w.uint32(attributes.uid)
      w.uint32(attributes.gid)
      w.uint32(attributes.mode)
      # Version 3 has 32 bits for times.
      w.uint32(attributes.atime.clamp(0, UInt32::MAX))
      w.uint32(attributes.mtime.clamp(0, UInt32::MAX))
    end

    private def reply_handle(id : UInt32, handle) : Nil
      while @handles.has_key?(@next_handle)
        @next_handle &+= 1
      end
      number = @next_handle
      @next_handle &+= 1
      @handles[number] = handle
      write(SSH::Writer.build(Reply::Handle.value) do |w|
        w.uint32(id)
        w.uint32(4)
        w.uint32(number)
      end)
    end

    private def reply_attributes(id : UInt32, attributes : Posix::Attributes) : Nil
      write(SSH::Writer.build(Reply::Attrs.value) do |w|
        w.uint32(id)
        write_attributes(w, attributes)
      end)
    end

    private def reply_names(id : UInt32, entries : Array(Entry)) : Nil
      write(SSH::Writer.build(Reply::Name.value) do |w|
        w.uint32(id)
        w.uint32(entries.size)
        entries.each do |entry|
          w.string(entry.name)
          w.string(entry.long_name(@users, @groups))
          write_attributes(w, entry.attributes)
        end
      end)
    end

    private def reply_status(id : UInt32, status : Status = Status::Ok, message : String? = nil) : Nil
      write(SSH::Writer.build(Reply::Status.value) do |w|
        w.uint32(id)
        w.uint32(status.value)
        w.string(message || status.to_s)
        w.string("")
      end)
    end

    private def write(message : Bytes) : Nil
      @output.write_bytes(message.size.to_u32, IO::ByteFormat::BigEndian)
      @output.write(message)
      @output.flush
    end

    private def status(error : File::Error) : Status
      case error.os_error
      when Errno::ENOENT, Errno::ENOTDIR, Errno::ELOOP then Status::NoSuchFile
      when Errno::EACCES, Errno::EPERM                 then Status::PermissionDenied
      else                                                  Status::Failure
      end
    end

    private def fail(status : Status, message : String) : NoReturn
      raise RequestError.new(status, message)
    end
  end
end
