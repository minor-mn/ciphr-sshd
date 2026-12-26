{% if flag?(:darwin) %}
  lib LibC
    CIPHR_O_NOCTTY = 0x20000
  end
{% elsif flag?(:linux) %}
  lib LibC
    CIPHR_O_NOCTTY = 0x100
  end
{% end %}

lib LibCiphrFiles
  fun truncate(path : LibC::Char*, size : LibC::OffT) : LibC::Int
  fun pwrite(fd : LibC::Int, buffer : Void*, size : LibC::SizeT, offset : LibC::OffT) : LibC::SSizeT
end

module Ciphr::SSHD
  # File functions that the standard library has only in part.
  #
  # All raise `File::Error`.
  #
  # :nodoc:
  module Posix
    record Attributes, size : UInt64, uid : UInt32, gid : UInt32, mode : UInt32, atime : Int64, mtime : Int64 do
      def directory? : Bool
        mode & LibC::S_IFMT == LibC::S_IFDIR
      end

      def file? : Bool
        mode & LibC::S_IFMT == LibC::S_IFREG
      end
    end

    # An open file.
    class Descriptor
      getter path : String

      def initialize(@path : String, flags : Int32, mode : Int32 = 0)
        @fd = LibC.open(@path.check_no_null_byte, flags | LibC::O_CLOEXEC, mode)
        Posix.check(@fd, "open", @path)
      end

      # Returns the number of bytes, 0 at the end of the file.
      def read(buffer : Bytes, offset : UInt64) : Int32
        count = LibC.pread(@fd, buffer.to_unsafe.as(Void*), buffer.size, Posix.position(offset))
        Posix.check(count, "read", @path).to_i
      end

      def write(data : Bytes, offset : UInt64) : Nil
        until data.empty?
          count = LibCiphrFiles.pwrite(@fd, data.to_unsafe.as(Void*), data.size, Posix.position(offset))
          Posix.check(count, "write", @path)
          data += count
          offset += count
        end
      end

      def attributes : Attributes
        Posix.check(LibC.fstat(@fd, out stat), "stat", @path)
        Posix.convert(stat)
      end

      def truncate(size : UInt64) : Nil
        Posix.check(LibC.ftruncate(@fd, Posix.position(size)), "truncate", @path)
      end

      def chmod(mode : UInt32) : Nil
        Posix.check(LibC.fchmod(@fd, mode & 0o7777), "chmod", @path)
      end

      def chown(uid : UInt32, gid : UInt32) : Nil
        Posix.check(LibC.fchown(@fd, uid, gid), "chown", @path)
      end

      def set_times(atime : Int64, mtime : Int64) : Nil
        Posix.check(LibC.futimens(@fd, Posix.timespecs(atime, mtime)), "utime", @path)
      end

      def sync : Nil
        Posix.check(LibC.fsync(@fd), "fsync", @path)
      end

      def close : Nil
        fd, @fd = @fd, -1
        Posix.check(LibC.close(fd), "close", @path) if fd >= 0
      end
    end

    def self.stat(path : String, follow : Bool = true) : Attributes
      stat = uninitialized LibC::Stat
      path.check_no_null_byte
      check(follow ? LibC.stat(path, pointerof(stat)) : LibC.lstat(path, pointerof(stat)), "stat", path)
      convert(stat)
    end

    def self.stat?(path : String, follow : Bool = true) : Attributes?
      stat(path, follow)
    rescue File::Error
      nil
    end

    def self.set_times(path : String, atime : Int64, mtime : Int64) : Nil
      File.utime(Time.unix(atime), Time.unix(mtime), path)
    end

    def self.chmod(path : String, mode : UInt32) : Nil
      File.chmod(path, (mode & 0o7777).to_i)
    end

    def self.link(from : String, to : String) : Nil
      check(LibC.link(from.check_no_null_byte, to.check_no_null_byte), "link", from)
    end

    # Like `Descriptor#truncate`, also for a file that may only be written.
    def self.truncate(path : String, size : UInt64) : Nil
      check(LibCiphrFiles.truncate(path.check_no_null_byte, position(size)), "truncate", path)
    end

    protected def self.position(offset : UInt64) : LibC::OffT
      raise ArgumentError.new("offset too large") if offset > Int64::MAX
      LibC::OffT.new(offset)
    end

    protected def self.check(result, action : String, path : String)
      raise File::Error.from_errno("Cannot #{action}", file: path) if result < 0
      result
    end

    protected def self.convert(stat : LibC::Stat) : Attributes
      times = {% if flag?(:darwin) %}
                {stat.st_atimespec, stat.st_mtimespec}
              {% else %}
                {stat.st_atim, stat.st_mtim}
              {% end %}
      Attributes.new(
        stat.st_size.to_u64!, stat.st_uid.to_u32, stat.st_gid.to_u32, stat.st_mode.to_u32,
        times[0].tv_sec.to_i64, times[1].tv_sec.to_i64,
      )
    end

    protected def self.timespecs(*times : Int64) : StaticArray(LibC::Timespec, 2)
      StaticArray(LibC::Timespec, 2).new do |i|
        time = LibC::Timespec.new
        time.tv_sec = LibC::TimeT.new(times[i])
        time
      end
    end
  end
end
