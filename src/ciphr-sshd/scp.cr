require "./posix"

module Ciphr::SSHD
  # The remote side of the old protocol of `scp`, which clients use with the
  # option `-O`: `scp -t` receives files and `scp -f` sends them.
  #
  # It runs with the rights of the process, which are the only restriction.
  class SCP
    private BUFFER_SIZE = 64 * 1024

    # The client stops, or has not understood something.
    private class Abort < Exception
    end

    @receive = false
    @recursive = false
    @preserve = false
    @directory_required = false
    @paths = [] of String
    @failed = false
    @umask : UInt32

    def initialize(arguments : Array(String), @input : IO, @output : IO, @error : IO)
      arguments = arguments.dup
      while argument = arguments.shift?
        break if argument == "--"
        unless argument.starts_with?('-') && argument.size > 1
          arguments.unshift(argument)
          break
        end
        argument.lchop.each_char do |option|
          case option
          when 't' then @receive = true
          when 'f' then @receive = false
          when 'r' then @recursive = true
          when 'p' then @preserve = true
          when 'd' then @directory_required = true
          end # Others, like -v, change nothing here.
        end
      end
      @paths = arguments

      @umask = LibC.umask(0).to_u32
      LibC.umask(LibC::ModeT.new(@umask))
    end

    # Returns the exit status.
    def run : Int32
      if @receive
        raise Abort.new("ambiguous target") unless @paths.size == 1
        receive_all(@paths.first)
      else
        receive_reply
        @paths.each { |path| send(path) }
      end
      @failed ? 1 : 0
    rescue ex : Abort
      @error.puts "scp: #{ex.message}" if ex.message
      1
    rescue IO::EOFError
      1
    end

    # Reports an error to the client and goes on.
    private def warn(message : String?) : Nil
      @failed = true
      @output << '\u0001' << "scp: " << (message || "error").gsub('\n', ' ') << '\n'
      @output.flush
    end

    private def acknowledge : Nil
      @output.write_byte(0_u8)
      @output.flush
    end

    # Reads the reply of the client. Returns whether it accepted.
    private def receive_reply : Bool
      code = @input.read_byte || raise Abort.new
      return true if code == 0
      message = @input.gets(chomp: true)
      raise Abort.new(message) unless code == 1
      @error.puts message
      @failed = true
      false
    end

    private def send(path : String) : Nil
      attributes = Posix.stat(path)
      if attributes.directory?
        return warn("#{path}: not a regular file") unless @recursive
        send_directory(path, attributes)
      elsif attributes.file?
        send_file(path, attributes)
      else
        warn("#{path}: not a regular file")
      end
    rescue ex : File::Error
      warn(ex.message)
    end

    private def send_header(type : Char, path : String, attributes : Posix::Attributes, size : UInt64) : Bool
      if @preserve
        @output << "T#{Math.max(attributes.mtime, 0)} 0 #{Math.max(attributes.atime, 0)} 0\n"
        @output.flush
        return false unless receive_reply
      end
      # A name with a line break would be read as another command.
      name = File.basename(path).gsub('\n', '?')
      @output << type << (attributes.mode & 0o7777).to_s(8).rjust(4, '0') << ' ' << size << ' ' << name << '\n'
      @output.flush
      receive_reply
    end

    private def send_directory(path : String, attributes : Posix::Attributes) : Nil
      names = Dir.children(path)
      return unless send_header('D', path, attributes, 0_u64)
      names.each { |name| send(File.join(path, name)) }
      @output << "E\n"
      @output.flush
      receive_reply
    end

    private def send_file(path : String, attributes : Posix::Attributes) : Nil
      file = Posix::Descriptor.new(path, LibC::O_RDONLY | LibC::O_NONBLOCK)
      return unless send_header('C', path, attributes, attributes.size)

      error = nil
      buffer = Bytes.new(BUFFER_SIZE)
      offset = 0_u64
      while offset < attributes.size
        part = buffer[0, Math.min(attributes.size - offset, BUFFER_SIZE)]
        count = 0
        begin
          count = file.read(part, offset) unless error
          error ||= "#{path}: file changed" if count == 0
        rescue ex : File::Error
          error = ex.message
        end
        # The announced size must be sent in any case.
        if error
          part.fill(0_u8)
          count = part.size
        end
        @output.write(part[0, count])
        offset += count
      end

      error ? warn(error) : acknowledge
      receive_reply
    ensure
      file.try &.close
    end

    private def receive_all(target : String) : Nil
      directory = Posix.stat?(target).try(&.directory?) || false
      if @directory_required && !directory
        warn("#{target}: not a directory")
        raise Abort.new
      end
      acknowledge
      receive(target, directory)
    end

    # Receives files until the end of the directory or of the input. They go
    # into *target* if it is a *directory*.
    private def receive(target : String, directory : Bool) : Nil
      times = nil
      while line = @input.gets(limit: 64 * 1024, chomp: false)
        raise Abort.new("protocol error: incomplete line") unless line.ends_with?('\n')
        line = line.chomp('\n')

        case line[0]?
        when '\u0001'
          @error.puts line[1..]
          @failed = true
        when '\u0002'
          raise Abort.new(line[1..])
        when 'E'
          return acknowledge
        when 'T'
          match = /\AT(\d{1,18}) \d{1,6} (\d{1,18}) \d{1,6}\z/.match(line) || protocol_error("times")
          times = {match[2].to_i64, match[1].to_i64}
          acknowledge
        when 'C', 'D'
          match = /\A[CD]([0-7]{4}) (\d{1,18}) (.+)\z/m.match(line) || protocol_error("header")
          mode, size, name = match[1].to_u32(8), match[2].to_u64, match[3]
          protocol_error("unexpected file name") if name.includes?('/') || name.includes?('\0') || name.in?(".", "..")

          path = directory ? File.join(target, name) : target
          if line[0] == 'D'
            protocol_error("received directory without -r") unless @recursive
            receive_directory(path, mode, times)
          else
            receive_file(path, mode, size, times)
          end
          times = nil
        else
          protocol_error("unknown command")
        end
      end
    end

    private def protocol_error(message : String) : NoReturn
      warn("protocol error: #{message}")
      raise Abort.new
    end

    private def receive_directory(path : String, mode : UInt32, times : {Int64, Int64}?) : Nil
      begin
        if existing = Posix.stat?(path)
          return warn("#{path}: not a directory") unless existing.directory?
          final_mode = mode if @preserve
        else
          # Writable for the files, and restored below
          Dir.mkdir(path, (mode | 0o700).to_i)
          final_mode = @preserve ? mode : mode & ~@umask
        end
      rescue ex : File::Error
        return warn(ex.message)
      end

      acknowledge
      receive(path, directory: true)
      begin
        Posix.set_times(path, *times) if times
        Posix.chmod(path, final_mode) if final_mode
      rescue ex : File::Error
        warn(ex.message)
      end
    end

    private def receive_file(path : String, mode : UInt32, size : UInt64, times : {Int64, Int64}?) : Nil
      begin
        file = Posix::Descriptor.new(path, LibC::O_WRONLY | LibC::O_CREAT, mode.to_i)
      rescue ex : File::Error
        return warn(ex.message)
      end
      acknowledge

      error = nil
      buffer = Bytes.new(BUFFER_SIZE)
      offset = 0_u64
      while offset < size
        part = buffer[0, Math.min(size - offset, BUFFER_SIZE)]
        @input.read_fully(part)
        begin
          file.write(part, offset) unless error
        rescue ex : File::Error
          error = ex.message
        end
        offset += part.size
      end

      begin
        unless error
          # The file may have been longer, or not a regular one.
          file.truncate(size) if file.attributes.file?
          file.chmod(mode) if @preserve
          file.set_times(*times) if times
        end
        file.close
      rescue ex : File::Error
        error = ex.message
      end
      receive_reply
      error ? warn(error) : acknowledge
    ensure
      file.try &.close
    end
  end
end
