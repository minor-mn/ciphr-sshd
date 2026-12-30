require "log4cr"
require "system/user"
require "./scp"
require "./server"
require "./sftp"

{% if flag?(:darwin) %}
  lib LibC
    CIPHR_TIOCSCTTY  = 0x20007461
    CIPHR_TIOCSWINSZ = 0x80087467
  end
{% elsif flag?(:linux) %}
  lib LibC
    CIPHR_TIOCSCTTY  = 0x540e
    CIPHR_TIOCSWINSZ = 0x5414
  end
{% else %}
  {% raise "login shells are only supported on Linux and macOS" %}
{% end %}

lib LibCiphrLogin
  struct WindowSize
    rows : UInt16
    columns : UInt16
    width : UInt16
    height : UInt16
  end

  fun posix_openpt(flags : LibC::Int) : LibC::Int
  fun grantpt(fd : LibC::Int) : LibC::Int
  fun unlockpt(fd : LibC::Int) : LibC::Int
  fun ptsname(fd : LibC::Int) : LibC::Char*
  fun ioctl(fd : LibC::Int, request : LibC::ULong, ...) : LibC::Int
  fun setsid : LibC::PidT
  fun geteuid : LibC::UidT
  fun setuid(uid : LibC::UidT) : LibC::Int
  fun setgid(gid : LibC::GidT) : LibC::Int
  fun initgroups(name : LibC::Char*, gid : LibC::GidT) : LibC::Int
end

module Ciphr::SSHD
  # Runs login shells of the users of the system, like `sshd`, and serves their
  # files to `sftp` and `scp`.
  #
  # The program must call `Login.init` first. It needs to run as root to log in
  # users other than its own.
  module Login
    include Log4cr::Loggable

    # The first argument of the process that becomes the shell.
    private HELPER = "--ciphr-sshd-login"

    # The first argument of the processes that serve files.
    private SFTP_HELPER = "--ciphr-sshd-sftp"
    private SCP_HELPER  = "--ciphr-sshd-scp"

    # Shells that would only start the process that serves files. What their
    # configuration prints would damage the data, so they are not needed. Others
    # are, because they may refuse, like `nologin`.
    private SHELLS = {"ash", "bash", "csh", "dash", "fish", "ksh", "mksh", "sh", "tcsh", "zsh"}

    # The command of an `scp` client, which expects an `scp` here.
    private SCP_COMMAND = /\Ascp(?=( +-[a-z]+)* +-[a-z]*[tf]( |\z))/

    # Found at the start, because the file may be replaced later.
    @@executable : String?

    private PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    private MAX_KEYS_SIZE     = 1024 * 1024
    private MAX_HOST_KEY_SIZE = 4096

    # Becomes the shell or serves files if this process was started by `.run`.
    # Otherwise returns.
    def self.init : Nil
      case ARGV[0]?
      when HELPER
        become_shell(ARGV[1], ARGV[2], ARGV[3]?)
      when SFTP_HELPER
        serve_files { SFTP.new(STDIN, STDOUT).run }
      when SCP_HELPER
        serve_files { exit SCP.new(ARGV[1..], STDIN, STDOUT, STDERR).run }
      else
        @@executable = Process.executable_path
      end
    rescue ex
      STDERR.puts "Login failed: #{ex.message}"
      exit 1
    end

    private def self.serve_files(&) : NoReturn
      yield
      exit
    rescue IO::Error
      # The client is gone.
      exit 1
    end

    # Loads the host key from *path*, creating it with mode `0600` if the file
    # does not exist.
    #
    # Raises `File::Error` if *path* is not a regular file owned by this user
    # without permissions for others, or `SSH::InvalidKey` if its content is
    # invalid.
    def self.host_key(path : String) : SSH::HostKey
      if bytes = read_host_key(path)
        return SSH::HostKey.new(bytes)
      end

      key = SSH::HostKey.generate
      file = Posix::Descriptor.new(
        path,
        LibC::O_WRONLY | LibC::O_CREAT | LibC::O_EXCL | LibC::CIPHR_O_NOCTTY,
        0o600,
      )
      begin
        file.chmod(0o600)
        file.write(key.to_slice, 0)
      ensure
        file.close
      end
      key
    end

    private def self.read_host_key(path : String) : Bytes?
      euid = LibCiphrLogin.geteuid
      read_regular_file(path, MAX_HOST_KEY_SIZE) do |attributes|
        unless attributes.uid == euid && attributes.mode & 0o077 == 0
          raise File::AccessDeniedError.new("Bad owner or permissions", file: path)
        end
      end
    rescue File::NotFoundError
      nil
    end

    # Returns whether *key* is in the file `.ssh/authorized_keys` of the user,
    # or in *keys_file*. Lines with options are ignored.
    #
    # The file and its parent directory (or the directories up to the home) must
    # belong to the expected owner or root and must not be writable for others.
    # Root may only log in when *permit_root* is `true`.
    def self.authorized?(name : String, key : SSH::PublicKey, keys_file : String? = nil, *, permit_root : Bool = false) : Bool
      keys = read_authorized(name, keys_file, permit_root)
      contains_key?(keys, key.type.to_slice, Base64.strict_encode(key.blob).to_slice)
    end

    # The most keys of one user to try for a login over HTTP/3.
    MAX_KEYS = 32

    # Returns the Ed25519 keys that `.authorized?` is true for, at most
    # `MAX_KEYS`. A login over HTTP/3 does not tell which key has signed it, so
    # that the server tries these.
    def self.authorized_keys(name : String, keys_file : String? = nil, *, permit_root : Bool = false) : Array(SSH::PublicKey)
      keys = [] of SSH::PublicKey
      type = SSH::PublicKey::ED25519.to_slice
      rest = read_authorized(name, keys_file, permit_root)
      # In bytes, as `.authorized?` reads them: a comment may be in any
      # encoding.
      until rest.empty? || keys.size >= MAX_KEYS
        newline = rest.index(0x0a_u8) || rest.size
        line = trim_leading_space(rest[0, newline])
        rest += Math.min(newline + 1, rest.size)
        next unless line.size > type.size && line[0, type.size] == type && ascii_space?(line[type.size])

        encoded = trim_leading_space(line + type.size)
        encoded = encoded[0, encoded.index { |byte| ascii_space?(byte) } || encoded.size]
        next if encoded.empty? || encoded.any? { |byte| byte >= 0x80 }
        begin
          key = SSH::PublicKey.parse("#{SSH::PublicKey::ED25519} #{String.new(encoded)}")
          keys << key if key.type == SSH::PublicKey::ED25519 && !keys.includes?(key)
        rescue SSH::InvalidKey | Base64::Error
        end
      end
      keys
    end

    # The content of the file with the keys of the user, empty if there is none
    # that may be used.
    private def self.read_authorized(name : String, keys_file : String?, permit_root : Bool) : Bytes
      none = Bytes.empty
      return none unless user = find_user(name)
      return none if user.id.to_u32 == 0 && !permit_root
      return none unless possible?(user)

      if keys_file
        owner_uid = LibCiphrLogin.geteuid
        return none unless directory_private?(File.dirname(keys_file), owner_uid)
      else
        owner_uid = user.id.to_u32
        directory = File.join(user.home_directory, ".ssh")
        keys_file = File.join(directory, "authorized_keys")
        # The home is in a directory of root. What is in it is of the user,
        # who may put links there: to a device that does something when it is
        # opened, for example. Those are not followed.
        return none unless directory_private?(user.home_directory, owner_uid) &&
                           directory_private?(directory, owner_uid, follow: false)
        return read_keys(keys_file, owner_uid, follow: false) || none
      end

      read_keys(keys_file, owner_uid) || none
    rescue File::NotFoundError
      Bytes.empty
    rescue ex : File::Error
      logger.warn("Cannot read the keys of {}: {}", name, ex.message)
      Bytes.empty
    end

    private def self.directory_private?(path : String, owner_uid : UInt32, follow : Bool = true) : Bool
      return false unless attributes = Posix.stat?(path, follow)
      return false unless attributes.directory?
      private?(path, attributes, owner_uid)
    end

    # Returns the content of a file of keys, which must belong to *owner_uid* or
    # root and must not be writable for others.
    #
    # Checks the open file, because the user may replace it at any time. Opening
    # a named pipe would otherwise stop the whole server.
    private def self.read_keys(path : String, owner_uid : UInt32, follow : Bool = true) : Bytes?
      read_regular_file(path, MAX_KEYS_SIZE, follow) do |attributes|
        return unless private?(path, attributes, owner_uid)
      end
    end

    private def self.read_regular_file(path : String, max_size : Int, follow : Bool = true, & : Posix::Attributes ->) : Bytes
      flags = LibC::O_RDONLY | LibC::O_NONBLOCK | LibC::CIPHR_O_NOCTTY
      flags |= LibC::O_NOFOLLOW unless follow
      file = Posix::Descriptor.new(path, flags)
      begin
        attributes = file.attributes
        raise File::Error.new("Not a regular file", file: path) unless attributes.file?
        yield attributes
        raise File::Error.new("File is too large", file: path) if attributes.size > max_size

        buffer = Bytes.new(attributes.size.to_i + 1)
        size = 0
        while size < buffer.size
          count = file.read(buffer + size, size.to_u64)
          break if count == 0
          size += count
        end
        raise File::Error.new("File is too large", file: path) if size > max_size
        buffer[0, size]
      ensure
        file.close
      end
    end

    private def self.contains_key?(keys : Bytes, type : Bytes, encoded : Bytes) : Bool
      until keys.empty?
        newline = keys.index(0x0a_u8)
        if newline
          line = keys[0, newline]
          keys += newline + 1
        else
          line = keys
          keys = Bytes.empty
        end
        return true if key_matches?(line, type, encoded)
      end
      false
    end

    private def self.key_matches?(line : Bytes, type : Bytes, encoded : Bytes) : Bool
      line = trim_leading_space(line)
      return false if line.empty? || line[0] == '#'.ord.to_u8
      return false unless line.size > type.size && line[0, type.size] == type && ascii_space?(line[type.size])

      rest = trim_leading_space(line + type.size)
      return false unless rest.size >= encoded.size && rest[0, encoded.size] == encoded
      rest.size == encoded.size || ascii_space?(rest[encoded.size])
    end

    private def self.trim_leading_space(bytes : Bytes) : Bytes
      while !bytes.empty? && ascii_space?(bytes[0])
        bytes += 1
      end
      bytes
    end

    private def self.ascii_space?(byte : UInt8) : Bool
      byte == 0x20_u8 || (0x09_u8 <= byte <= 0x0d_u8)
    end

    # Runs the shell or the command of *session* as its user.
    def self.run(session : Session) : Nil
      user = find_user(session.user) || raise "unknown user"
      env = session.env.merge({
        "HOME"    => user.home_directory,
        "USER"    => user.username,
        "LOGNAME" => user.username,
        "SHELL"   => shell(user),
        "PATH"    => PATH,
      })

      status = if terminal = session.terminal
                 run_in_terminal(session, terminal, user, env)
               else
                 run_with_pipes(session, user, env)
               end
      session.exit_status = status.normal_exit? ? status.exit_code : 128 + signal(status)
      unless status.normal_exit?
        session.exit_signal = Signal.from_value?(signal(status)).try(&.to_s) || ""
      end
    end

    private def self.signal(status : Process::Status) : Int32
      # New versions of Crystal replace one method by the other.
      signal = status.responds_to?(:exit_signal?) ? status.exit_signal? : status.exit_signal
      signal.try(&.value) || 0
    end

    private def self.run_in_terminal(session, terminal, user, env) : Process::Status
      env["TERM"] = terminal.type
      master, slave, path = open_terminal
      begin
        # Programs in the terminal may open it by its path.
        if LibCiphrLogin.geteuid == 0
          File.chown(path, user.id.to_i, user.group_id.to_i)
          File.chmod(path, 0o600)
        end
        resize(master, terminal)
        process = start(session, user, env, "terminal", slave)
      ensure
        slave.close
      end

      session.on_resize { |size| resize(master, size) }
      # The size may have changed since the terminal was opened.
      session.terminal.try { |size| resize(master, size) }
      # The system then sends SIGHUP to the shell.
      session.on_close { master.close }

      spawn do
        copy(session, master)
        # The end of the input, unless the terminal is closed
        master.write_byte(4_u8)
      rescue IO::Error
      end

      wait_and_drain(process, { {master, session} })
    ensure
      master.try &.close
    end

    private def self.run_with_pipes(session, user, env) : Process::Status
      process = start(session, user, env, session.subsystem || "pipes", Process::Redirect::Pipe)
      ended = false
      session.on_close do
        # Like the end of a terminal. The process is the leader of its group,
        # except for a moment at its start.
        unless ended || LibC.kill(-process.pid, LibC::SIGHUP) == 0
          LibC.kill(process.pid, LibC::SIGHUP)
        end
        close_pipes(process)
      end

      spawn do
        copy(session, process.input)
        process.input.close
      rescue IO::Error
      end

      wait_and_drain(process, { {process.output, session}, {process.error, session.stderr} })
    ensure
      # The number may belong to another process soon.
      ended = true
      close_pipes(process) if process
    end

    # Waits for *process* and sends the remaining output of *streams*, without
    # waiting for background processes that keep them open.
    private def self.wait_and_drain(process : Process, streams) : Process::Status
      copied = 0_i64
      writers = 0
      done = ::Channel(Nil).new(streams.size)
      streams.each do |source, target|
        spawn do
          copy(source, target) do |size|
            if size > 0
              writers += 1
              copied += size
            else
              writers -= 1
            end
          end
        ensure
          done.send(nil)
        end
      end

      status = process.wait
      remaining = streams.size
      while remaining > 0
        before = copied
        select
        when done.receive
          remaining -= 1
        when timeout(100.milliseconds)
          break if copied == before && writers == 0
        end
      end
      status
    end

    private def self.close_pipes(process : Process) : Nil
      {process.input, process.output, process.error}.each do |io|
        io.close
      rescue IO::Error
      end
    end

    # Copies until the end or an error of either side. Yields the number of
    # bytes before each write, and 0 after it.
    private def self.copy(source : IO, target : IO, &) : Nil
      buffer = Bytes.new(32 * 1024)
      while (size = source.read(buffer)) > 0
        yield size
        begin
          target.write(buffer[0, size])
          target.flush
        ensure
          yield 0
        end
      end
    rescue IO::Error
      # On Linux, also the end of the output of a terminal
    end

    private def self.copy(source : IO, target : IO) : Nil
      copy(source, target) { }
    end

    # Starts this program again, to become the shell. The steps for that are
    # not possible between fork and exec with `Process`.
    private def self.start(session, user, env, mode, stdio) : Process
      args = [HELPER, user.username, mode]
      executable = @@executable || raise "Login.init has not been called"
      command(session, executable).try { |command| args << command }
      Process.new(executable, args, env: env, clear_env: true, input: stdio, output: stdio, error: stdio)
    end

    # Returns the command for the shell, or the path of this program for the
    # subsystem `sftp`. It also takes the place of the program `scp`.
    private def self.command(session : Session, executable : String) : String?
      if subsystem = session.subsystem
        raise "unknown subsystem" unless subsystem == "sftp"
        return executable
      end
      session.command.try &.sub(SCP_COMMAND) { "#{Process.quote_posix(executable)} #{SCP_HELPER}" }
    end

    private def self.open_terminal : {IO::FileDescriptor, IO::FileDescriptor, String}
      flags = LibC::O_RDWR | LibC::CIPHR_O_NOCTTY
      fd = LibCiphrLogin.posix_openpt(flags)
      raise IO::Error.from_errno("posix_openpt") if fd < 0
      master = IO::FileDescriptor.new(fd)
      master.close_on_exec = true
      master.sync = true
      if LibCiphrLogin.grantpt(fd) != 0 || LibCiphrLogin.unlockpt(fd) != 0
        raise IO::Error.from_errno("grantpt")
      end

      path = String.new(LibCiphrLogin.ptsname(fd))
      fd = LibC.open(path, flags | LibC::O_CLOEXEC)
      raise IO::Error.from_errno("open #{path}") if fd < 0
      {master, IO::FileDescriptor.new(fd), path}
    rescue ex
      master.try &.close
      raise ex
    end

    private def self.resize(master : IO::FileDescriptor, terminal : SSH::Terminal) : Nil
      return if master.closed?
      size = LibCiphrLogin::WindowSize.new
      size.columns = Math.min(terminal.columns, UInt16::MAX).to_u16
      size.rows = Math.min(terminal.rows, UInt16::MAX).to_u16
      LibCiphrLogin.ioctl(master.fd, LibC::CIPHR_TIOCSWINSZ, pointerof(size))
    end

    # Runs in the new process, still with the rights of the server.
    # *mode* is `terminal`, `pipes` or `sftp`, see `.command` for *command*.
    private def self.become_shell(name : String, mode : String, command : String?) : NoReturn
      user = find_user(name) || raise "unknown user"

      check LibCiphrLogin.setsid, "setsid"
      check LibCiphrLogin.ioctl(0, LibC::CIPHR_TIOCSCTTY, 0), "TIOCSCTTY" if mode == "terminal"

      uid, gid = user.id.to_u32, user.group_id.to_u32
      unless LibCiphrLogin.geteuid == uid && uid != 0
        # In this order, because it needs the rights that setuid drops
        check LibCiphrLogin.initgroups(name, gid), "initgroups"
        check LibCiphrLogin.setgid(gid), "setgid"
        check LibCiphrLogin.setuid(uid), "setuid"
        raise "still root" if uid != 0 && LibCiphrLogin.setuid(0) == 0
      end

      begin
        Dir.cd(user.home_directory)
      rescue File::Error
        STDERR.puts "Could not change to the home directory"
        Dir.cd("/")
      end

      # Undo what the runtime of Crystal changed: exec keeps ignored signals.
      1.upto(31) { |signal| LibC.signal(signal, LibC::SIG_DFL) }
      3.times do |fd|
        flags = LibC.fcntl(fd, LibC::F_GETFL)
        LibC.fcntl(fd, LibC::F_SETFL, flags & ~LibC::O_NONBLOCK)
      end

      close_on_exec

      path = shell(user)
      if mode == "sftp" && command
        execute(command, [command, SFTP_HELPER]) if File.basename(path).in?(SHELLS)
        command = "exec #{Process.quote_posix(command)} #{SFTP_HELPER}"
      end
      execute(path, command ? [File.basename(path), "-c", command] : ["-#{File.basename(path)}"])
    end

    private def self.execute(path : String, argv : Array(String)) : NoReturn
      pointers = argv.map(&.to_unsafe) << Pointer(UInt8).null
      LibC.execvp(path, pointers)
      raise "cannot run #{path}"
    end

    # Keeps everything but the standard streams from the shell. In some versions
    # of Crystal, this process inherits the sockets of the server.
    private def self.close_on_exec : Nil
      descriptors = begin
        Dir.children("/dev/fd").compact_map(&.to_i?)
      rescue File::Error
        (3..1023).to_a
      end
      descriptors.each { |fd| LibC.fcntl(fd, LibC::F_SETFD, LibC::FD_CLOEXEC) if fd > 2 }
    end

    private def self.check(result, name : String) : Nil
      raise RuntimeError.from_errno(name) if result < 0
    end

    private def self.find_user(name : String) : System::User?
      return if name.empty? || name.includes?('\0')
      System::User.find_by?(name: name)
    end

    # Whether this process has the rights to log *user* in.
    private def self.possible?(user : System::User) : Bool
      uid = LibCiphrLogin.geteuid
      uid == 0 || uid == user.id.to_u32
    end

    private def self.shell(user : System::User) : String
      user.shell.presence || "/bin/sh"
    end

    private def self.private?(path : String, attributes : Posix::Attributes, uid : UInt32) : Bool
      return true if attributes.uid.in?(0_u32, uid) && attributes.mode & 0o022 == 0
      logger.warn("Bad owner or permissions of {}", path)
      false
    end
  end
end
