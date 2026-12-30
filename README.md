# ciphr-sshd

An SSH server in pure Crystal, built on
[ciphr-ssh](https://github.com/minor-mn/ciphr-ssh).
It is a program that runs the login shells of the system, and a library to handle
commands with your own code.

## Program

```sh
shards build --release
bin/ciphr-sshd --host-key host.key --port 2222
```

Users log in with the Ed25519 keys in their `~/.ssh/authorized_keys`. Lines with
options are ignored. As in OpenSSH, the file and its directories must not be
writable for others. The server must run as root to log in users other than its own,
and `root` itself may only log in with `--permit-root-login`. It is for Linux and
macOS.

`sftp` and `scp` work, also with the old protocol (`scp -O`). Both are implemented
here and need no other program, but all users must be able to execute the file
`ciphr-sshd`. Users with a shell like `nologin` cannot use them.

When a client disconnects, its commands get the signal `SIGHUP`. Use `nohup` for those
that should go on.

With `--log-file FILE`, logins, rejected keys and errors go to a file instead of the
output. Every 10 MB, it is archived as `FILE.1.gz`, up to `FILE.5.gz`.

Clients have two minutes to log in, and at most 100 connections can wait for that: a
further one ends the oldest. Clients that vanish are disconnected after 15 minutes.

With `--http3`, the server also takes clients over HTTP/3 on the UDP port of the same
number, as the program ssh3 has it in its version 0.1.7. This is experimental, and
needs a CPU with AES. The connections over TCP do not depend on it: if the UDP port
cannot be used or the certificate cannot be read, only HTTP/3 is off. The certificate
is one that the server signs for its host key, or the one that is set in
`src/ciphr-sshd/config.cr`.

Not supported: passwords, PAM, login records (`last`), and forwarding of ports,
agents and X11.

During development, `scripts/server start|stop|restart` runs it in the background. It
takes the same options and remembers them for the next start:

```sh
./scripts/server start --port 2200 --host-key host.key --authorized-keys keys
./scripts/server restart
```

## Library

Add the dependency to your `shard.yml` and run `shards install`:

```yaml
dependencies:
  ciphr-sshd:
    github: minor-mn/ciphr-sshd
```

```crystal
require "ciphr-sshd"

# Clients remember the host key, so store it: `to_slice` returns its 32 bytes.
host_key = Ciphr::SSH::HostKey.new(stored_key)
server = Ciphr::SSHD::Server.new(host_key)

# A line of authorized_keys or the content of id_ed25519.pub
allowed = Ciphr::SSH::PublicKey.parse("ssh-ed25519 AAAA... me@example")

server.authenticate do |user, key|
  user == "me" && key == allowed
end

server.handle do |session|
  session.puts "#{session.user} sent: #{session.command}"
end

server.listen("127.0.0.1", 2222)
```

```sh
ssh -p 2222 me@localhost hello
```

[examples/hello.cr](examples/hello.cr) is a complete server.

### Logging

The library logs with [log4cr](https://github.com/minor-mn/log4cr), which by default
shows only errors. To see logins and rejected keys as well:

```crystal
Log4cr.configure do |config|
  config.add_appender Log4cr::ConsoleAppender.new("Console", Log4cr::PatternLayout.new("%d %-5p %m%n"))
  config.root level: Log4cr::Level::INFO, appenders: ["Console"]
end
```

### Sessions

The block of `handle` runs in its own fiber for each command. The session ends when
it returns.

```crystal
session.user        # => "me"
session.public_key  # => Ciphr::SSH::PublicKey
session.command     # => "hello", or nil if the client asked for a shell

session.gets        # a session is an IO: reads the input of the client
session.puts "text" # and writes to its output
session.stderr.puts "text"

session.exit_status = 1 # 0 by default, 1 after an unhandled exception
```

Writes are sent immediately. Set `session.sync = false` to buffer many small ones.

By default, terminals are refused. A client without a command reports `PTY allocation
request failed` and goes on line by line; `ssh -T` avoids the message.

With `server.terminals = true`, `session.terminal` has the type and size of the
terminal, and `session.on_resize` reports changes. The client then sends each key as
it is typed, without an echo.

To run login shells and serve files, as the program does:

```crystal
require "ciphr-sshd"
require "ciphr-sshd/login"

Ciphr::SSHD::Login.init # first: the program starts itself again for each shell

server.terminals = true
server.subsystems = ["sftp"]
server.authenticate { |user, key| Ciphr::SSHD::Login.authorized?(user, key) }
server.handle { |session| Ciphr::SSHD::Login.run(session) }
```

### Algorithms

| | |
|---|---|
| Key exchange | `mlkem768x25519-sha256` (post-quantum), `curve25519-sha256` |
| Host key | `ecdsa-sha2-nistp256` |
| User keys | `ssh-ed25519` |
| Encryption | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` |

All keys for the encryption have 256 bits. The client chooses among the algorithms.
AES needs a CPU with AES instructions and is not offered on others. ChaCha20 is only
used with clients that support the strict key exchange (OpenSSH 9.6 and later).

## Development

```sh
crystal spec
```

In a throwaway Linux container, `CREATE_USERS=1 crystal spec` as root also tests
logging in as other users, which it creates.
