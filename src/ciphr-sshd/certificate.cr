require "base64"
require "ciphr/p256/private_key"
require "log4cr"

module Ciphr::SSHD
  # A certificate with its chain and its private key, which belong together.
  #
  # *chain* is in DER format, the certificate of the server first. *key* is the
  # secret of an ECDSA key on the curve P-256, 32 bytes. Both are empty if no
  # certificate is configured.
  struct Certificate
    getter chain : Array(Bytes)
    getter key : Bytes

    # The algorithm of a key for ECDSA on P-256, in DER: the object identifiers
    # of id-ecPublicKey and prime256v1.
    private CURVE     = "06082a8648ce3d030107".hexbytes
    private ALGORITHM = "06072a8648ce3d0201".hexbytes + CURVE

    private SEQUENCE     = 0x30_u8
    private INTEGER      = 0x02_u8
    private BIT_STRING   = 0x03_u8
    private OCTET_STRING = 0x04_u8
    private VERSION      = 0xa0_u8
    private PARAMETERS   = 0xa0_u8

    @@mutex = Mutex.new
    @@current : Certificate = none
    @@paths = {"", ""}
    @@times : {Time, Time} = {Time::UNIX_EPOCH, Time::UNIX_EPOCH}
    @@failure = ""

    def initialize(@chain : Array(Bytes), @key : Bytes)
    end

    # What there is without a configured certificate.
    def self.none : Certificate
      new([] of Bytes, Bytes.empty)
    end

    def empty? : Bool
      @chain.empty?
    end

    # Hides the key.
    def inspect(io : IO) : Nil
      io << "#<" << self.class << " of " << @chain.size << " certificates>"
    end

    # Reads the certificates in the file *certificate_path* and the private key
    # in *key_path*, both in PEM format, like fullchain.pem and privkey.pem of
    # Let's Encrypt. Returns `.none` if both paths are empty.
    #
    # Raises `File::Error`, or `ArgumentError` if only one path is given, a file
    # has something else, or the key is not that of the first certificate.
    def self.load(certificate_path : String, key_path : String) : Certificate
      return none if certificate_path.empty? && key_path.empty?
      if certificate_path.empty? || key_path.empty?
        raise ArgumentError.new("a certificate and its private key must be configured together")
      end

      chain = pem(read(certificate_path, secret: false), "CERTIFICATE")
      raise ArgumentError.new("no certificate in #{certificate_path}") if chain.empty?
      chain.each { |der| check_whole(der, certificate_path) }
      key = read_key(key_path)

      public_key = P256::PrivateKey.new(key).public_key
      unless public_point(chain[0], certificate_path) == Slice.join({Bytes[4], public_key.x, public_key.y})
        raise ArgumentError.new("#{key_path} is not the private key of #{certificate_path}")
      end
      new(chain, key)
    rescue P256::InvalidPrivateKey
      raise ArgumentError.new("invalid private key in #{key_path}")
    end

    # Like `.load`, for each new handshake. Reads the files again only when the
    # modification time of one has changed, as after a renewal, and always both.
    #
    # If they can not be read then, or do not belong together because only one
    # is renewed yet, returns the certificate from before and tries again the
    # next time.
    def self.current(certificate_path : String, key_path : String) : Certificate
      return load(certificate_path, key_path) if certificate_path.empty? || key_path.empty?

      @@mutex.synchronize do
        paths = {certificate_path, key_path}
        known = paths == @@paths && !@@current.empty?
        begin
          times = {File.info(certificate_path).modification_time, File.info(key_path).modification_time}
          next @@current if known && times == @@times
          certificate = load(certificate_path, key_path)
        rescue ex : File::Error | ArgumentError
          raise ex unless known
          report(ex.message || ex.class.name)
          next @@current
        end
        @@current, @@paths, @@times, @@failure = certificate, paths, times, ""
        certificate
      end
    end

    # Only once while the failure stays the same.
    private def self.report(failure : String) : Nil
      return if failure == @@failure
      @@failure = failure
      Log4cr::LogManager.get_logger("Ciphr::SSHD").warn("Cannot load the renewed certificate, using the one from before: {}", failure)
    end

    # The most bytes of a file. A chain of Let's Encrypt has about 3000.
    MAX_FILE_SIZE = 256 * 1024

    # Reads a file that the configuration names: a regular one, which may be
    # a link to one, of at most `MAX_FILE_SIZE`. With *secret*, only its owner
    # may be able to read it.
    private def self.read(path : String, secret : Bool) : String
      # Before it is opened: a named pipe would stop the server.
      raise File::Error.new("Not a regular file", file: path) unless File.info(path).file?
      File.open(path) do |file|
        info = file.info
        raise File::Error.new("Not a regular file", file: path) unless info.file?
        raise File::Error.new("File is too large", file: path) if info.size > MAX_FILE_SIZE
        if secret && info.permissions.value & 0o077 != 0
          raise File::AccessDeniedError.new("Bad permissions, others can read the private key", file: path)
        end
        text = file.gets_to_end
        raise File::Error.new("File is too large", file: path) if text.bytesize > MAX_FILE_SIZE
        text
      end
    end

    # Returns the content of each block of the type *label*.
    protected def self.pem(text : String, label : String) : Array(Bytes)
      text.scan(/-----BEGIN #{label}-----(.*?)-----END #{label}-----/m).map do |match|
        Base64.decode(match[1].gsub(/\s/, ""))
      end
    rescue Base64::Error
      raise ArgumentError.new("malformed #{label.downcase}")
    end

    # Each certificate is one sequence and nothing more. Those of the
    # authorities are not read further.
    private def self.check_whole(der : Bytes, path : String) : Nil
      raise Malformed.new unless content(der, SEQUENCE)[1].empty?
    rescue Malformed
      raise ArgumentError.new("malformed certificate in #{path}")
    end

    # Reads a key in the formats PKCS #8 (RFC 5958) or SEC 1 (RFC 5915).
    private def self.read_key(path : String) : Bytes
      text = read(path, secret: true)
      begin
        pem(text, "PRIVATE KEY").each do |der|
          version, rest = content(content(der, SEQUENCE)[0], INTEGER)
          # The second version may have a public key at the end.
          raise Malformed.new unless version == Bytes[0] || version == Bytes[1]
          algorithm, rest = content(rest, SEQUENCE)
          raise ArgumentError.new("the private key in #{path} is not an ECDSA key on P-256") unless algorithm == ALGORITHM
          return ec_key(content(rest, OCTET_STRING)[0], path, curve_known: true)
        end
        pem(text, "EC PRIVATE KEY").each { |der| return ec_key(der, path, curve_known: false) }
      rescue Malformed
        raise ArgumentError.new("malformed private key in #{path}")
      end
      raise ArgumentError.new("no private key without a passphrase in #{path}")
    end

    # The ECPrivateKey of SEC 1. Alone, it must name its curve.
    private def self.ec_key(der : Bytes, path : String, curve_known : Bool) : Bytes
      version, rest = content(content(der, SEQUENCE)[0], INTEGER)
      raise Malformed.new unless version == Bytes[1]
      key, rest = content(rest, OCTET_STRING)
      if !rest.empty? && rest[0] == PARAMETERS
        curve_known = content(rest, PARAMETERS)[0] == CURVE
      end
      raise ArgumentError.new("the private key in #{path} is not an ECDSA key on P-256") unless curve_known
      raise Malformed.new unless key.size == 32
      key
    end

    # Returns the public key of the certificate *der* as an uncompressed point
    # (RFC 5280, section 4.1).
    private def self.public_point(der : Bytes, path : String) : Bytes
      fields = content(content(der, SEQUENCE)[0], SEQUENCE)[0]
      fields = element(fields)[2] if !fields.empty? && fields[0] == VERSION
      # The serial number, the algorithm of the signature, the issuer, the
      # validity and the subject
      {INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE}.each { |tag| fields = content(fields, tag)[1] }
      algorithm, key = content(content(fields, SEQUENCE)[0], SEQUENCE)
      raise ArgumentError.new("the certificate in #{path} is not for an ECDSA key on P-256") unless algorithm == ALGORITHM
      bits = content(key, BIT_STRING)[0]
      raise Malformed.new unless bits.size == 66 && bits[0] == 0
      bits + 1
    rescue Malformed
      raise ArgumentError.new("malformed certificate in #{path}")
    end

    private class Malformed < Exception
    end

    # Returns the content of the element of the type *tag* that *bytes* start
    # with, and what follows it.
    private def self.content(bytes : Bytes, tag : UInt8) : {Bytes, Bytes}
      found, content, rest = element(bytes)
      raise Malformed.new unless found == tag
      {content, rest}
    end

    # Returns the type and the content of the DER element that *bytes* start
    # with, and what follows it.
    private def self.element(bytes : Bytes) : {UInt8, Bytes, Bytes}
      raise Malformed.new if bytes.size < 2
      size = bytes[1].to_i64
      start = 2
      if size >= 0x80
        count = (size & 0x7f).to_i
        raise Malformed.new unless 1 <= count <= 4 && bytes.size >= 2 + count
        size = 0_i64
        count.times { |i| size = (size << 8) | bytes[2 + i] }
        start += count
      end
      raise Malformed.new if size > bytes.size - start
      {bytes[0], bytes[start, size], bytes + (start + size)}
    end
  end
end
