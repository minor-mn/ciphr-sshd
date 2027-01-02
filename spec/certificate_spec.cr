require "./spec_helper"
require "file_utils"

private FIXTURES = "#{__DIR__}/fixtures/tls"

private def fixture(name : String) : String
  "#{FIXTURES}/#{name}"
end

private def load(certificate : String, key : String) : Ciphr::SSHD::Certificate
  Ciphr::SSHD::Certificate.load(fixture(certificate), fixture(key))
end

# Copies fixtures as the files of a server, with a modification time.
private def install(directory : String, certificate : String, key : String, time : Time) : Nil
  {certificate => "fullchain.pem", key => "privkey.pem"}.each do |from, to|
    next if from.empty?
    File.copy(fixture(from), "#{directory}/#{to}")
    File.touch("#{directory}/#{to}", time)
  end
end

private def with_directory(&)
  directory = File.tempname("ciphr-sshd-tls")
  Dir.mkdir(directory)
  begin
    yield directory, "#{directory}/fullchain.pem", "#{directory}/privkey.pem"
  ensure
    FileUtils.rm_rf(directory)
  end
end

describe Ciphr::SSHD::Certificate do
  describe ".load" do
    it "is empty without paths" do
      Ciphr::SSHD::Certificate.load("", "").empty?.should be_true
      Ciphr::SSHD::Config::CERTIFICATE.should eq ""
      Ciphr::SSHD::Config::CERTIFICATE_KEY.should eq ""
      Ciphr::SSHD::Config.certificate.empty?.should be_true
    end

    it "refuses a certificate without a key and a key without a certificate" do
      expect_raises(ArgumentError, "together") { Ciphr::SSHD::Certificate.load(fixture("cert1.pem"), "") }
      expect_raises(ArgumentError, "together") { Ciphr::SSHD::Certificate.load("", fixture("key1.pem")) }
      expect_raises(ArgumentError, "together") { Ciphr::SSHD::Certificate.current(fixture("cert1.pem"), "") }
    end

    it "reads a certificate and its key in PKCS #8" do
      certificate = load("cert1.pem", "key1.pem")
      certificate.empty?.should be_false
      certificate.chain.size.should eq 1
      certificate.chain[0][0].should eq 0x30
      certificate.key.size.should eq 32
      certificate.inspect.should_not contain(certificate.key.hexstring)
    end

    it "reads the same key in SEC 1" do
      load("cert1.pem", "key1_sec1.pem").should eq load("cert1.pem", "key1.pem")
    end

    it "reads the chain, the certificate of the server first" do
      certificate = load("chain1.pem", "key1.pem")
      certificate.chain.should eq [load("cert1.pem", "key1.pem").chain[0], load("cert2.pem", "key2.pem").chain[0]]
    end

    it "refuses a key that others can read, and what is not a file of its size" do
      with_directory do |directory, certificate, key|
        File.copy(fixture("cert1.pem"), certificate)
        File.copy(fixture("key1.pem"), key)
        File.chmod(key, 0o600)
        Ciphr::SSHD::Certificate.load(certificate, key).empty?.should be_false
        # A link, as in the directory live of Let's Encrypt
        File.symlink(key, "#{directory}/link.pem")
        Ciphr::SSHD::Certificate.load(certificate, "#{directory}/link.pem").empty?.should be_false

        {0o640, 0o604, 0o644}.each do |mode|
          File.chmod(key, mode)
          expect_raises(File::AccessDeniedError, "others can read") { Ciphr::SSHD::Certificate.load(certificate, key) }
        end
        File.chmod(key, 0o600)

        Process.run("mkfifo", ["#{directory}/pipe"]).success?.should be_true
        expect_raises(File::Error, "Not a regular file") { Ciphr::SSHD::Certificate.load("#{directory}/pipe", key) }
        expect_raises(File::Error, "Not a regular file") { Ciphr::SSHD::Certificate.load(certificate, "#{directory}/pipe") }
        expect_raises(File::Error, "Not a regular file") { Ciphr::SSHD::Certificate.load(directory, key) }

        File.write(certificate, File.read(fixture("cert1.pem")) + "\n" * Ciphr::SSHD::Certificate::MAX_FILE_SIZE)
        expect_raises(File::Error, "too large") { Ciphr::SSHD::Certificate.load(certificate, key) }
      end
    end

    it "refuses the key of another certificate" do
      expect_raises(ArgumentError, "is not the private key of") { load("cert1.pem", "key2.pem") }
      expect_raises(ArgumentError, "is not the private key of") { load("cert2.pem", "key1_sec1.pem") }
    end

    it "reads a certificate and its key on P-384" do
      certificate = load("cert_p384.pem", "key_p384.pem")
      certificate.chain.size.should eq 1
      certificate.key.size.should eq 48
      certificate.private_key.should be_a(Ciphr::P384::PrivateKey)
      load("cert_p384.pem", "key_p384_sec1.pem").should eq certificate
      load("cert1.pem", "key1.pem").private_key.should be_a(Ciphr::P256::PrivateKey)

      # As a server for TLS has it
      parsed = Ciphr::TLS::Certificate.new(certificate.chain[0])
      parsed.public_key.should eq certificate.private_key.public_key
    end

    it "refuses a key on the other curve than the certificate" do
      expect_raises(ArgumentError, "is not the private key of") { load("cert1.pem", "key_p384.pem") }
      expect_raises(ArgumentError, "is not the private key of") { load("cert_p384.pem", "key1.pem") }
    end

    it "refuses other kinds of keys" do
      expect_raises(ArgumentError, "not an ECDSA key on P-256 or P-384") { load("cert1.pem", "key_rsa.pem") }
    end

    it "refuses files with something else" do
      with_directory do |_, _, key|
        File.write(key, File.read(fixture("cert1.pem")), perm: 0o600)
        expect_raises(ArgumentError, "no private key") { Ciphr::SSHD::Certificate.load(fixture("cert1.pem"), key) }
      end
      expect_raises(ArgumentError, "no certificate") { load("key1.pem", "key1.pem") }
      expect_raises(File::Error) { load("cert1.pem", "missing.pem") }
    end

    it "refuses malformed files" do
      with_directory do |_, certificate, key|
        File.write(certificate, "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")
        File.write(key, File.read(fixture("key1.pem")), perm: 0o600)
        expect_raises(ArgumentError, "malformed certificate") { Ciphr::SSHD::Certificate.load(certificate, key) }

        File.write(certificate, File.read(fixture("cert1.pem")))
        File.write(key, "-----BEGIN PRIVATE KEY-----\nMIGHAgEA\n-----END PRIVATE KEY-----\n", perm: 0o600)
        expect_raises(ArgumentError, "malformed private key") { Ciphr::SSHD::Certificate.load(certificate, key) }
        File.write(key, "-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n", perm: 0o600)
        expect_raises(ArgumentError, "malformed private key") { Ciphr::SSHD::Certificate.load(certificate, key) }
      end
    end
  end

  describe ".load" do
    it "refuses a chain with a broken certificate of an authority" do
      der = Base64.decode(File.read(fixture("cert2.pem")).lines[1..-2].join)
      with_directory do |_, certificate, key|
        File.write(key, File.read(fixture("key1.pem")), perm: 0o600)
        [der[0, der.size - 1], Slice.join({der, Bytes[0]}), Bytes[0x31, 0], Bytes[0x30]].each do |broken|
          File.write(certificate, File.read(fixture("cert1.pem")) + "-----BEGIN CERTIFICATE-----\n#{Base64.strict_encode(broken)}\n-----END CERTIFICATE-----\n")
          expect_raises(ArgumentError, "malformed certificate") { Ciphr::SSHD::Certificate.load(certificate, key) }
        end
      end
    end

    it "refuses a certificate of the server with something after it" do
      der = Base64.decode(File.read(fixture("cert1.pem")).lines[1..-2].join)
      with_directory do |_, certificate, key|
        File.write(key, File.read(fixture("key1.pem")), perm: 0o600)
        File.write(certificate, "-----BEGIN CERTIFICATE-----\n#{Base64.strict_encode(Slice.join({der, Bytes[0]}))}\n-----END CERTIFICATE-----\n")
        expect_raises(ArgumentError, "malformed certificate") { Ciphr::SSHD::Certificate.load(certificate, key) }
      end
    end

    it "refuses unknown versions of the formats of keys" do
      with_directory do |_, certificate, key|
        File.write(certificate, File.read(fixture("cert1.pem")))
        # The version is the first integer: after a sequence with a size of two
        # bytes in PKCS #8 and of one in SEC 1.
        {"key1.pem" => {"PRIVATE KEY", 5}, "key1_sec1.pem" => {"EC PRIVATE KEY", 4}}.each do |name, (label, index)|
          der = Base64.decode(File.read(fixture(name)).lines[1..-2].join)
          Ciphr::SSHD::Certificate.load(certificate, fixture(name)).empty?.should be_false
          der[index] = 2_u8
          File.write(key, "-----BEGIN #{label}-----\n#{Base64.strict_encode(der)}\n-----END #{label}-----\n", perm: 0o600)
          expect_raises(ArgumentError, "malformed private key") { Ciphr::SSHD::Certificate.load(certificate, key) }
        end
      end
    end

    it "tells a key of the wrong size from a key on another curve" do
      curve = "a00a06082a8648ce3d030107".hexbytes
      with_directory do |_, certificate, key|
        File.write(certificate, File.read(fixture("cert1.pem")))
        {31 => "malformed private key", 33 => "malformed private key"}.each do |size, message|
          der = Slice.join({Bytes[0x30, 5 + size + curve.size, 2, 1, 1, 4, size], Bytes.new(size, 1_u8), curve})
          File.write(key, "-----BEGIN EC PRIVATE KEY-----\n#{Base64.strict_encode(der)}\n-----END EC PRIVATE KEY-----\n", perm: 0o600)
          expect_raises(ArgumentError, message) { Ciphr::SSHD::Certificate.load(certificate, key) }
        end
        # With a key of another size than its curve, and with another curve
        # than what is around it says
        p384 = "06052b81040022".hexbytes
        der = Slice.join({Bytes[0x30, 46, 2, 1, 1, 4, 32], Bytes.new(32, 1_u8), Bytes[0xa0, 7], p384})
        File.write(key, "-----BEGIN EC PRIVATE KEY-----\n#{Base64.strict_encode(der)}\n-----END EC PRIVATE KEY-----\n", perm: 0o600)
        expect_raises(ArgumentError, "malformed private key") { Ciphr::SSHD::Certificate.load(certificate, key) }
        inner = Slice.join({Bytes[0x30, 62, 2, 1, 1, 4, 48], Bytes.new(48, 1_u8), Bytes[0xa0, 7], p384})
        der = Slice.join({Bytes[0x30, 90, 2, 1, 0, 0x30, 19], "06072a8648ce3d0201".hexbytes, "06082a8648ce3d030107".hexbytes, Bytes[4, 64], inner})
        File.write(key, "-----BEGIN PRIVATE KEY-----\n#{Base64.strict_encode(der)}\n-----END PRIVATE KEY-----\n", perm: 0o600)
        expect_raises(ArgumentError, "not an ECDSA key on P-256 or P-384") { Ciphr::SSHD::Certificate.load(certificate, key) }

        # Without the name of the curve
        der = Slice.join({Bytes[0x30, 37, 2, 1, 1, 4, 32], Bytes.new(32, 1_u8)})
        File.write(key, "-----BEGIN EC PRIVATE KEY-----\n#{Base64.strict_encode(der)}\n-----END EC PRIVATE KEY-----\n", perm: 0o600)
        expect_raises(ArgumentError, "not an ECDSA key on P-256") { Ciphr::SSHD::Certificate.load(certificate, key) }
      end
    end
  end

  describe ".current" do
    it "reads the files again only when one has changed" do
      with_directory do |directory, certificate, key|
        time = Time.utc(2026, 1, 1)
        install(directory, "cert1.pem", "key1.pem", time)
        first = Ciphr::SSHD::Config.certificate(certificate, key)
        first.should eq load("cert1.pem", "key1.pem")

        # Not read again
        install(directory, "cert2.pem", "key2.pem", time)
        Ciphr::SSHD::Config.certificate(certificate, key).should eq first

        install(directory, "cert2.pem", "key2.pem", time + 60.days)
        Ciphr::SSHD::Config.certificate(certificate, key).should eq load("cert2.pem", "key2.pem")
      end
    end

    it "keeps the certificate from before while only one file is renewed" do
      with_directory do |directory, certificate, key|
        time = Time.utc(2026, 1, 1)
        install(directory, "cert1.pem", "key1.pem", time)
        first = Ciphr::SSHD::Certificate.current(certificate, key)

        install(directory, "cert2.pem", "", time + 60.days)
        2.times { Ciphr::SSHD::Certificate.current(certificate, key).should eq first }

        File.delete(key)
        Ciphr::SSHD::Certificate.current(certificate, key).should eq first

        install(directory, "", "key2.pem", time + 60.days)
        Ciphr::SSHD::Certificate.current(certificate, key).should eq load("cert2.pem", "key2.pem")
      end
    end

    it "raises without a certificate from before" do
      with_directory do |directory, certificate, key|
        install(directory, "cert1.pem", "key2.pem", Time.utc(2026, 1, 1))
        expect_raises(ArgumentError, "is not the private key of") { Ciphr::SSHD::Certificate.current(certificate, key) }
        expect_raises(ArgumentError, "is not the private key of") { Ciphr::SSHD::Certificate.current(certificate, key) }
      end
    end

    it "serves fibers that ask at the same time" do
      with_directory do |directory, certificate, key|
        install(directory, "cert1.pem", "key1.pem", Time.utc(2026, 1, 1))
        results = Channel(Ciphr::SSHD::Certificate).new
        20.times { spawn { results.send(Ciphr::SSHD::Certificate.current(certificate, key)) } }
        20.times { results.receive.should eq load("cert1.pem", "key1.pem") }
      end
    end
  end
end
