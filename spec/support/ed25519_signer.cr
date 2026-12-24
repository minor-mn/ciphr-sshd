require "big"
require "ciphr/digest/sha512"

# Signs with Ed25519 as in RFC 8032, slowly. Only for tests.
class Ed25519Signer
  P     = BigInt.new(2) ** 255 - 19
  ORDER = BigInt.new(2) ** 252 + BigInt.new("27742317777372353535851937790883648493")
  D     = (P - 121665) * inverse(BigInt.new(121666)) % P

  alias Point = {BigInt, BigInt, BigInt, BigInt}

  BASE = begin
    x = BigInt.new("15112221349535400772501151409588531511454012693041857206046113283949847762202")
    y = BigInt.new("46316835694926478169428394003475163141307993866256225615783033603165251855960")
    {x, y, BigInt.new(1), x * y % P}
  end

  getter public_key : Bytes

  @scalar : BigInt
  @prefix : Bytes

  def initialize(seed : Bytes)
    hash = Ciphr::Digest::SHA512.digest(seed)
    hash[0] &= 248
    hash[31] &= 127
    hash[31] |= 64
    @scalar = decode(hash[0, 32])
    @prefix = hash[32, 32]
    @public_key = multiply(@scalar)
  end

  def sign(message : Bytes) : Bytes
    r = hash(@prefix, message)
    encoded_r = multiply(r)
    s = (r + hash(encoded_r, @public_key, message) * @scalar) % ORDER
    signature = Bytes.new(64)
    encoded_r.copy_to(signature)
    encode(s).copy_to(signature + 32)
    signature
  end

  private def hash(*parts) : BigInt
    digest = Ciphr::Digest::SHA512.new
    parts.each { |part| digest.update(part) }
    decode(digest.final) % ORDER
  end

  # Returns the encoding of *scalar* times the base point.
  private def multiply(scalar : BigInt) : Bytes
    zero, one = BigInt.new(0), BigInt.new(1)
    result = {zero, one, one, zero}
    point = BASE
    while scalar > 0
      result = add(result, point) if scalar.odd?
      point = add(point, point)
      scalar //= 2
    end
    x, y, z, _ = result
    inverse = Ed25519Signer.inverse(z)
    bytes = encode(y * inverse % P)
    bytes[31] |= 0x80 if (x * inverse % P).odd?
    bytes
  end

  private def add(p : Point, q : Point) : Point
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    {e * f % P, g * h % P, f * g % P, e * h % P}
  end

  # Returns *value* ^ (P - 2) mod P.
  def self.inverse(value : BigInt) : BigInt
    result = BigInt.new(1)
    exponent = P - 2
    while exponent > 0
      result = result * value % P if exponent.odd?
      value = value * value % P
      exponent //= 2
    end
    result
  end

  private def decode(bytes : Bytes) : BigInt
    bytes = bytes.dup.reverse!
    BigInt.new(bytes.hexstring, 16)
  end

  private def encode(value : BigInt) : Bytes
    value.to_s(16).rjust(64, '0').hexbytes.reverse!
  end
end
