# encoding: ascii-8bit
# Keys, JWKs and signed tokens for the tests of Nginx::Signature
# (test/t/cases/signature.rb and signature_http_message.rb, and the mode
# "signature" of _workers.rb) and for the scenarios jwt_* and http_signature of
# test/perf/perf.rb. Everything is made at run time with the openssl command, in
# a directory that is removed at the end: the repository holds no key and no
# token.
require 'digest'
require 'fileutils'
require 'json'
require 'open3'
require 'tmpdir'

module SignatureTokens
  module_function

  # The directory of the private keys and of the data to sign.
  def dir
    @dir ||= Dir.mktmpdir('ngx_mruby_signature').tap { |d| at_exit { FileUtils.rm_rf(d) } }
  end

  def openssl(*args)
    out, err, status = Open3.capture3('openssl', *args, binmode: true)
    raise "openssl #{args.join(' ')}: #{err}" unless status.success?

    out
  end

  # base64url without padding
  def b64(bytes)
    [bytes].pack('m0').tr('+/', '-_').delete('=')
  end

  def unb64(text)
    text.tr('-_', '+/').unpack1('m')
  end

  # The element of DER at offset: its tag, its content and the offset after it.
  def der(bytes, offset = 0)
    tag = bytes.getbyte(offset)
    len = bytes.getbyte(offset + 1)
    start = offset + 2
    if len >= 0x80
      n = len - 0x80
      len = bytes.byteslice(start, n).unpack1('H*').to_i(16)
      start += n
    end
    [tag, bytes.byteslice(start, len), start + len]
  end

  # The bytes of an INTEGER without the zero before a high bit.
  def unsigned(bytes)
    bytes.sub(/\A\x00+/n, '')
  end

  # The compact form with the signature that the block makes of its input.
  # header and payload are a Hash, or the bytes of the JSON text.
  def compact(header, payload)
    input = [header, payload].map { |part| b64(part.is_a?(String) ? part : JSON.generate(part)) }.join('.')
    "#{input}.#{b64(yield(input))}"
  end

  # The token with one bit changed in a byte of the decoded part (0 to 2).
  def flip(token, part, byte)
    parts = token.split('.')
    bytes = unb64(parts[part])
    bytes.setbyte(byte, bytes.getbyte(byte) ^ 1)
    parts[part] = b64(bytes)
    parts.join('.')
  end

  # A key pair: RSA with a size, or a curve (P-256, P-384, P-521, Ed25519). path
  # names the private key of a pair that exists.
  class Key
    DIGESTS = { 'P-256' => 'sha256', 'P-384' => 'sha384', 'P-521' => 'sha512' }.freeze
    FIELDS = { 'P-256' => 32, 'P-384' => 48, 'P-521' => 66 }.freeze

    attr_reader :path, :kid

    @count = 0

    def self.next_path
      @count += 1
      File.join(SignatureTokens.dir, "key#{@count}.pem")
    end

    def initialize(type, kid = nil, path = nil)
      @type = type
      @kid = kid
      @path = path || Key.next_path
      return if path

      options = if type.is_a?(Integer)
                  ['RSA', '-pkeyopt', "rsa_keygen_bits:#{type}"]
                elsif type == 'Ed25519'
                  ['ED25519']
                else
                  ['EC', '-pkeyopt', "ec_paramgen_curve:#{type}"]
                end
      SignatureTokens.openssl('genpkey', '-algorithm', *options, '-out', @path)
    end

    # The public key in PEM.
    def pem
      @pem ||= SignatureTokens.openssl('pkey', '-in', @path, '-pubout')
    end

    # The public key as a JWK, with members added or replaced.
    def jwk(members = {})
      @jwk ||= public_members.merge(@kid ? { 'kid' => @kid } : {})
      @jwk.merge(members)
    end

    # The SHA-256 thumbprint of the public key (RFC 7638).
    def thumbprint
      @thumbprint ||= begin
        names = { 'RSA' => %w[e kty n], 'EC' => %w[crv kty x y], 'OKP' => %w[crv kty x] }[jwk['kty']]
        SignatureTokens.b64(Digest::SHA256.digest("{#{names.map { |name| %("#{name}":"#{jwk[name]}") }.join(',')}}"))
      end
    end

    # The signature of data in the JWS form of the algorithm.
    def sign(alg, data)
      file = File.join(SignatureTokens.dir, 'data')
      File.binwrite(file, data)
      return SignatureTokens.openssl('pkeyutl', '-sign', '-rawin', '-inkey', @path, '-in', file) if @type == 'Ed25519'

      digest = @type.is_a?(Integer) ? "sha#{alg[2, 3]}" : DIGESTS[@type]
      # -1 is a salt of the length of the digest
      pss = alg.start_with?('PS') ? ['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:-1'] : []
      signature = SignatureTokens.openssl('dgst', "-#{digest}", *pss, '-sign', @path, file)
      @type.is_a?(Integer) ? signature : raw(signature)
    end

    # A token of this key. header adds to or replaces alg and kid; a nil
    # removes the member.
    def token(alg, payload, header = {})
      head = { 'alg' => alg, 'kid' => @kid }.merge(header).compact
      SignatureTokens.compact(head, payload) { |input| sign(alg, input) }
    end

    private

    def public_members
      spki = SignatureTokens.openssl('pkey', '-in', @path, '-pubout', '-outform', 'DER')
      if @type.is_a?(Integer)
        _, sequence, = SignatureTokens.der(spki)
        _, _, after = SignatureTokens.der(sequence)
        _, bits, = SignatureTokens.der(sequence, after)
        _, pair, = SignatureTokens.der(bits.byteslice(1..-1))
        _, n, after = SignatureTokens.der(pair)
        _, e, = SignatureTokens.der(pair, after)
        { 'kty' => 'RSA', 'n' => b64u(n), 'e' => b64u(e) }
      elsif @type == 'Ed25519'
        { 'kty' => 'OKP', 'crv' => 'Ed25519', 'x' => SignatureTokens.b64(spki.byteslice(-32, 32)) }
      else
        field = FIELDS[@type]
        point = spki.byteslice(-2 * field, 2 * field)
        { 'kty' => 'EC', 'crv' => @type, 'x' => SignatureTokens.b64(point.byteslice(0, field)),
          'y' => SignatureTokens.b64(point.byteslice(field, field)) }
      end
    end

    def b64u(integer)
      SignatureTokens.b64(SignatureTokens.unsigned(integer))
    end

    # r and s of an ECDSA signature in DER, one after the other.
    def raw(signature)
      _, sequence, = SignatureTokens.der(signature)
      _, r, after = SignatureTokens.der(sequence)
      _, s, = SignatureTokens.der(sequence, after)
      [r, s].map { |i| SignatureTokens.unsigned(i).rjust(FIELDS[@type], "\0") }.join
    end
  end
end
