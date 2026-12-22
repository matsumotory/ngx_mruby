# Nginx::Signature: verify signatures with public keys, in http {} and in
# stream {} (docs/class_and_method/README.md, "Nginx::Signature module").
#
# - Nginx::Signature::Keys is a set of public keys, read once from a JWK Set, a
#   JWK or PEM, usually in mruby_init. Its verify checks one signature over
#   bytes.
# - Nginx::Signature::JWT holds the rules for a token: the algorithms, the
#   issuer and the audience that are accepted, and the keys. Its verify
#   returns the claims of a good token.
#
# Every verify returns when the signature and all rules hold, and raises a
# subclass of Nginx::Signature::Error otherwise, so that a script that does
# not look at the result refuses the request. No message has a part of the
# token, the claims, the signature or the key id that the client sent.
#
# src/signature.c has the keys and the public-key operation, src/text.c the
# readers of the text that a client sends.
class Nginx
  module Signature
    MESSAGES = {
      :missing => 'there is no token',
      :malformed => 'the token is not a JWT of the compact form, or a claim that is needed is missing or not of its type',
      :too_large => 'the token is longer than max_size',
      :encrypted => 'the token is encrypted (JWE)',
      :algorithm => 'the algorithm of the token is not one of the accepted ones',
      :critical => 'the header of the token has "crit"',
      :type => 'the token is of another type',
      :key => 'the key is not for the algorithm, or more than one key fits',
      :unknown_key => 'no key has the key id',
      :signature => 'the signature does not verify',
      :expired => 'the token has expired',
      :not_yet_valid => 'the token is not valid yet',
      :issuer => 'the token is of another issuer',
      :audience => 'the token is for another audience',
    }.freeze

    # The signature or the token is not accepted. reason is a Symbol, a key of
    # MESSAGES, and the message is the reason in words.
    class Error < StandardError
      attr_reader :reason

      def initialize(reason)
        @reason = reason
        super(MESSAGES[reason] || reason.to_s)
      end
    end

    # The token or the signature is refused.
    class Invalid < Error; end

    # What is known here cannot judge it: no key has the key id.
    class Unverified < Error; end

    # The keys could not be had. Keys has them in memory and never raises it.
    class Unavailable < Error; end

    # A set of public keys: RSA of 2048 to 8192 bits, EC on P-256, P-384 or
    # P-521, and Ed25519.
    class Keys
      # The longest text, in bytes, and the most keys of a JWK Set, which is
      # SIG_MAX_KEYS of src/signature.c.
      MAX_SIZE = 65536
      MAX_KEYS = 64

      EC_CURVES = %w[P-256 P-384 P-521].freeze

      # The keys of a file. It blocks while it reads, so it belongs in
      # mruby_init or mruby_init_worker.
      def self.load(path, kid: nil)
        text = File.open(path, 'rb') { |f| f.read(MAX_SIZE + 1) }
        begin
          new(text || '', kid: kid)
        rescue ArgumentError => e
          raise ArgumentError, "#{path}: #{e.message}"
        end
      end

      # The keys of a String: a JWK Set or one JWK in JSON (RFC 7517), or one
      # public key in PEM (BEGIN PUBLIC KEY). kid is the id of the key in
      # PEM; a JWK has its own.
      def initialize(text, kid: nil)
        raise TypeError, 'the keys must be a String' unless text.is_a?(String)
        raise TypeError, 'kid: must be a String' unless kid.nil? || kid.is_a?(String)
        raise ArgumentError, "the keys are longer than #{MAX_SIZE} bytes" if text.bytesize > MAX_SIZE

        __open
        if text.lstrip.start_with?('{')
          raise ArgumentError, 'kid: is for a key in PEM; a JWK has its own' if kid

          read_jwks(text)
        else
          read_pem(text, kid)
        end
      end

      # Whether signature is a signature of data: returns true, or raises
      # Invalid or Unverified. algorithm is a name that JWT.new takes, and
      # signature the bytes of the JWS form (r and s one after the other for
      # ECDSA). With kid, only the keys with that id are looked at. Exactly
      # one key must fit the algorithm.
      def verify(algorithm, signature, data, kid = nil)
        result = __verify(algorithm, signature, data, kid)
        return true if result == true
        raise Unverified.new(result) if result == :unknown_key

        raise Invalid.new(result)
      end

      private

      def read_pem(text, kid)
        # Exactly one block, and none with another label: OpenSSL would skip
        # the text before the first public key and ignore the text after it.
        first = text.index('-----BEGIN ')
        if first.nil? || text.index('-----BEGIN ', first + 1) || text.index('-----BEGIN PUBLIC KEY-----') != first
          raise ArgumentError, 'the keys are neither a JWK Set, a JWK nor one public key in PEM (BEGIN PUBLIC KEY)'
        end
        return if __add_pem(text, kid)

        raise ArgumentError, 'the public key in PEM cannot be read, or is not RSA of 2048 to 8192 bits, EC on P-256, P-384 or P-521, or Ed25519'
      end

      def read_jwks(text)
        set = __json_object?(text) && begin
                                        JSON.parse(text)
                                      rescue JSON::ParserError
                                        nil
                                      end
        raise ArgumentError, 'the keys are not JSON, or an object of it has a name twice' unless set

        list = set.key?('keys') ? set['keys'] : [set]
        unless list.is_a?(Array) && list.all? { |jwk| jwk.is_a?(Hash) }
          raise ArgumentError, 'the keys are not a JWK Set or a JWK'
        end
        raise ArgumentError, "the JWK Set has more than #{MAX_KEYS} keys" if list.size > MAX_KEYS

        list.each { |jwk| read_jwk(jwk) }
        raise ArgumentError, 'the JWK Set has no public key that verifies a signature here' if size == 0
      end

      # Adds the key of a JWK, or leaves out a key that cannot verify a
      # signature here, as section 5 of RFC 7517 asks: other issuers' keys of
      # the set stay usable. A key with its private part must not be in a set
      # that is published, so it is left out too.
      def read_jwk(jwk)
        return if jwk.key?('d')
        return if jwk.key?('use') && jwk['use'] != 'sig'

        operations = jwk['key_ops']
        return if jwk.key?('key_ops') && !(operations.is_a?(Array) && operations.include?('verify'))

        alg = jwk['alg']
        kid = jwk['kid']
        return unless (alg.nil? || alg.is_a?(String)) && (kid.nil? || kid.is_a?(String))

        case jwk['kty']
        when 'RSA'
          type = 'RSA'
          names = %w[n e]
        when 'EC'
          type = jwk['crv']
          names = %w[x y]
          return unless EC_CURVES.include?(type)
        when 'OKP'
          type = jwk['crv']
          names = %w[x]
          return unless type == 'Ed25519'
        else
          return
        end
        a, b = names.map do |name|
          text = jwk[name]
          bytes = text.is_a?(String) ? __base64url(text) : nil
          return if bytes.nil?

          bytes
        end
        __add(type, a, b, alg, kid)
      end
    end

    # The rules for a token: a JWT signed with a public-key algorithm, in the
    # compact form (RFC 7519, RFC 7515).
    class JWT
      # The token of an Authorization header with the scheme Bearer, or nil.
      def self.bearer(value)
        return nil unless value.is_a?(String) && value.byteslice(0, 7).downcase == 'bearer '

        token = value.byteslice(7, value.bytesize).strip
        token.empty? ? nil : token
      end

      # keys: a Keys. algorithms, issuer and audience have no default, so that
      # a check that is left out is visible in the configuration (:any).
      def initialize(keys, algorithms:, issuer:, audience:, type: nil, leeway: 60, max_size: 8192)
        raise TypeError, 'the keys must be an Nginx::Signature::Keys' unless keys.is_a?(Keys)
        unless algorithms.is_a?(Array) && !algorithms.empty?
          raise ArgumentError, 'algorithms: must be an Array of the names that are accepted'
        end
        raise ArgumentError, 'type: must be a String' unless type.nil? || (type.is_a?(String) && !type.empty?)
        raise ArgumentError, 'leeway: must be an Integer of 0 or more, in seconds' unless leeway.is_a?(Integer) && leeway >= 0
        raise ArgumentError, 'max_size: must be an Integer above 0, in bytes' unless max_size.is_a?(Integer) && max_size > 0

        @keys = keys
        @algorithms = algorithms.map { |name| algorithm(name) }.freeze
        @issuers = accepted(issuer, 'issuer:')
        @audiences = accepted(audience, 'audience:')
        @type = type && media_type(type).freeze
        @leeway = leeway
        @max_size = max_size
      end

      # The claims of the token, a Hash. Raises Invalid or Unverified unless
      # the signature is good and every rule holds; nil gives :missing.
      def verify(token)
        refuse :missing if token.nil?
        raise TypeError, 'the token must be a String or nil' unless token.is_a?(String)
        refuse :too_large if token.bytesize > @max_size

        header_end = token.byteindex('.')
        payload_end = header_end && token.byteindex('.', header_end + 1)
        refuse :malformed if payload_end.nil?
        more = token.byteindex('.', payload_end + 1)
        refuse encrypted?(token, more) ? :encrypted : :malformed if more
        refuse :malformed if header_end == 0 || payload_end == header_end + 1

        # The header names the key and the algorithm. It decides nothing
        # else, and the claims are read after the signature is good.
        alg, kid, typ, critical = __header(decode(token.byteslice(0, header_end))) || refuse(:malformed)
        refuse :algorithm unless @algorithms.include?(alg)
        refuse :critical if critical
        refuse :malformed if kid == false
        refuse :type if @type && !(typ && media_type(typ) == @type)
        signature = decode(token.byteslice(payload_end + 1, token.bytesize))
        @keys.verify(alg, signature, token.byteslice(0, payload_end), kid)

        claims = read_claims(decode(token.byteslice(header_end + 1, payload_end - header_end - 1)))
        check_times(claims)
        refuse :issuer if @issuers && !@issuers.include?(claims['iss'])
        refuse :audience if @audiences && !audience?(claims['aud'])
        claims
      end

      private

      def refuse(reason)
        raise Invalid.new(reason)
      end

      # The time that exp, nbf and iat are compared with.
      def now
        Time.now.to_f
      end

      # The name of an algorithm of algorithms:, checked when nginx starts.
      def algorithm(name)
        raise ArgumentError, 'algorithms: must be an Array of Strings' unless name.is_a?(String)

        available = __algorithm(name)
        raise ArgumentError, "algorithms: #{name} is not an algorithm that Nginx::Signature verifies" if available.nil?
        raise NotImplementedError, "algorithms: #{name} is not available in this OpenSSL" unless available

        name.dup.freeze
      end

      # The values of issuer: or audience:, or nil for :any.
      def accepted(value, argument)
        return nil if value == :any

        list = value.is_a?(Array) ? value : [value]
        unless !list.empty? && list.all? { |v| v.is_a?(String) && !v.empty? }
          raise ArgumentError, "#{argument} must be a String, an Array of Strings or :any"
        end

        list.map { |v| v.dup.freeze }.freeze
      end

      # A media type without its prefix application/, which RFC 7515 (section
      # 4.1.9) lets a token leave out, in lower case.
      def media_type(type)
        type = type.downcase
        type.start_with?('application/') ? type.byteslice(12, type.bytesize) : type
      end

      # Whether the token has five parts, as a JWE does; third is the place of
      # its third dot.
      def encrypted?(token, third)
        fourth = token.byteindex('.', third + 1)
        !fourth.nil? && token.byteindex('.', fourth + 1).nil?
      end

      def decode(part)
        __base64url(part) || refuse(:malformed)
      end

      def read_claims(text)
        refuse :malformed unless __json_object?(text)

        begin
          JSON.parse(text)
        rescue JSON::ParserError
          # for example a number that no Float holds
          refuse :malformed
        end
      end

      def check_times(claims)
        now = self.now
        refuse :malformed unless claims.key?('exp')
        refuse :expired if now >= time(claims['exp']) + @leeway
        refuse :not_yet_valid if claims.key?('nbf') && now < time(claims['nbf']) - @leeway
        refuse :not_yet_valid if claims.key?('iat') && now < time(claims['iat']) - @leeway
      end

      # The value of a time claim: a finite number.
      def time(value)
        refuse :malformed unless value.is_a?(Integer) || (value.is_a?(Float) && value.finite?)

        value
      end

      # aud is a String or an Array of Strings (RFC 7519, section 4.1.3).
      def audience?(value)
        return @audiences.include?(value) unless value.is_a?(Array)

        value.any? { |v| @audiences.include?(v) }
      end
    end
  end
end
