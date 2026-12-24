# Nginx::Signature: verify signatures with public keys, in http {} and in
# stream {} (docs/class_and_method/README.md, "Nginx::Signature module").
#
# - Nginx::Signature::Keys is a set of public keys, read once from a JWK Set, a
#   JWK or PEM, usually in mruby_init. Its verify checks one signature over
#   bytes.
# - Nginx::Signature::RemoteKeys has the same verify with the JWK Set that a
#   location fetches from the issuer's URL, in http {} only.
# - Nginx::Signature::JWT holds the rules for a token: the algorithms, the
#   issuer and the audience that are accepted, and the keys. Its verify
#   returns the claims of a good token.
# - Nginx::Signature::HTTPMessage and WebBotAuth hold the rules for a signed
#   request (mrblib/http_message.rb).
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
      :no_keys => 'there are no keys to verify with',
    }.freeze

    # The signature or the token is not accepted. reason is a Symbol, a key of
    # MESSAGES or, for a signed request, of HTTPMessage::MESSAGES, and the
    # message is the reason in words.
    class Error < StandardError
      attr_reader :reason

      def initialize(reason, messages = MESSAGES)
        @reason = reason
        super(messages[reason] || reason.to_s)
      end
    end

    # The token or the signature is refused.
    class Invalid < Error; end

    # What is known here cannot judge it: no key has the key id, or a signed
    # request is of an agent or covers a component that is not known.
    class Unverified < Error; end

    # RemoteKeys has no keys. Keys has them in memory and never raises it.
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

      # What HTTPMessage and WebBotAuth ask a set of keys: verifies the
      # signature of a request, which need not name its algorithm nor its key.
      # Returns the index in algorithms of the one that it has, and the id of
      # the key, nil for a key without one. With now, a time, the id of a key is
      # its thumbprint (RFC 7638), and the key has to be inside of its nbf and
      # exp.
      #
      # It is no part of the documented API.
      def __verify_message(algorithms, signature, data, keyid, now = nil, leeway = 0)
        result = __verify_one_of(algorithms, signature, data, keyid, now, leeway)
        return result if result.is_a?(Array)

        raise (result == :unknown_key ? Unverified : Invalid).new(result, HTTPMessage::MESSAGES)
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
        __add(type, a, b, alg, kid, jwk['nbf'], jwk['exp'])
      end
    end

    # The JWK Set of an issuer, which a location of the server fetches from its
    # URL. verify is that of Keys.
    #
    # Three entries of a shared dictionary, named after the location, hold what
    # the workers share: the text of the set, the time at which its fetch began,
    # which is also its version, and an entry that lets one request of all
    # workers fetch it (#refresh). Each worker has the keys that it read from
    # the text, and reads the text again only when the time has changed.
    class RemoteKeys
      # The seconds after which another request may fetch the set although the
      # fetch before has not ended. The code of a request does not go on after a
      # fetch when its client canceled it over HTTP/2 or closed the connection
      # (with HTTP/1.1, only without proxy_ignore_client_abort), or when the
      # response was larger than subrequest_output_buffer_size. The next request
      # gets the response of a fetch that was canceled over HTTP/2 from the cache
      # of the location, which has to keep it for longer than this. Over HTTP/3,
      # a closed connection ends the fetch as well, and the next request sends
      # another.
      FETCH_LIMIT = 5

      # The value of the entry of the fetch after it has ended, so far below 0
      # that adding 1 for each request until the entry expires gives no 1.
      ENDED = -1_000_000_000

      # A call with options carries no header and no body of the client.
      REQUEST = { :headers => {}.freeze }.freeze

      # The first and the longest pause, in milliseconds, of a request that
      # waits for another one.
      PAUSE = 10
      LONGEST_PAUSE = 160

      # location: the location of the server whose response is the set. dict:
      # the name of an mruby_shared_dict. max_age, retry_after and stale are
      # seconds, wait milliseconds, max_waiting a number of requests.
      def initialize(location, dict, max_age: 600, retry_after: 30, stale: 86400, wait: 2000, max_waiting: 64)
        unless Nginx.const_defined?(:SharedDict)
          raise RuntimeError, 'Nginx::Signature::RemoteKeys is not available in the stream module'
        end
        raise ArgumentError, 'the location must be a String that starts with /' unless location.is_a?(String) && location.start_with?('/')

        @max_age = integer(max_age, 1, 'max_age:')
        @retry_after = integer(retry_after, 1, 'retry_after:')
        @stale = integer(stale, 0, 'stale:')
        @wait = integer(wait, 0, 'wait:')
        @max_waiting = integer(max_waiting, 0, 'max_waiting:')
        @location = location.dup.freeze
        @dict = Nginx::SharedDict[dict]
        @text_entry = "signature #{location} text".freeze
        @time_entry = "signature #{location} time".freeze
        @fetch_entry = "signature #{location} fetch".freeze
      end

      # As Keys#verify, with the set of now. Fetches the set, or waits for the
      # request that does, when there is none or no key of it has kid, and
      # fetches it when it is older than max_age. Raises Unavailable when there
      # is no set.
      def verify(algorithm, signature, data, kid = nil)
        with_keys { |keys| keys.verify(algorithm, signature, data, kid) }
      end

      # As Keys#__verify_message, with the set of now. With a time, no key has
      # the keyid also when the time is outside of the nbf and exp of the one
      # that does: the issuer may have a new set with other times.
      def __verify_message(algorithms, signature, data, keyid, now = nil, leeway = 0)
        with_keys { |keys| keys.__verify_message(algorithms, signature, data, keyid, now, leeway) }
      end

      private

      # What the block returns for the keys. It is called once more, after a
      # fetch, when it raises Unverified. The wait for a fetch is outside of the
      # block.
      def with_keys
        state = current
        state = refresh(state ? 0 : @wait) unless state == :fresh
        raise Unavailable.new(:no_keys) if state.nil?

        begin
          return yield(@keys)
        rescue Unverified
          # No key has the id. The issuer may have added one.
        end
        raise Unavailable.new(:no_keys) if refresh(@wait).nil?

        yield(@keys)
      end

      def integer(value, least, argument)
        return value if value.is_a?(Integer) && value >= least

        raise ArgumentError, "#{argument} must be an Integer of #{least} or more"
      end

      # What the set is, after this worker has read it if another request
      # fetched it: :fresh, :old after max_age (or when the clock was set
      # back), or nil when there is none that may be used.
      def current
        time = @dict.get(@time_entry)
        read(time) unless time == @time
        return nil if @keys.nil?

        age = Time.now.to_f - @time
        return :fresh if age >= 0 && age < @max_age

        :old if age < @max_age + @stale
      end

      # Reads the set whose fetch began at time, or drops the keys when it is no
      # longer there.
      def read(time)
        text = time && @dict.get(@text_entry)
        if text.nil?
          @keys = @text = @time = nil
          return
        end
        @keys = Keys.new(text) unless text == @text
        @text = text
        @time = time
      end

      # Fetches the set, unless a fetch ended less than retry_after ago or
      # another request fetches it now; waits for that one up to wait
      # milliseconds, unless max_waiting requests do so or have done so already.
      # Returns #current.
      #
      # A call that may wait adds 1 to the entry of the fetch, once, and so does
      # one that finds no entry. The one that makes it, and so gets 1, fetches.
      # More than 1 means that the fetch has not ended, and is the number of the
      # requests that wait for it and 1. Less than 1 means that it has ended,
      # because #fetch then sets it to ENDED for retry_after. The entry expires by
      # itself after a fetch that never ends.
      def refresh(wait)
        return current if wait == 0 && @dict.get(@fetch_entry)

        turn = @dict.incr(@fetch_entry, 1, FETCH_LIMIT)
        if turn == 1
          fetch
        elsif turn > 1 && turn <= @max_waiting + 1
          wait_for_fetch(wait)
        end
        current
      rescue Nginx::SharedDict::FullError => e
        failed(e.message)
        current
      end

      # Waits until the fetch of another request has ended or its entry has
      # expired, up to wait milliseconds. It only reads the entry and never
      # fetches: a request goes on waiting after its client has canceled it, and
      # a fetch that it started then would not end either.
      def wait_for_fetch(wait)
        pause = PAUSE
        while wait > 0
          pause = wait if pause > wait
          return unless sleep_for(pause)

          turn = @dict.get(@fetch_entry)
          return if turn.nil? || turn < 1

          wait -= pause
          pause *= 2 if pause < LONGEST_PAUSE
        end
      end

      # Waits, and returns false where the handler cannot: in a filter or a
      # log handler, for example, or in a block that a method in C calls.
      def sleep_for(msec)
        Nginx::Async.sleep(msec)
        true
      rescue RuntimeError, FiberError
        false
      end

      def fetch
        before = @dict.get(@time_entry)
        began = Time.now.to_f
        begin
          res = Nginx::Async::HTTP.sub_request(@location, nil, REQUEST)
        rescue FiberError => e
          # The subrequest was sent, so it counts as a fetch.
          reason = e.message
        rescue RuntimeError => e
          # Nothing was sent: this handler cannot wait for a subrequest. The
          # next request may fetch.
          @dict.delete(@fetch_entry)
          failed(e.message) if current.nil?
          return
        end
        if replaced?(before, began)
          # The entry of the fetch is the one of the later fetch, and stays.
          Nginx.log Nginx::LOG_WARN, "Nginx::Signature::RemoteKeys: the response from #{@location} came after the one of a later fetch and is not used"
          return
        end
        reason ||= unusable(res) || keep(res.body, began)
        failed(reason) if reason
        @dict.set(@fetch_entry, ENDED, @retry_after)
      end

      # Why the body of a response is no set, or nil. The response of another
      # location, to which nginx went for an X-Accel-Redirect, a try_files or a
      # rewrite, is not one of the issuer.
      def unusable(res)
        if res.__moved?
          "the response came from another location. #{@location} needs proxy_ignore_headers X-Accel-Redirect, " \
            'and no try_files or rewrite to another location'
        elsif res.status != 200
          "the status is #{res.status}"
        end
      end

      # Whether the set is no longer the one of before, but one whose fetch
      # began later than began. A fetch can take longer than FETCH_LIMIT, and its
      # response must not take the place of a newer one.
      def replaced?(before, began)
        time = @dict.get(@time_entry)
        !time.nil? && time != before && time > began
      end

      # Puts the text of a response, whose fetch began at time, into the
      # dictionary for every worker. Returns nil, or why the set of before stays.
      def keep(text, time)
        keys = text == @text ? @keys : Keys.new(text)
        # The text first: a worker that sees the new time finds the new text.
        # The entries expire when no request may use them any more.
        @dict.set(@text_entry, text, @max_age + @stale)
        @dict.set(@time_entry, time, @max_age + @stale)
        @keys = keys
        @text = text
        @time = time
        nil
      rescue ArgumentError, Nginx::SharedDict::FullError => e
        e.message
      end

      def failed(reason)
        Nginx.log Nginx::LOG_ERR, "Nginx::Signature::RemoteKeys: no new keys from #{@location}: #{reason}"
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

      # keys: a Keys or a RemoteKeys. algorithms, issuer and audience have no
      # default, so that a check that is left out is visible in the
      # configuration (:any).
      def initialize(keys, algorithms:, issuer:, audience:, type: nil, leeway: 60, max_size: 8192)
        unless keys.is_a?(Keys) || keys.is_a?(RemoteKeys)
          raise TypeError, 'the keys must be an Nginx::Signature::Keys or RemoteKeys'
        end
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

      # The claims of the token, a Hash. Raises an Error unless the signature
      # is good and every rule holds; nil gives :missing.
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
