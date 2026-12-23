# Nginx::Signature::HTTPMessage and Nginx::Signature::WebBotAuth: verify the
# signature of the request that a handler has (RFC 9421, HTTP Message
# Signatures). docs/class_and_method/README.md, "Nginx::Signature module".
#
# The values that a signature covers are those that nginx received.
# Nginx::Request#__received, __received_field and __received_body
# (src/http/ngx_http_mruby_request.c) give them, src/message.c reads the fields
# of the signature, and Keys has the keys and the public-key operation.
class Nginx
  module Signature
    # A good signature of a request. components has the names of what it covers;
    # everything else of the request is not signed. keyid is the id of the key
    # that verified it, also when the signature does not name one, and nil when
    # the key has none. agent is the URL of the agent for WebBotAuth, and nil
    # otherwise.
    class Verified
      attr_reader :label, :keyid, :algorithm, :created, :expires, :nonce, :tag, :components, :agent

      def initialize(label, keyid, algorithm, created, expires, nonce, tag, components, agent)
        @label = label
        @keyid = keyid
        @algorithm = algorithm
        @created = created
        @expires = expires
        @nonce = nonce
        @tag = tag
        @components = components
        @agent = agent
      end
    end

    # The rules for a signed request.
    class HTTPMessage
      MESSAGES = {
        :missing => 'there is no signature with the tag',
        :malformed => 'a field of the signature cannot be read, or a parameter that is needed is missing or not of its type',
        :too_large => 'a field of the signature or the body is larger than what is read',
        :algorithm => 'the algorithm of the signature is not one of the accepted ones, or more than one fits the key',
        :key => 'the key is not for the algorithm, more than one key fits, or anyone has its private part',
        :unknown_key => 'no key has the key id',
        :signature => 'the signature does not verify',
        :expired => 'the signature has expired',
        :not_yet_valid => 'the signature is not valid yet',
        :coverage => 'the signature does not cover what it must, or it covers what the request does not have',
        :authority => 'the request is for another authority',
        :digest => 'the body is not that of Content-Digest',
        :unknown_agent => 'the agent is not one of the known ones',
        :unsupported => 'the signature covers a component that is not supported',
        :no_keys => 'there are no keys to verify with',
      }.freeze

      # The names of the registry of RFC 9421, and those of RFC 7518 and RFC
      # 9864 for the same algorithms.
      ALGORITHMS = {
        'ed25519' => 'Ed25519',
        'ecdsa-p256-sha256' => 'ES256',
        'ecdsa-p384-sha384' => 'ES384',
        'rsa-pss-sha512' => 'PS512',
        'rsa-v1_5-sha256' => 'RS256',
      }.freeze

      # The components that are not a field, and those that @target-uri has in
      # it.
      DERIVED = %w[@method @target-uri @authority @scheme @request-target @path @query].freeze
      IN_TARGET_URI = %w[@scheme @authority @path @query].freeze

      DEFAULT_PORTS = { 'https' => ':443', 'http' => ':80' }.freeze

      # The most signatures of a request that are verified.
      MAX_CANDIDATES = 2

      # keys: a Keys or a RemoteKeys. The arguments without a default are what a check that is
      # left out has to be visible for in the configuration.
      def initialize(keys, algorithms:, authority:, components:, tag:, max_age:, leeway: 10, scheme: nil)
        @keys = message_keys(keys, 'the keys')
        rules(algorithms, authority, components, tag, max_age, leeway, scheme)
      end

      # The Verified of the request, an Nginx::Request. Raises Invalid,
      # Unverified or Unavailable unless a signature with the tag is good and
      # every rule holds.
      def verify(request)
        raise TypeError, 'the request must be an Nginx::Request' unless request.is_a?(Nginx::Request)

        text = request.__received_field('signature-input')
        refuse :missing if text.nil?
        inputs = __inputs(text, @tag, MAX_CANDIDATES)
        refuse inputs if inputs.is_a?(Symbol)
        refuse :missing if inputs.empty?
        # Raises when the location does not read the body, before a signature
        # decides whether that shows.
        refuse :too_large if @digest && !request.__received_body(false)

        # The first good signature counts, so that a bad one that somebody adds
        # does not refuse the request. Without a good one, a wrong one counts
        # more than one that could not be judged: a client could otherwise hide
        # it, and the verification that it cost, behind the other. No block here:
        # RemoteKeys may wait for its keys, and another request of this worker
        # verifies meanwhile.
        fields = {}
        first = nil
        i = 0
        while i < inputs.size
          begin
            return check(request, inputs[i], fields)
          rescue Error => e
            first = e if first.nil? || (e.is_a?(Invalid) && !first.is_a?(Invalid))
          end
          i += 1
        end
        raise first
      end

      private

      def refuse(reason)
        raise Invalid.new(reason, MESSAGES)
      end

      def unverified(reason)
        raise Unverified.new(reason, MESSAGES)
      end

      # The time that created and expires are compared with.
      def now
        Time.now.to_f
      end

      # An object that keys are asked of.
      def message_keys(keys, what)
        return keys if keys.respond_to?(:__verify_message)

        raise TypeError, "#{what} must be an Nginx::Signature::Keys or RemoteKeys"
      end

      # The arguments that are the same for both classes, checked when nginx
      # starts.
      def rules(algorithms, authority, components, tag, max_age, leeway, scheme)
        # the mrb_state of stream {} has the class without what verify asks it
        unless Nginx::Request.method_defined?(:__received)
          raise RuntimeError, 'Nginx::Signature verifies a signed request in http {} only'
        end
        raise ArgumentError, 'tag: must be a String' unless tag.is_a?(String) && !tag.empty?
        raise ArgumentError, 'max_age: must be an Integer above 0, in seconds' unless max_age.is_a?(Integer) && max_age > 0
        raise ArgumentError, 'leeway: must be an Integer of 0 or more, in seconds' unless leeway.is_a?(Integer) && leeway >= 0
        raise ArgumentError, 'scheme: must be "https" or "http"' unless scheme.nil? || DEFAULT_PORTS.key?(scheme)

        @algorithms = accepted_algorithms(algorithms)
        @authorities = accepted_authorities(authority)
        @components = needed_components(components)
        @digest = @components.include?('content-digest')
        @tag = tag.dup.freeze
        @max_age = max_age
        @leeway = leeway
        @scheme = scheme && scheme.dup.freeze
      end

      # The accepted algorithms: the names of RFC 9421, and what Keys calls
      # them, at the same places.
      def accepted_algorithms(names)
        unless names.is_a?(Array) && !names.empty? && names.all? { |name| name.is_a?(String) }
          raise ArgumentError, 'algorithms: must be an Array of the names that are accepted'
        end

        names = names.uniq.map { |name| name.dup.freeze }.freeze
        names.each do |name|
          unless ALGORITHMS.key?(name)
            raise ArgumentError, "algorithms: #{name} is not an algorithm that Nginx::Signature verifies in a request"
          end
          unless __algorithm(ALGORITHMS[name])
            raise NotImplementedError, "algorithms: #{name} is not available in this OpenSSL"
          end
        end
        @key_algorithms = names.map { |name| ALGORITHMS[name] }.freeze
        names
      end

      # The names of this server for each scheme, without the default port as
      # @authority has them, or nil for :any.
      def accepted_authorities(value)
        return nil if value == :any

        list = value.is_a?(Array) ? value : [value]
        unless !list.empty? && list.all? { |name| authority?(name) }
          raise ArgumentError, 'authority: must be a host name with its port if it has one, an Array of them or :any'
        end

        DEFAULT_PORTS.map do |scheme, port|
          [scheme, list.map { |name| name.downcase.delete_suffix(port).freeze }.freeze]
        end.to_h.freeze
      end

      # A URL or a path is a mistake that would refuse every request.
      def authority?(name)
        name.is_a?(String) && !name.empty? && !name.end_with?(':') &&
          ['/', '@', '?', '#', ' ', ','].none? { |c| name.include?(c) }
      end

      def needed_components(names)
        raise ArgumentError, 'components: must be an Array of names' unless names.is_a?(Array)

        names.map do |name|
          unless name.is_a?(String) && (DERIVED.include?(name) || __field_name?(name))
            raise ArgumentError, "components: #{name.inspect} is no field name in lower case and none of #{DERIVED.join(', ')}"
          end

          name.dup.freeze
        end.freeze
      end

      # Verifies one signature. fields keeps the dictionaries that were read, so
      # that the two signatures of a request read each once.
      def check(request, input, fields)
        label, problem, components, line, created, expires, nonce, alg, keyid = input
        refuse problem if problem
        signature = dictionary(request, 'signature', fields)[label]
        signature &&= __bytes(signature)
        refuse :malformed if signature.nil? || created.nil? || !complete?(expires, keyid)
        check_times(created, expires)
        check_coverage(components)
        base = __base(values(request, components, fields), line) || refuse(:malformed)
        check_authority(request)
        # Before the algorithm: an agent that is not known is Unverified,
        # whatever else its signature says.
        keys, agent = signer(request, label, keyid, components, fields)
        refuse :algorithm unless alg.nil? || @algorithms.include?(alg)
        algorithm, key_id = verify_signature(keys, alg, signature, base, keyid)
        check_digest(request, fields) if @digest
        Verified.new(label, key_id, algorithm, created, expires, nonce, @tag,
                     # name, or name;key="..." without the quotes of the name
                     components.map { |identifier, name, key| key ? name + identifier[(name.size + 2)..-1] : name }, agent)
      end

      # Whether the signature has the parameters that are needed besides
      # created.
      def complete?(_expires, _keyid)
        true
      end

      # Whose keys verify the signature, and the agent that it names.
      def signer(_request, _label, _keyid, _components, _fields)
        [@keys, nil]
      end

      # Returns the algorithm and the id of the key.
      def verify_signature(keys, alg, signature, base, keyid)
        names = alg ? [ALGORITHMS[alg]] : @key_algorithms
        found, id = keys.__verify_message(names, signature, base, keyid)
        [alg || @algorithms[found], id]
      end

      # The members of a dictionary, an empty Hash when the request does not
      # have the field.
      def dictionary(request, name, fields)
        fields[name] ||= begin
          text = request.__received_field(name)
          members = text ? __dictionary(text) : {}
          refuse members if members.is_a?(Symbol)
          members
        end
      end

      def check_times(created, expires)
        now = self.now
        refuse :not_yet_valid if created > now + @leeway
        refuse :expired if now >= created + @max_age + @leeway
        refuse :expired if expires && now >= expires + @leeway
      end

      # Whether the signature covers what it has to. A member of a dictionary
      # ("name";key="a") is not the field.
      def check_coverage(components)
        names = []
        components.each { |_, name, key| names << name if key.nil? }
        target = names.include?('@target-uri')
        @components.each do |name|
          refuse :coverage unless names.include?(name) || (target && IN_TARGET_URI.include?(name))
        end
        refuse :coverage unless @authorities.nil? || target || names.include?('@authority')
      end

      # The identifier and the value of each component, one after the other.
      def values(request, components, fields)
        parts = []
        components.each do |identifier, name, key|
          refuse key if key == :coverage
          unverified key if key == :unsupported
          value = if key
                    dictionary(request, name, fields)[key]
                  elsif name.start_with?('@')
                    request.__received(name, @scheme)
                  else
                    request.__received_field(name)
                  end
          unverified :unsupported if value == false
          refuse :coverage if value.nil?
          parts << identifier << value
        end
        parts
      end

      def check_authority(request)
        return if @authorities.nil?

        names = @authorities[request.__received('@scheme', @scheme)]
        refuse :authority unless names.include?(request.__received('@authority', @scheme))
      end

      # RFC 9421 signs Content-Digest and not the body, so the body has to be
      # compared with it (RFC 9530). Every digest of an algorithm that is known
      # here has to be right.
      def check_digest(request, fields)
        members = dictionary(request, 'content-digest', fields)
        body = request.__received_body(true)
        known = false
        members.each do |name, value|
          digest = __bytes(value)
          result = __digest?(name, digest || '', body)
          next if result.nil?

          refuse :digest unless digest && result
          known = true
        end
        refuse :digest unless known
      end
    end

    # The rules for a request that an agent signs as the draft of Web Bot Auth
    # says (draft-ietf-webbotauth-httpsig-protocol-01).
    class WebBotAuth < HTTPMessage
      TAG = 'web-bot-auth'.freeze

      # agents: a Hash from the URL in Signature-Agent to the Keys or the
      # RemoteKeys of that agent.
      def initialize(agents, authority:, algorithms: ['ed25519'], components: ['@authority'], max_age: 86400, leeway: 10, scheme: nil)
        unless agents.is_a?(Hash) && !agents.empty?
          raise ArgumentError, 'the agents must be a Hash from the URL of an agent to its keys'
        end

        @agents = {}
        agents.each do |url, keys|
          unless url.is_a?(String) && url.start_with?('https://')
            raise ArgumentError, 'the URL of an agent must be a String that starts with https://'
          end

          @agents[url.dup.freeze] = message_keys(keys, "the keys of #{url}")
        end
        @agents.freeze
        rules(algorithms, authority, components, TAG, max_age, leeway, scheme)
      end

      private

      def complete?(expires, keyid)
        !expires.nil? && !keyid.nil?
      end

      # The key is looked up among those of the agent that the signature covers
      # and nowhere else: otherwise an agent could sign in the name of another
      # one.
      def signer(request, label, keyid, components, fields)
        agent = agent(request, label, components, fields)
        keys = @agents[agent]
        unverified :unknown_agent if keys.nil?
        refuse :key if __test_key?(keyid)
        [keys, agent]
      end

      # The URL of the member of Signature-Agent with the label of the
      # signature, or of the older form of the field, which is one String. The
      # draft says to ignore a member with parameters.
      def agent(request, label, components, fields)
        covered = components.select { |_, name, _| name == 'signature-agent' }
        text = if covered.any? { |_, _, key| key == label }
                 dictionary(request, 'signature-agent', fields)[label]
               elsif covered.any? { |_, _, key| key.nil? }
                 request.__received_field('signature-agent')
               end
        (text && __string(text)) || refuse(:coverage)
      end

      def verify_signature(keys, alg, signature, base, keyid)
        names = alg ? [ALGORITHMS[alg]] : @key_algorithms
        found, id = keys.__verify_message(names, signature, base, keyid, now, @leeway)
        [alg || @algorithms[found], id]
      end
    end
  end
end
