# The mruby side of test/signature/vectors.rb: carries out each line of the
# file ARGV[0], a JSON object, with Nginx::Signature, and prints one line of
# JSON for it: the reason of the refusal (a String), or an object.

# The steps of JWT#verify up to the signature, for a payload that is not a
# JSON object, as in most of the vectors. A case with a time has claims.
class VectorJWT < Nginx::Signature::JWT
  attr_writer :clock

  private

  def now
    @clock
  end

  def read_claims(text)
    @clock ? super : { 'payload' => text }
  end

  def check_times(claims)
    super if @clock
  end
end

# What Nginx::Signature::HTTPMessage asks the request, from the vectors instead
# of nginx.
class Nginx
  class Request
    def vector=(message)
      @vector = message
    end

    def __received(name, _scheme)
      target = @vector['target']
      path, query = target.split('?', 2)
      case name
      when '@method' then 'POST'
      when '@authority' then @vector['headers']['host']
      when '@path' then path
      when '@query' then "?#{query}"
      when '@request-target' then target
      when '@scheme' then 'https'
      when '@target-uri' then "https://#{@vector['headers']['host']}#{target}"
      else false
      end
    end

    def __received_field(name)
      @vector['headers'][name]
    end

    def __received_body(read)
      read ? @vector['body'] : true
    end
  end
end

# The signatures of RFC 9421 have no tag, so any signature is one here.
class VectorMessage < Nginx::Signature::HTTPMessage
  attr_writer :clock

  def digest(request)
    check_digest(request, {})
    { 'digest' => true }
  end

  private

  def now
    @clock
  end

  def __inputs(text, _tag, max)
    super(text, nil, max)
  end
end

# The keys of the draft are those that RFC 9421 publishes.
class VectorAgent < Nginx::Signature::WebBotAuth
  attr_writer :clock, :refuse_published

  private

  def now
    @clock
  end

  def __test_key?(keyid)
    raise 'the key of a vector is not known as published' unless super

    @refuse_published
  end
end

def request(message)
  Nginx::Request.new.tap { |r| r.vector = message }
end

# B.2.1 covers nothing, not even the authority.
def message_rules(keys, components = [])
  VectorMessage.new(keys, algorithms: %w[ed25519 rsa-pss-sha512], authority: components.empty? ? :any : 'example.com', components: components,
                          tag: 'none', max_age: 3600)
end

def verify_message(c)
  keys = Nginx::Signature::Keys.new(c['keys'])
  rules = if c['agent']
            VectorAgent.new({ c['agent'] => keys }, authority: 'example.com', algorithms: %w[ed25519 rsa-pss-sha512])
          else
            message_rules(keys, c['components'] || [])
          end
  rules.refuse_published = c['refuse_published'] if c['agent']
  rules.clock = c['now']
  verified = rules.verify(request(c['request']))
  { 'algorithm' => verified.algorithm, 'agent' => verified.agent }
end

ALL = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 Ed25519 EdDSA]

def hex(text)
  [text].pack('H*')
end

def carry_out(c)
  if c['request']
    verify_message(c)
  elsif c['digest']
    message_rules(Nginx::Signature::Keys.allocate).digest(request(c['digest']))
  elsif c['thumbprint']
    # the time makes the id a thumbprint
    names = [Nginx::Signature::HTTPMessage::ALGORITHMS[c['algorithm']]]
    Nginx::Signature::Keys.new(c['keys']).__verify_message(names, 'signature', 'data', c['thumbprint'], 0)
  elsif c['jws']
    begin
      keys = Nginx::Signature::Keys.new(c['keys'])
    rescue ArgumentError
      return 'no key'
    end
    tokens = VectorJWT.new(keys, algorithms: ALL, issuer: c['now'] ? 'joe' : :any, audience: :any)
    tokens.clock = c['now']
    claims = tokens.verify(c['jws'])
    c['now'] ? { 'claims' => claims } : claims
  else
    # the key in each of its forms, which give the same result
    results = c['keys'].map do |text|
      begin
        keys = Nginx::Signature::Keys.new(text)
      rescue ArgumentError
        next 'no key'
      end
      begin
        { 'verified' => keys.verify(c['algorithm'], hex(c['signature']), hex(c['data'])) }
      rescue Nginx::Signature::Error => e
        e.reason.to_s
      end
    end
    raise "#{c['name']}: #{results.inspect}" unless results.uniq.size == 1

    results[0]
  end
rescue Nginx::Signature::Error => e
  e.reason.to_s
end

File.open(ARGV[0]) do |f|
  while (line = f.gets)
    puts JSON.generate([carry_out(JSON.parse(line))])[1..-2]
  end
end
