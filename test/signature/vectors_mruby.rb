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

ALL = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 Ed25519 EdDSA]

def hex(text)
  [text].pack('H*')
end

def carry_out(c)
  if c['jws']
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
