# Nginx::Signature::Keys and Nginx::Signature::JWT (mrbgems/signature,
# docs/proposals/archive/signature-verification.md). Config:
# test/conf/conf.d/112-signature.conf (port 18287), and
# test/conf/workers/signature.conf for keys that mruby_init reads, workers, a
# reload and a stream session. The sample of the guide
# docs/guides/verify-tokens.md: test/conf/conf.d/113-guide-verify-tokens.conf
# (port 18284).
#
# The openssl command makes every key and token at run time
# (test/t/cases/_signature_tokens.rb).

require suite_path('test/t/cases/_signature_tokens.rb')

t = SimpleTest.new "ngx_mruby test: Nginx::Signature (test/conf/conf.d/112-signature.conf)"

ISSUER = 'https://auth.example.com'
AUDIENCE = 'https://api.example.com'
ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 Ed25519 EdDSA].freeze
CLOCK = 1_700_000_000

def signature_call(request)
  request = request.dup
  %w[keys token signature data].each { |name| request[name] = [request[name]].pack('m0') if request[name] }
  res = HttpRequest.new.post(base(18287) + '/call', JSON.generate(request))
  raise "/call: #{res.code}" unless res.code == 200

  JSON.parse(res['body'])
end

# The answer of JWT#verify: "ok", or the class and the reason of the error.
def verify_token(token, keys, rules = {}, now = CLOCK)
  rules = { 'algorithms' => ALGORITHMS, 'issuer' => ISSUER, 'audience' => AUDIENCE }.merge(rules)
  answer = signature_call('do' => 'jwt', 'keys' => keys, 'token' => token, 'rules' => rules, 'now' => now)
  return "ok #{answer['claims']['sub']}" if answer.key?('claims')

  [answer['error'].to_s.sub('Nginx::Signature::', ''), answer['reason'] || answer['message']].join(' ')
end

def keys_of(request)
  answer = signature_call({ 'do' => 'keys' }.merge(request))
  answer['error'] ? "#{answer['error']}: #{answer['message']}" : [answer['size'], answer['kids']]
end

def jwks(*list)
  JSON.generate('keys' => list)
end

new_key = SignatureTokens::Key.method(:new)
RSA_KEY = new_key.call(2048, 'rsa')
P256_KEY = new_key.call('P-256', 'p256')
P384_KEY = new_key.call('P-384', 'p384')
P521_KEY = new_key.call('P-521', 'p521')
ED_KEY = new_key.call('Ed25519', 'ed')
ALL_KEYS = [RSA_KEY, P256_KEY, P384_KEY, P521_KEY, ED_KEY].freeze
KEY_OF = Hash.new(RSA_KEY).merge('ES256' => P256_KEY, 'ES384' => P384_KEY, 'ES512' => P521_KEY,
                                 'Ed25519' => ED_KEY, 'EdDSA' => ED_KEY).freeze
JWKS = jwks(*ALL_KEYS.map(&:jwk)).freeze
CLAIMS = { 'iss' => ISSUER, 'aud' => AUDIENCE, 'sub' => 'user-1', 'exp' => CLOCK + 300 }.freeze

def claims(members = {})
  CLAIMS.merge(members)
end

# Acceptance test 5
t.assert('signature: algorithms', 'a token of each algorithm is accepted, and refused with one bit changed') do
  ALGORITHMS.each do |alg|
    # "pad" is a member of no meaning, whose bytes can change without a change
    # of the JSON around it
    token = KEY_OF[alg].token(alg, claims('pad' => 'aaaa'), 'pad' => 'aaaa')
    answer = signature_call('do' => 'jwt', 'keys' => JWKS, 'token' => token, 'now' => CLOCK,
                            'rules' => { 'algorithms' => [alg], 'issuer' => ISSUER, 'audience' => AUDIENCE })
    t.assert_equal({ 'claims' => claims('pad' => 'aaaa') }, answer, alg)
    header, payload, = token.split('.').map { |part| SignatureTokens.unb64(part) }
    changed = [SignatureTokens.flip(token, 0, header.index('aaaa')), SignatureTokens.flip(token, 1, payload.index('aaaa')),
               SignatureTokens.flip(token, 2, 0), SignatureTokens.flip(token, 2, -1), SignatureTokens.flip(token, 2, 31)]
    t.assert_equal ['Invalid signature'] * 5, changed.map { |c| verify_token(c, JWKS) }, alg
  end
end

t.assert('signature: algorithms', 'a signature of another length, algorithm or key is refused') do
  token = P256_KEY.token('ES256', claims)
  head, sig = token.rpartition('.').values_at(0, 2)
  sig = SignatureTokens.unb64(sig)
  # the DER form, a byte less, a byte more, r = s = 0, and none
  der = "\x30\x44\x02\x20#{sig[0, 32]}\x02\x20#{sig[32, 32]}"
  [der, sig[0, 63], sig + "\0", "\0" * 64, ''].each do |other|
    t.assert_equal 'Invalid signature', verify_token("#{head}.#{SignatureTokens.b64(other)}", JWKS)
  end
  # an RSA-PSS signature for an algorithm with the same hash, and the reverse
  t.assert_equal 'Invalid signature', verify_token(SignatureTokens.compact({ 'alg' => 'RS256', 'kid' => 'rsa' }, claims) { |i| RSA_KEY.sign('PS256', i) }, JWKS)
  t.assert_equal 'Invalid signature', verify_token(SignatureTokens.compact({ 'alg' => 'PS256', 'kid' => 'rsa' }, claims) { |i| RSA_KEY.sign('RS256', i) }, JWKS)
  # a salt that is not as long as the hash
  salted = SignatureTokens.compact({ 'alg' => 'PS256', 'kid' => 'rsa' }, claims) do |input|
    file = File.join(SignatureTokens.dir, 'salted')
    File.binwrite(file, input)
    SignatureTokens.openssl('dgst', '-sha256', '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:20', '-sign', RSA_KEY.path, file)
  end
  t.assert_equal 'Invalid signature', verify_token(salted, JWKS)
  other = SignatureTokens::Key.new('P-256')
  t.assert_equal 'Invalid signature', verify_token(other.token('ES256', claims, 'kid' => 'p256'), JWKS)
end

# Acceptance test 6: the rows of section 4.3 of the proposal
t.assert('signature: pitfalls', 'alg: none, another case of it, HMAC with the public key, and an algorithm that is not listed') do
  %w[none None NONE].each do |none|
    # the unsecured form has an empty third part
    ['', 'x'].each do |signature|
      t.assert_equal 'Invalid algorithm', verify_token(SignatureTokens.compact({ 'alg' => none }, claims) { signature }, JWKS)
    end
  end
  hmac = SignatureTokens.compact({ 'alg' => 'HS256', 'kid' => 'rsa' }, claims) do |input|
    file = File.join(SignatureTokens.dir, 'hmac')
    File.binwrite(file, input)
    SignatureTokens.openssl('dgst', '-sha256', '-binary', '-mac', 'HMAC', '-macopt', "hexkey:#{RSA_KEY.pem.unpack1('H*')}", file)
  end
  t.assert_equal 'Invalid algorithm', verify_token(hmac, JWKS)
  t.assert_equal 'Invalid algorithm', verify_token(RSA_KEY.token('RS384', claims), JWKS, 'algorithms' => ['RS256'])
  t.assert_equal 'Invalid algorithm', verify_token(ED_KEY.token('EdDSA', claims), JWKS, 'algorithms' => ['Ed25519'])
  t.assert_equal 'Invalid algorithm', verify_token(RSA_KEY.token('RS256', claims, 'alg' => nil), JWKS)
  t.assert_equal 'Invalid algorithm', verify_token(RSA_KEY.token('RS256', claims, 'alg' => ['RS256']), JWKS)
  t.assert_equal 'Invalid algorithm', verify_token(RSA_KEY.token('RS256', claims, 'alg' => 'rs256'), JWKS)
end

t.assert('signature: pitfalls', 'the key: of another type, for another use, unknown, and more than one') do
  t.assert_equal 'Invalid key', verify_token(RSA_KEY.token('RS256', claims, 'kid' => 'p256'), JWKS)
  t.assert_equal 'Invalid key', verify_token(P256_KEY.token('ES256', claims, 'kid' => 'p384'), JWKS)
  t.assert_equal 'Unverified unknown_key', verify_token(RSA_KEY.token('RS256', claims, 'kid' => 'other'), JWKS)
  t.assert_equal 'Unverified unknown_key', verify_token(RSA_KEY.token('RS256', claims, 'kid' => ''), JWKS)
  t.assert_equal 'Invalid malformed', verify_token(RSA_KEY.token('RS256', claims, 'kid' => 1), JWKS)
  # a key for encryption is not in the set
  mixed = jwks(RSA_KEY.jwk('use' => 'enc'), P256_KEY.jwk('use' => 'sig', 'key_ops' => ['verify']))
  t.assert_equal 'Unverified unknown_key', verify_token(RSA_KEY.token('RS256', claims), mixed)
  t.assert_equal 'ok user-1', verify_token(P256_KEY.token('ES256', claims), mixed)
  # the key names another algorithm
  named = jwks(RSA_KEY.jwk('alg' => 'PS256'))
  t.assert_equal 'Invalid key', verify_token(RSA_KEY.token('RS256', claims), named)
  t.assert_equal 'ok user-1', verify_token(RSA_KEY.token('PS256', claims), named)
  # Ed25519 and EdDSA are one algorithm
  t.assert_equal 'ok user-1', verify_token(ED_KEY.token('Ed25519', claims), jwks(ED_KEY.jwk('alg' => 'EdDSA')))
  # without a kid, one key of the set must fit the algorithm
  t.assert_equal 'ok user-1', verify_token(P256_KEY.token('ES256', claims, 'kid' => nil), JWKS)
  other = SignatureTokens::Key.new('P-256', 'other')
  t.assert_equal 'Invalid key', verify_token(P256_KEY.token('ES256', claims, 'kid' => nil), jwks(P256_KEY.jwk, other.jwk))
  # two keys with one kid: one of them fits, both fit
  t.assert_equal 'ok user-1', verify_token(P256_KEY.token('ES256', claims), jwks(P256_KEY.jwk, RSA_KEY.jwk('kid' => 'p256')))
  t.assert_equal 'Invalid key', verify_token(P256_KEY.token('ES256', claims), jwks(P256_KEY.jwk, other.jwk('kid' => 'p256')))
end

t.assert('signature: pitfalls', 'crit, a key in the header, and the type') do
  t.assert_equal 'Invalid critical', verify_token(RSA_KEY.token('RS256', claims, 'crit' => ['b64'], 'b64' => false), JWKS)
  t.assert_equal 'Invalid critical', verify_token(RSA_KEY.token('RS256', claims, 'crit' => []), JWKS)
  # the key that the token brings is not used
  other = SignatureTokens::Key.new('P-256')
  t.assert_equal 'Invalid signature', verify_token(other.token('ES256', claims, 'kid' => 'p256', 'jwk' => other.jwk), JWKS)
  { 'at+jwt' => 'ok user-1', 'AT+JWT' => 'ok user-1', 'application/at+jwt' => 'ok user-1', 'JWT' => 'Invalid type',
    nil => 'Invalid type', 1 => 'Invalid type' }.each do |typ, expected|
    token = P256_KEY.token('ES256', claims, 'typ' => typ)
    t.assert_equal expected, verify_token(token, JWKS, 'type' => 'at+jwt'), typ.inspect
    t.assert_equal expected, verify_token(token, JWKS, 'type' => 'application/AT+jwt'), typ.inspect
    t.assert_equal 'ok user-1', verify_token(token, JWKS), typ.inspect
  end
end

t.assert('signature: pitfalls', 'the forms that are not the compact form') do
  token = P256_KEY.token('ES256', claims)
  head, payload, sig = token.split('.')
  t.assert_equal 'Invalid encrypted', verify_token("#{token}.#{payload}.#{sig}", JWKS)
  t.assert_equal 'Invalid encrypted', verify_token("#{head}..#{payload}.#{payload}.#{sig}", JWKS)
  json = JSON.generate('protected' => head, 'payload' => payload, 'signature' => sig)
  refused = [json, '', '.', '..', '...', 'a.b.c', "#{head}.#{payload}", ".#{payload}.#{sig}",
             "#{head}..#{sig}", "#{token}.#{sig}", "#{token}.", "#{token}....", "\0", "#{token}\0",
             "#{token}=", "#{head}=.#{payload}.#{sig}", " #{token}", "#{token} ", "#{token}\n", "#{head}.#{payload}.#{sig[0, 10]} #{sig[10..-1]}",
             "#{head}.#{payload}.#{sig}AAA", "#{head}.#{payload}.#{sig[0..-2]}", "#{head}.#{payload}.#{sig[0..-2]}+",
             "#{head}.#{payload}.#{sig[0..-2]}/"]
  refused.each { |bad| t.assert_equal 'Invalid malformed', verify_token(bad, JWKS), bad.inspect }
end

t.assert('signature: pitfalls', 'base64url with bits after the last byte is another spelling of the same bytes') do
  alphabet = [*'A'..'Z', *'a'..'z', *'0'..'9', '-', '_'].join
  # the last character of 1 and of 2 bytes, 4 and 2 bits of which are not used
  { 'x' => 4, 'xy' => 2 }.each do |rest, bits|
    header = %({"alg":"ES256","kid":"p256","a":"#{'b' * ((0..2).find { |n| (35 + n + rest.size) % 3 == rest.size } || 0)}"})
    header = header.sub('"b', '"bb') until header.bytesize % 3 == rest.bytesize % 3
    token = SignatureTokens.compact(header, claims) { |input| P256_KEY.sign('ES256', input) }
    t.assert_equal 'ok user-1', verify_token(token, JWKS)
    head = token.split('.')[0]
    (1...(1 << bits)).each do |set|
      other = head[0..-2] + alphabet[alphabet.index(head[-1]) | set]
      t.assert_equal SignatureTokens.unb64(head), SignatureTokens.unb64(other)
      # signed as it is, so that only the spelling is wrong
      input = "#{other}.#{token.split('.')[1]}"
      t.assert_equal 'Invalid malformed', verify_token("#{input}.#{SignatureTokens.b64(P256_KEY.sign('ES256', input))}", JWKS)
    end
  end
end

t.assert('signature: pitfalls', 'JSON that two readers could read differently, in the header and in the payload') do
  body = JSON.generate(claims)[1..-2]
  head = '"alg":"ES256","kid":"p256"'
  deep = ->(n) { "\"x\":#{'[' * (n - 1)}#{']' * (n - 1)}" }
  signed = ->(header, payload) { verify_token(SignatureTokens.compact(header, payload) { |i| P256_KEY.sign('ES256', i) }, JWKS) }
  t.assert_equal 'ok user-1', signed.call("{#{head}}", "{#{body}}")
  many = (0..20).map { |i| "\"n#{i}\":0" }.join(',')
  good = [%("a":{"b":1},"c":{"b":1}), %("a":"\\ud83d\\ude00\\u00e9\\n\\/"), "\"\xc3\xa9\":\"\xf0\x9f\x98\x80\"", '"a": [ 1 , -0.5e+3, true, false, null, {}, [] ]',
          deep.call(32), many]
  good.each do |member|
    t.assert_equal 'ok user-1', signed.call("{#{head},#{member}}", "{#{body}}"), member
    t.assert_equal 'ok user-1', signed.call("{#{head}}", " {#{body},#{member}}\r\n\t"), member
  end
  bad = ['"a":1,"a":1', '"a":1,"\\u0061":2', '"x":{"a":1,"b":{"a":0},"a":2}', '"x":[{"a":1,"a":1}]', "#{many},\"n7\":1", deep.call(33),
         "\"a\":\"\xff\"", "\"a\":\"\xc0\xaf\"", "\"a\":\"\xed\xa0\x80\"", "\"a\":\"\xf4\x90\x80\x80\"", "\"a\":\"\xe2\x82\"", '"a":"\\ud800"', '"a":"\\udc00\\ud800"',
         "\"a\":\"\n\"", "\"a\":\"\0\"", '"a\\u0000":1', '"a":"\\x"', '"a":01', '"a":+1', '"a":.5', '"a":1.', '"a":1e', '"a":-', '"a":NaN', '"a":Infinity',
         '"a":tru', '"a":', '"a"', 'a:1', "'a':1", '"a":1,', '"a":[1,]', '"a":[1', '"a":"b', '"a":{"b":1', '"a":1 "b":2', '"a":1/**/']
  bad.each do |member|
    t.assert_equal 'Invalid malformed', signed.call("{#{head},#{member}}", "{#{body}}"), "header #{member.inspect}"
    t.assert_equal 'Invalid malformed', signed.call("{#{head}}", "{#{body},#{member}}"), "payload #{member.inspect}"
  end
  # a name that the gem reads, twice
  t.assert_equal 'Invalid malformed', signed.call("{#{head},\"alg\":\"ES256\"}", "{#{body}}")
  t.assert_equal 'Invalid malformed', signed.call("{#{head},\"k\\u0069d\":\"p256\"}", "{#{body}}")
  t.assert_equal 'Invalid malformed', signed.call("{#{head}}", "{#{body},\"sub\":\"admin\"}")
  # its value or its name with escapes is read as the same text
  t.assert_equal 'ok user-1', signed.call('{"\\u0061lg":"\\u0045S256","kid":"p\\u003256"}', "{#{body}}")
  # not an object, more than one text, and a byte order mark
  ['[]', '"text"', '1', 'null', '', ' ', "{#{body}}{}", "{#{body}} x", "\xef\xbb\xbf{#{body}}"].each do |text|
    t.assert_equal 'Invalid malformed', signed.call("{#{head}}", text), text
  end
end

t.assert('signature: pitfalls', 'a token of max_size bytes is read, one byte more is not') do
  size = 8192
  # the padding that makes the token exactly size bytes long
  token = nil
  (0..3).each do |more|
    pad = (size - P256_KEY.token('ES256', claims('pad' => '')).bytesize) * 3 / 4 - more
    token = P256_KEY.token('ES256', claims('pad' => 'a' * pad))
    break if token.bytesize == size
  end
  t.assert_equal size, token.bytesize
  t.assert_equal 'ok user-1', verify_token(token, JWKS)
  t.assert_equal 'Invalid too_large', verify_token(token, JWKS, 'max_size' => size - 1)
  t.assert_equal 'Invalid too_large', verify_token("#{token}x", JWKS)
  t.assert_equal 'ok user-1', verify_token(P256_KEY.token('ES256', claims('pad' => 'a' * size)), JWKS, 'max_size' => size * 2)
end

t.assert('signature: missing token', 'nil gives :missing, and something else than a String is an error of the script') do
  answer = signature_call('do' => 'jwt', 'keys' => JWKS, 'rules' => { 'algorithms' => ['ES256'], 'issuer' => ISSUER, 'audience' => AUDIENCE })
  t.assert_equal({ 'error' => 'Nginx::Signature::Invalid', 'reason' => 'missing', 'message' => 'there is no token' }, answer)
end

# Acceptance test 7
t.assert('signature: claims', 'exp, nbf and iat one second inside and outside of the leeway') do
  at = ->(members, rules = {}, now = CLOCK) { verify_token(P256_KEY.token('ES256', claims(members).compact), JWKS, rules, now) }
  t.assert_equal 'ok user-1', at.call('exp' => CLOCK - 59)
  t.assert_equal 'Invalid expired', at.call('exp' => CLOCK - 60)
  t.assert_equal 'Invalid expired', at.call('exp' => CLOCK - 61)
  t.assert_equal 'ok user-1', at.call('nbf' => CLOCK + 60)
  t.assert_equal 'Invalid not_yet_valid', at.call('nbf' => CLOCK + 61)
  t.assert_equal 'ok user-1', at.call('iat' => CLOCK + 60)
  t.assert_equal 'Invalid not_yet_valid', at.call('iat' => CLOCK + 61)
  # the leeway of the policy, and a fraction of a second
  t.assert_equal 'ok user-1', at.call({ 'exp' => CLOCK + 1 }, { 'leeway' => 0 })
  t.assert_equal 'Invalid expired', at.call({ 'exp' => CLOCK }, { 'leeway' => 0 })
  t.assert_equal 'ok user-1', at.call({ 'exp' => CLOCK + 0.5 }, { 'leeway' => 0 })
  t.assert_equal 'Invalid expired', at.call({ 'exp' => CLOCK + 0.5 }, { 'leeway' => 0 }, CLOCK + 0.75)
  # the clock of the worker
  t.assert_equal 'ok user-1', at.call({ 'exp' => Time.now.to_i + 300, 'iat' => Time.now.to_i }, {}, nil)
  t.assert_equal 'Invalid expired', at.call({}, {}, nil)
end

t.assert('signature: claims', 'exp is required, and the times are finite numbers') do
  at = ->(members) { verify_token(P256_KEY.token('ES256', claims(members).compact), JWKS) }
  t.assert_equal 'Invalid malformed', at.call('exp' => nil)
  %w[exp nbf iat].each do |name|
    text = JSON.generate(CLAIMS.reject { |k, _| k == name })[0..-2]
    ["\"#{CLOCK + 300}\"", 'null', 'true', '[]', '{}', '1e999', '-1e999'].each do |value|
      token = SignatureTokens.compact({ 'alg' => 'ES256', 'kid' => 'p256' }, "#{text},\"#{name}\":#{value}}") { |i| P256_KEY.sign('ES256', i) }
      t.assert_equal 'Invalid malformed', verify_token(token, JWKS), "#{name}: #{value}"
    end
  end
  t.assert_equal 'ok user-1', at.call('nbf' => 0, 'iat' => CLOCK - 0.5)
end

t.assert('signature: claims', 'iss and aud are compared byte for byte') do
  at = ->(members, rules = {}) { verify_token(P256_KEY.token('ES256', claims(members).compact), JWKS, rules) }
  ["#{ISSUER}/", ISSUER.upcase, '', nil, [ISSUER], { 'a' => 1 }, 1, "#{ISSUER}\0"].each do |iss|
    t.assert_equal 'Invalid issuer', at.call('iss' => iss), iss.inspect
  end
  t.assert_equal 'ok user-1', at.call({ 'iss' => 'b' }, 'issuer' => %w[a b])
  t.assert_equal 'ok user-1', at.call({ 'iss' => nil }, 'issuer' => [':any'])
  [[AUDIENCE], ['other', AUDIENCE], [1, AUDIENCE]].each { |aud| t.assert_equal 'ok user-1', at.call('aud' => aud), aud.inspect }
  ["#{AUDIENCE}/", [], ['other'], {}, { AUDIENCE => 1 }, nil, 1, [[AUDIENCE]], [nil]].each do |aud|
    t.assert_equal 'Invalid audience', at.call('aud' => aud), aud.inspect
  end
  t.assert_equal 'ok user-1', at.call({ 'aud' => 'b' }, 'audience' => %w[a b])
  t.assert_equal 'ok user-1', at.call({ 'aud' => nil }, 'audience' => [':any'])
end

# Acceptance test 8
t.assert('signature: the policy', 'nginx -t names the argument that is missing or wrong') do
  path = File.join(SignatureTokens.dir, 'nginx_t.jwks')
  File.write(path, JWKS)
  check = lambda do |arguments|
    nginx_t("http { mruby_init_code '$t = Nginx::Signature::JWT.new(Nginx::Signature::Keys.load(\"#{path}\"), #{arguments})'; }")
  end
  good = { 'algorithms' => '["ES256"]', 'issuer' => '"a"', 'audience' => '"b"' }
  join = ->(options) { options.map { |k, v| "#{k}: #{v}" }.join(', ') }
  t.assert_include check.call(join.call(good)), 'test is successful'
  t.assert_include check.call(join.call(good.merge('issuer' => ':any', 'audience' => ':any', 'type' => '"at+jwt"', 'leeway' => '0'))), 'test is successful'
  good.each_key do |name|
    out = check.call(join.call(good.reject { |k, _| k == name }))
    t.assert_include out, 'ArgumentError'
    t.assert_include out, name
    t.assert_include out, 'test failed'
  end
  { 'algorithms' => ['nil', '[]', '"ES256"', '["none"]', '["HS256"]', '["ES256", "es256"]', '[:ES256]'],
    'issuer' => ['nil', '[]', '""', '[""]', ':all', '["a", nil]'], 'audience' => ['nil', '[]', '""', '1'],
    'type' => ['""', '1'], 'leeway' => ['-1', '1.5', 'nil'], 'max_size' => ['0', '"1"'] }.each do |name, values|
    values.each do |value|
      out = check.call(join.call(good.merge(name => value)))
      t.assert_include out, "ArgumentError: #{name}:"
      t.assert_include out, 'test failed'
    end
  end
  out = check.call('algorithms: ["none"], issuer: "a", audience: "b"')
  t.assert_include out, 'algorithms: none is not an algorithm that Nginx::Signature verifies'
  out = nginx_t("http { mruby_init_code 'Nginx::Signature::JWT.new(\"keys\", #{join.call(good)})'; }")
  t.assert_include out, 'TypeError: the keys must be an Nginx::Signature::Keys'
end

t.assert('signature: the policy', 'nginx -t names a file of keys that is missing or that has no key, without its text') do
  marker = 'marker0123456789'
  file = File.join(SignatureTokens.dir, 'bad.jwks')
  { "{\"keys\":[],\"x\":\"#{marker}\"}" => 'the JWK Set has no public key that verifies a signature here',
    "#{marker}" => 'the keys are neither a JWK Set, a JWK nor one public key in PEM (BEGIN PUBLIC KEY)',
    "{#{marker}}" => 'the keys are not JSON, or an object of it has a name twice' }.each do |text, message|
    File.write(file, text)
    out = nginx_t("http { mruby_init_code 'Nginx::Signature::Keys.load(\"#{file}\")'; }")
    t.assert_include out, "ArgumentError: #{file}: #{message}"
    t.assert_include out, 'test failed'
    t.assert_not_include out, marker
  end
  out = nginx_t("http { mruby_init_code 'Nginx::Signature::Keys.load(\"#{file}.missing\")'; }")
  t.assert_include out, "#{file}.missing"
  t.assert_include out, 'test failed'
end

# Acceptance test 9
t.assert('signature: keys', 'a JWK and PEM of each type, from a String and from a file') do
  ALL_KEYS.each do |key|
    alg = KEY_OF.key(key) || 'RS256'
    t.assert_equal [1, [key.kid]], keys_of('keys' => JSON.generate(key.jwk))
    t.assert_equal [1, []], keys_of('keys' => key.pem)
    t.assert_equal [1, ['main']], keys_of('keys' => "a comment\n#{key.pem}", 'kid' => 'main')
    file = File.join(SignatureTokens.dir, 'public.pem')
    File.write(file, key.pem)
    t.assert_equal [1, ['main']], keys_of('path' => file, 'kid' => 'main')
    # a key without an id verifies a token without a kid, and no other
    t.assert_equal 'ok user-1', verify_token(key.token(alg, claims, 'kid' => nil), key.pem)
    t.assert_equal 'Unverified unknown_key', verify_token(key.token(alg, claims), key.pem)
  end
  t.assert_equal [5, %w[rsa p256 p384 p521 ed]], keys_of('keys' => JWKS)
  # a zero before the modulus, as some libraries write it
  long = SignatureTokens.b64("\0" + SignatureTokens.unb64(RSA_KEY.jwk['n']))
  t.assert_equal 'ok user-1', verify_token(RSA_KEY.token('RS256', claims), jwks(RSA_KEY.jwk('n' => long)))
end

NO_KEY = 'ArgumentError: the JWK Set has no public key that verifies a signature here'

t.assert('signature: keys', 'a key that cannot verify a signature here is left out of the set') do
  b64 = SignatureTokens.method(:b64)
  x = SignatureTokens.unb64(P256_KEY.jwk['x'])
  y = SignatureTokens.unb64(P256_KEY.jwk['y'])
  wrong = y.dup
  wrong.setbyte(-1, wrong.getbyte(-1) ^ 1)
  small = SignatureTokens::Key.new(1024, 'small')
  left_out = {
    'RSA of 1024 bits' => small.jwk,
    'RSA of 8200 bits' => RSA_KEY.jwk('n' => b64.call("\x81" + 'a' * 1024)),
    'RSA of 4 MB' => RSA_KEY.jwk('n' => b64.call('a' * 40_000)),
    'an even exponent' => RSA_KEY.jwk('e' => b64.call("\x04")),
    'the exponent 1' => RSA_KEY.jwk('e' => b64.call("\x01")),
    'an exponent of 72 bits' => RSA_KEY.jwk('e' => b64.call("\x01" * 9)),
    'an empty modulus' => RSA_KEY.jwk('n' => ''),
    'an even modulus' => RSA_KEY.jwk('n' => b64.call(SignatureTokens.unb64(RSA_KEY.jwk['n'])[0..-2] + "\x02")),
    'a point that is not on the curve' => P256_KEY.jwk('y' => b64.call(wrong)),
    'a point of another curve' => P256_KEY.jwk('crv' => 'P-384'),
    'a coordinate without its first byte' => P256_KEY.jwk('x' => b64.call(x[1..-1])),
    'a coordinate with a zero before it' => P256_KEY.jwk('x' => b64.call("\0" + x)),
    'no y' => P256_KEY.jwk.reject { |k, _| k == 'y' },
    'the point at infinity' => P256_KEY.jwk('x' => b64.call("\0" * 32), 'y' => b64.call("\0" * 32)),
    'an unknown curve' => P256_KEY.jwk('crv' => 'secp256k1'),
    'an EC key with a curve of another type' => P256_KEY.jwk('crv' => 'Ed25519'),
    'Ed25519 of 31 bytes' => ED_KEY.jwk('x' => b64.call('a' * 31)),
    'another OKP curve' => ED_KEY.jwk('crv' => 'X25519'),
    'an unknown kty' => { 'kty' => 'new', 'kid' => 'x' },
    'no kty' => { 'kid' => 'x' },
    'a symmetric key' => { 'kty' => 'oct', 'k' => b64.call('a' * 32) },
    'use: enc' => RSA_KEY.jwk('use' => 'enc'),
    'key_ops without verify' => RSA_KEY.jwk('key_ops' => ['sign']),
    'key_ops that is a String' => RSA_KEY.jwk('key_ops' => 'verify'),
    'an algorithm of another type' => RSA_KEY.jwk('alg' => 'ES256'),
    'an algorithm of another curve' => P256_KEY.jwk('alg' => 'ES384'),
    'an unknown algorithm' => RSA_KEY.jwk('alg' => 'RSA-OAEP'),
    'a kid that is a number' => RSA_KEY.jwk('kid' => 1),
    'a value that is not a String' => RSA_KEY.jwk('n' => 1),
    'a value in base64 with padding' => ED_KEY.jwk('x' => "#{ED_KEY.jwk['x']}="),
    'a private part' => P256_KEY.jwk('d' => b64.call('a' * 32)),
  }
  left_out.each do |what, jwk|
    t.assert_equal NO_KEY, keys_of('keys' => jwks(jwk)), what
    t.assert_equal [1, ['p384']], keys_of('keys' => jwks(jwk, P384_KEY.jwk)), what
  end
  t.assert_equal NO_KEY, keys_of('keys' => jwks(*ALL_KEYS.map { |k| k.jwk('d' => 'YQ') }))
  t.assert_equal NO_KEY, keys_of('keys' => jwks)
end

# The curve of Ed25519 (RFC 8032, section 5.1), computed here so that the keys
# below do not come from the table of mrbgems/signature/src/signature.c. A
# point is [x, y].
module Ed25519Curve
  P = 2**255 - 19
  D = -121_665 * 121_666.pow(P - 2, P) % P
  # the order of the base point
  L = 2**252 + 27_742_317_777_372_353_535_851_937_790_883_648_493
  IDENTITY = [0, 1].freeze

  module_function

  def inverse(a)
    a.pow(P - 2, P)
  end

  def add(a, b)
    t = D * a[0] * b[0] * a[1] * b[1]
    [(a[0] * b[1] + b[0] * a[1]) * inverse(1 + t) % P, (a[1] * b[1] + a[0] * b[0]) * inverse(1 - t) % P]
  end

  def multiply(n, point)
    result = IDENTITY
    while n > 0
      result = add(result, point) if n.odd?
      point = add(point, point)
      n >>= 1
    end
    result
  end

  # An x for y, or nil when no point of the curve has this y.
  def x(y)
    square = (y * y - 1) * inverse(D * y * y + 1) % P
    x = square.pow((P + 3) / 8, P)
    x = x * 2.pow((P - 1) / 4, P) % P unless x * x % P == square
    x * x % P == square ? x : nil
  end

  # The points whose order divides 8, the cofactor: the multiples of a point
  # of order 8, which L times most points of the curve is.
  def small_order
    (2..200).each do |y|
      x = x(y)
      point = x && multiply(L, [x, y])
      return (0..7).map { |n| multiply(n, point) } if point && multiply(4, point) != IDENTITY
    end
  end

  # The 32 bytes of a key: y, and the lowest bit of x in the highest bit.
  def encode(y, sign)
    [(y | sign << 255).to_s(16).rjust(64, '0')].pack('H*').reverse
  end
end

t.assert('signature: keys', 'an Ed25519 key for which anyone can sign, or that is not the one encoding of a point, is left out') do
  curve = Ed25519Curve
  jwk = ->(bytes, kid) { { 'kty' => 'OKP', 'crv' => 'Ed25519', 'x' => SignatureTokens.b64(bytes), 'kid' => kid } }
  pem = ->(bytes) { "-----BEGIN PUBLIC KEY-----\n#{[['302a300506032b6570032100'].pack('H*') + bytes].pack('m0')}\n-----END PUBLIC KEY-----\n" }
  points = curve.small_order
  t.assert_equal [curve::IDENTITY], points.map { |point| curve.multiply(8, point) }.uniq
  t.assert_equal 8, points.uniq.size
  small = points.map { |_, y| y }.uniq
  t.assert_equal 5, small.size

  # With the identity as the key, R the identity and s 0 would be a signature
  # of every text: s * B is R + h * A for every hash h.
  identity = curve.encode(1, 0)
  t.assert_equal NO_KEY, keys_of('keys' => jwks(jwk.call(identity, 'a')))
  answer = signature_call('do' => 'verify', 'keys' => jwks(jwk.call(identity, 'a')), 'algorithm' => 'Ed25519',
                          'signature' => identity + "\0" * 32, 'data' => 'any text')
  t.assert_equal({ 'error' => 'ArgumentError', 'message' => NO_KEY.sub('ArgumentError: ', '') }, answer)

  # each y with both signs of x, also in the second spelling, y + P, that the
  # 255 bits leave room for when y is below 19
  bad = small + (0..18).map { |y| curve::P + y }
  bad = bad.product([0, 1]).map { |y, sign| curve.encode(y, sign) }
  t.assert_equal [1, ['p384']], keys_of('keys' => jwks(*bad.map { |bytes| jwk.call(bytes, 'bad') }, P384_KEY.jwk))
  bad.values_at(0, 2, 4, 6, 8, 12, 16).each do |bytes|
    t.assert_equal 'ArgumentError: the public key in PEM cannot be read, or is not RSA of 2048 to 8192 bits, EC on P-256, P-384 or P-521, or Ed25519',
                   keys_of('keys' => pem.call(bytes)), bytes.unpack1('H*')
  end

  # of the other small values of y, those that a point has
  ys = (2..60).to_a
  t.assert_equal ys.select { |y| curve.x(y) }.map(&:to_s), keys_of('keys' => jwks(*ys.map { |y| jwk.call(curve.encode(y, y & 1), y.to_s) }))[1]
  t.assert_equal [1, []], keys_of('keys' => pem.call(SignatureTokens.unb64(ED_KEY.jwk['x'])))
end

t.assert('signature: keys', 'a text that is not a set of keys is refused as a whole') do
  not_json = 'ArgumentError: the keys are not JSON, or an object of it has a name twice'
  not_set = 'ArgumentError: the keys are not a JWK Set or a JWK'
  not_keys = 'ArgumentError: the keys are neither a JWK Set, a JWK nor one public key in PEM (BEGIN PUBLIC KEY)'
  bad_pem = 'ArgumentError: the public key in PEM cannot be read, or is not RSA of 2048 to 8192 bits, EC on P-256, P-384 or P-521, or Ed25519'
  one = JSON.generate(P256_KEY.jwk)
  # the same object with one more name at its start
  with = ->(name, value) { "{\"#{name}\":\"#{value}\",#{one[1..]}" }
  { '{' => not_json, "#{JWKS}x" => not_json, with.call('kid', 'p256') => not_json, "{\"keys\":[#{with.call('kty', 'EC')}]}" => not_json,
    '{"keys":{}}' => not_set, '{"keys":[1]}' => not_set, "{\"keys\":[#{one},null]}" => not_set,
    '' => not_keys, 'text' => not_keys, "[#{one}]" => not_keys,
    P256_KEY.pem + RSA_KEY.pem => not_keys, File.read(P256_KEY.path) => not_keys,
    File.read(P256_KEY.path) + P256_KEY.pem => not_keys, P256_KEY.pem.gsub('PUBLIC KEY', 'RSA PUBLIC KEY') => not_keys,
    P256_KEY.pem.sub(/^M.{8}/, 'MFkwEwYHA') => bad_pem, "-----BEGIN PUBLIC KEY-----\n" => bad_pem,
    P256_KEY.pem.sub("KEY-----\n", "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n") => bad_pem,
    SignatureTokens::Key.new(1024).pem => bad_pem }.each do |text, message|
    t.assert_equal message, keys_of('keys' => text), text[0, 40]
  end
  key = { 'kty' => 'new' }
  t.assert_equal [1, ['p256']], keys_of('keys' => jwks(*[key] * 63, P256_KEY.jwk))
  t.assert_equal [64, ['p256'] * 64], keys_of('keys' => jwks(*[P256_KEY.jwk] * 64))
  t.assert_equal 'ArgumentError: the JWK Set has more than 64 keys', keys_of('keys' => jwks(*[key] * 64, P256_KEY.jwk))
  fill = 65_536 - JWKS.bytesize
  t.assert_equal 5, keys_of('keys' => JWKS + ' ' * fill)[0]
  t.assert_equal 'ArgumentError: the keys are longer than 65536 bytes', keys_of('keys' => JWKS + ' ' * (fill + 1))
  t.assert_equal 'ArgumentError: kid: is for a key in PEM; a JWK has its own', keys_of('keys' => one, 'kid' => 'main')
end

t.assert('signature: keys', 'Keys#verify checks one signature over bytes') do
  data = "12345.{\"event\":\"push\"}\0\xff"
  ask = lambda do |algorithm, signature, key_id = nil, text = data, keys = JWKS|
    signature_call('do' => 'verify', 'keys' => keys, 'algorithm' => algorithm, 'signature' => signature, 'data' => text, 'key_id' => key_id)
  end
  ALGORITHMS.each { |alg| t.assert_equal({ 'result' => true }, ask.call(alg, KEY_OF[alg].sign(alg, data)), alg) }
  good = ED_KEY.sign('Ed25519', data)
  refused = { 'error' => 'Nginx::Signature::Invalid', 'reason' => 'signature', 'message' => 'the signature does not verify' }
  t.assert_equal({ 'result' => true }, ask.call('Ed25519', good, 'ed'))
  t.assert_equal refused, ask.call('Ed25519', good, 'ed', data + 'x')
  t.assert_equal refused, ask.call('Ed25519', '')
  t.assert_equal refused, ask.call('Ed25519', good + 'x')
  t.assert_equal 'unknown_key', ask.call('Ed25519', good, 'other')['reason']
  t.assert_equal 'key', ask.call('Ed25519', good, 'rsa')['reason']
  t.assert_equal({ 'result' => true }, ask.call('ES256', P256_KEY.sign('ES256', ''), nil, ''))
  t.assert_equal({ 'error' => 'ArgumentError', 'message' => 'unknown signature algorithm' }, ask.call('HS256', good))
  # a bad signature leaves nothing behind for the next one
  t.assert_equal({ 'result' => true }, ask.call('ES256', P256_KEY.sign('ES256', data)))
end

# The sample of the reference, whose code is test/html/signature_webhook.rb.
webhook_keys = File.join(SignatureTokens.dir, 'webhook.jwks')
File.write(webhook_keys, jwks(ED_KEY.jwk))
webhook_send = lambda do |time, body, signature|
  fields = { 'X-Keys' => webhook_keys, 'X-Example-Timestamp' => time && time.to_s, 'X-Example-Signature' => signature }
  res = HttpRequest.new.post(base(18287) + '/webhook', body, fields.compact)
  res.code == 200 ? res['body'] : res.code
end
webhook_sign = ->(text) { [ED_KEY.sign('Ed25519', text)].pack('m0') }

t.assert('signature: webhook', 'the sample of Keys#verify takes a signed request, and none whose time and body are cut at another place or whose body is in a temporary file') do
  sample = File.read(html_path('signature_webhook.rb')).split("\n\n", 2)[1]
  t.assert_true File.read('docs/class_and_method/README.md').include?("```ruby\n#{sample}```\n"), 'the reference has the lines of test/html/signature_webhook.rb'
  now = Time.now.to_i
  signature = webhook_sign.call("#{now}.v=1.5&id=7")
  t.assert_equal 'received', webhook_send.call(now, 'v=1.5&id=7', signature)
  # the same signed text, cut at the second dot; to_i gives the same time
  t.assert_equal 401, webhook_send.call("#{now}.v=1", '5&id=7', signature)
  # signed as they are, so that only the time is wrong
  ["#{now}x", "+#{now}", '', now - 1000, now + 1000].each do |time|
    t.assert_equal 401, webhook_send.call(time, 'a', webhook_sign.call("#{time}.a")), time.inspect
  end
  t.assert_equal 'received', webhook_send.call(now - 100, 'a', webhook_sign.call("#{now - 100}.a"))
  t.assert_equal 401, webhook_send.call(now, 'v=1.5&id=8', signature)
  # without the fields
  t.assert_equal 401, webhook_send.call(now, 'v=1.5&id=7', nil)
  t.assert_equal 401, webhook_send.call(nil, 'v=1.5&id=7', signature)
  # a body above client_body_buffer_size, which Ruby gets as nil: neither its
  # own signature nor that of an empty body does
  large = 'a' * 100_000
  t.assert_equal 401, webhook_send.call(now, large, webhook_sign.call("#{now}."))
  t.assert_equal 401, webhook_send.call(now, large, webhook_sign.call("#{now}.#{large}"))
  t.assert_equal 'received', webhook_send.call(now, '', webhook_sign.call("#{now}."))
end

# In a test of its own: mruby master decodes such a value
# (test/mruby-master/known.txt), and the test above stays watched there.
t.assert('signature: webhook base64', 'the sample of Keys#verify takes no signature whose base64 has lost its padding') do
  now = Time.now.to_i
  signature = webhook_sign.call("#{now}.v=1.5&id=7")
  t.assert_equal 'received', webhook_send.call(now, 'v=1.5&id=7', signature)
  t.assert_equal 401, webhook_send.call(now, 'v=1.5&id=7', signature.delete('='))
end

t.assert('signature: bearer', 'JWT.bearer takes the token of the scheme Bearer') do
  { 'Bearer abc.def' => '"abc.def"', 'bearer abc' => '"abc"', 'BEARER   abc' => '"abc"', 'Bearer' => 'nil', 'Bearer ' => 'nil',
    'Basic abc' => 'nil', 'Bearerabc' => 'nil', 'abc' => 'nil', nil => 'nil' }.each do |value, expected|
    res = HttpRequest.new.get(base(18287) + '/bearer', nil, value ? { 'Authorization' => value } : {})
    t.assert_equal [200, expected], [res.code, res['body']], value.inspect
  end
end

# Acceptance test 14
t.assert('signature: log', 'a refusal writes its reason, and nothing of the token, the claims or the keys') do
  file = File.join(SignatureTokens.dir, 'access.jwks')
  kid = 'keyid0123456789'
  File.write(file, jwks(P256_KEY.jwk('kid' => kid), P384_KEY.jwk('kid' => "#{kid}y")))
  subject = 'subject0123456789'
  now = Time.now.to_i
  payload = { 'iss' => ISSUER, 'aud' => AUDIENCE, 'sub' => subject, 'exp' => now + 300 }
  make = ->(members = {}, header = {}) { P256_KEY.token('ES256', payload.merge(members).compact, { 'kid' => kid }.merge(header)) }
  tokens = {
    'signature' => SignatureTokens.flip(make.call, 2, 3), 'expired' => make.call('exp' => now - 3600), 'not_yet_valid' => make.call('nbf' => now + 3600),
    'issuer' => make.call('iss' => "#{ISSUER}/#{subject}"), 'audience' => make.call('aud' => subject), 'unknown_key' => make.call({}, 'kid' => "#{kid}x"),
    'algorithm' => make.call({}, 'alg' => "#{kid}x"), 'critical' => make.call({}, 'crit' => [kid]), 'malformed' => make.call('exp' => subject),
    'encrypted' => "#{make.call}.#{make.call.split('.')[0, 2].join('.')}", 'too_large' => make.call('pad' => subject * 500),
    'key' => make.call({}, 'kid' => "#{kid}y"),
  }
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  post = ->(location, token) { HttpRequest.new.post(base(18287) + location, token, 'X-Keys' => file) }
  res = post.call('/access', make.call)
  t.assert_equal [200, subject], [res.code, res['body']]
  tokens.each do |reason, token|
    size = File.size(log)
    res = post.call('/access', token)
    unrescued = post.call('/unrescued', token)
    lines = File.binread(log).byteslice(size..-1)
    t.assert_equal [401, 500], [res.code, unrescued.code], reason
    t.assert_include lines, "token refused: #{reason}: "
    t.assert_include lines, reason == 'unknown_key' ? '#<Nginx::Signature::Unverified: ' : '#<Nginx::Signature::Invalid: '
    secrets = [subject, kid, "#{now - 3600}", "#{now + 3600}", 'error:0'] + token.split('.').flat_map { |part| part.scan(/.{12}/) }
    secrets.uniq.each do |secret|
      t.assert_false lines.include?(secret), "#{reason}: the log holds #{secret}"
      [res, unrescued].each { |r| t.assert_false (r.header.to_s + r['body'].to_s).include?(secret), "#{reason}: the answer holds #{secret}" }
    end
  end
end

# The sample of the guide "Verify access tokens in nginx". The issuer's key
# pair comes from test.sh, and the case puts a token made at run time in place
# of ACCESS_TOKEN.
guide_key = new_key.call('P-256', 'key-1', html_path('guide_verify_tokens.key'))
guide_token = lambda do |members = {}, header = {}|
  now = Time.now.to_i
  payload = { 'iss' => ISSUER, 'aud' => AUDIENCE, 'sub' => 'user-1', 'scope' => 'profile reports:read', 'iat' => now, 'exp' => now + 300 }
  guide_key.token('ES256', payload.merge(members).compact, { 'typ' => 'at+jwt' }.merge(header))
end
t.assert('signature: guide', 'guide_verify_tokens.request to 18284 gets guide_verify_tokens.response') do
  request = File.read(html_path('guide_verify_tokens.request')).sub('ACCESS_TOKEN', guide_token.call)
  status, raw = tcp_client(18284, request.split("\n").join("\r\n") + "\r\n\r\n")
  t.assert_equal 'EOF', status
  head, body = raw.split("\r\n\r\n", 2)
  body = body.split("\r\n")[1] if head =~ /^Transfer-Encoding: chunked/i
  expected_head, expected_body = File.read(html_path('guide_verify_tokens.response')).split("\n\n", 2)
  t.assert_equal expected_head, head.split("\r\n")[0]
  t.assert_equal expected_body, body
end

t.assert('signature: guide', 'what the sample refuses, with the status and WWW-Authenticate of RFC 6750') do
  invalid = [401, 'Bearer error="invalid_token"']
  {
    nil => [401, 'Bearer'],
    guide_token.call('scope' => 'profile') => [403, 'Bearer error="insufficient_scope", scope="reports:read"'],
    guide_token.call('exp' => Time.now.to_i - 120) => invalid,
    guide_token.call('aud' => 'https://other.example.com') => invalid,
    guide_token.call({}, 'typ' => 'JWT') => invalid,
    SignatureTokens.flip(guide_token.call, 2, 0) => invalid,
  }.each do |token, expected|
    res = HttpRequest.new.get(base(18284) + '/reports/2026', nil, token ? { 'Authorization' => "Bearer #{token}" } : {})
    t.assert_equal expected, [res.code, res['www-authenticate']]
  end
end

# Acceptance test 15, and keys that mruby_init reads, in the master and after
# a reload (test/t/cases/_signature_workers.rb)
workers = workers_nginx('signature')
t.assert('signature: workers', 'the keys of mruby_init verify in every worker, in http and in stream, and a reload reads them again') do
  one = ->(key) { (workers[key] || [])[0] }
  t.assert_nil one.call('error')
  t.assert_equal ['200|user-1'], (workers['http_first'] || []).uniq
  t.assert_equal 40, (workers['http_first'] || []).size
  t.assert_equal '2', one.call('http_workers')
  t.assert_equal '401', one.call('http_none')
  t.assert_equal '401', one.call('http_second_before')
  t.assert_equal 'ok user-1', one.call('stream_first')
  t.assert_equal 'Invalid signature', one.call('stream_bad')
  t.assert_equal 'Unverified unknown_key', one.call('stream_second_before')
  # after the reload with the second key in the file
  t.assert_equal '200|user-1', one.call('http_second')
  t.assert_equal '401', one.call('http_first_after')
  t.assert_equal 'ok user-1', one.call('stream_second')
  t.assert_equal 'Unverified unknown_key', one.call('stream_first_after')
  t.assert_equal 'master exited 0; 4 of 4 workers ended', one.call('exit')
  t.assert_equal '0', one.call('error_lines')
  (workers['valgrind'] || []).each { |summary| t.assert_equal '0', summary.split(':', 2)[1] }
  t.assert_nil one.call('sanitizer')
end

t.report
