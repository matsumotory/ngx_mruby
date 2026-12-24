# Nginx::Signature::HTTPMessage and Nginx::Signature::WebBotAuth
# (mrbgems/signature, docs/proposals/archive/signature-verification.md). Config:
# test/conf/conf.d/119-signature-http-message.conf (ports 18200, 18274 and
# 18281). The handler test/html/signature_http_message.rb takes the rules from
# the header X-Rules.
#
# The openssl command makes every key and signature at run time
# (test/t/cases/_signature_tokens.rb and _http_signatures.rb).

require 'socket'
require suite_path('test/t/cases/_signature_tokens.rb')
require suite_path('test/t/cases/_http_signatures.rb')

t = SimpleTest.new "ngx_mruby test: Nginx::Signature::HTTPMessage and WebBotAuth (test/conf/conf.d/119-signature-http-message.conf)"

CLOCK = 1_700_000_000
TAG = 'example-partner-api'
ALGORITHMS = HttpSignatures::ALGORITHMS.keys.freeze

def jwks_file(name, *jwks)
  path = File.join(SignatureTokens.dir, name)
  File.write(path, JSON.generate('keys' => jwks))
  path
end

new_key = SignatureTokens::Key.method(:new)
ED_KEY = new_key.call('Ed25519', 'ed')
OTHER_KEY = new_key.call('Ed25519', 'other')
P256_KEY = new_key.call('P-256', 'p256')
P384_KEY = new_key.call('P-384', 'p384')
RSA_KEY = new_key.call(2048, 'rsa')
KEYS = jwks_file('all.jwks', ED_KEY.jwk, P256_KEY.jwk, P384_KEY.jwk, RSA_KEY.jwk)
RULES = { 'keys' => KEYS, 'algorithms' => ALGORITHMS, 'authority' => ':any', 'components' => [], 'tag' => TAG, 'max_age' => 300,
          'now' => CLOCK }.freeze

# The fields of a signature with the parameters that RULES accept, and those of
# members.
def signed(components, key: ED_KEY, algorithm: 'ed25519', label: 'sig1', **members)
  HttpSignatures.sign(key, algorithm, components, { 'created' => CLOCK - 10, 'keyid' => key.kid, 'tag' => TAG }.merge(members), label)
end

def rules_header(rules)
  { 'X-Rules' => JSON.generate(RULES.merge(rules).compact) }
end

# Sends the bytes over TCP and reads until nginx closes the connection.
# Returns the status and the body.
def exchange(port, bytes)
  Socket.tcp('127.0.0.1', port) do |s|
    s.write(bytes)
    head, body = s.read.split("\r\n\r\n", 2)
    if head =~ /^Transfer-Encoding: chunked/i
      chunks = ''
      while (size = body.slice!(/\A\h+\r\n/).to_i(16)).positive?
        chunks << body.slice!(0, size)
        body.slice!(0, 2)
      end
      body = chunks
    end
    [head.split(' ')[1].to_i, body]
  end
end

# A request of HTTP/1.1 with exactly this request line and these header lines.
def raw_request(line, headers, body = nil, port = 18200)
  lines = headers.flat_map { |name, value| Array(value).map { |one| "#{name}: #{one}" } }
  lines << "Content-Length: #{body.bytesize}" if body && !headers.key?('Transfer-Encoding')
  exchange(port, "#{line}\r\n#{lines.join("\r\n")}\r\nConnection: close\r\n\r\n#{body}")
end

# "ok", or the class and the reason of the error.
def outcome(answer)
  return 'ok' unless answer['error']

  [answer['error'].sub('Nginx::Signature::', ''), answer['reason'] || answer['message']].join(' ')
end

# What verify answers to a GET of the path.
def verify_raw(headers, line: 'GET /a?b=1 HTTP/1.1', host: 'api.example.com', body: nil, **rules)
  status, text = raw_request(line, { 'Host' => host }.merge(rules_header(rules), headers), body)
  raise "#{line}: #{status}" unless status == 200

  JSON.parse(text)
end

def outcome_raw(headers, **options)
  outcome(verify_raw(headers, **options))
end

# What nginx writes to the error log after this, up to half a minute: the match
# of the pattern.
HTTP_MESSAGE_LOG = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
def log_watcher
  size = File.size(HTTP_MESSAGE_LOG)
  lambda do |pattern|
    300.times do
      found = File.binread(HTTP_MESSAGE_LOG, nil, size)[pattern]
      return found if found

      sleep 0.1
    end
    raise "the error log has no line with #{pattern.inspect}"
  end
end

METHOD = ['"@method"', 'GET'].freeze
TARGET = ['"@target-uri"', 'http://api.example.com/a?b=1'].freeze
AUTHORITY = ['"@authority"', 'api.example.com'].freeze

# Acceptance test 11
HttpVersions::VERSIONS.each do |version|
  t.assert('signature: request values', "HTTP/#{version}: the values are those that the client sent") do
    authority = 'localhost:18274'
    [
      ['/a%2Fb//c/../d%20e?x=1&y=%41+b', '/a%2Fb//c/../d%20e', '?x=1&y=%41+b'],
      ['/?', '/', '?'],
      ['/plain', '/plain', '?'],
      ['/a?b?c', '/a', '?b?c'],
      ['/rewritten/a%2Fb?x=1', '/rewritten/a%2Fb', '?x=1'],
      ['/script/a%2Fb?x=1', '/script/a%2Fb', '?x=1'],
      ['/redirected/a%2Fb', '/redirected/a%2Fb', '?']
    ].each do |target, path, query|
      components = [METHOD, ['"@scheme"', 'https'], ['"@authority"', authority], ['"@path"', path], ['"@query"', query],
                    ['"@request-target"', target], ['"@target-uri"', "https://#{authority}#{target}"], ['"x-one"', 'a  b'], ['"x-empty"', ''],
                    ['"x-two"', '1, 2, two']]
      headers = signed(components).merge(rules_header('authority' => authority, 'components' => %w[@method @target-uri x-one]),
                                         'X-One' => "a  b", 'X-Empty' => '', 'X-Two' => '1, 2', 'x-TWO' => 'two')
      # curl removes a header that is written "Name:", and sends one that is
      # written "Name;" without a value
      if version != '3'
        headers.delete('X-Empty')
        components.delete_at(8)
        headers.merge!(signed(components))
      end
      res = HttpVersions.request(version, 18274, target, headers: headers)
      t.assert_equal [version, 200], [res.version, res.code]
      answer = JSON.parse(res.body)
      t.assert_equal 'ok', outcome(answer), target
      t.assert_equal components.map { |identifier, _| identifier.delete('"') }, answer['components']
    end
  end

  t.assert('signature: request values', "HTTP/#{version}: the body, and a value that the client did not send") do
    body = 'hello world'
    digest = HttpSignatures.content_digest(body, 'sha-256')
    components = [['"@method"', 'POST'], ['"content-digest"', digest]]
    rules = rules_header('components' => ['content-digest'])
    ask = lambda do |headers, sent = body|
      res = HttpVersions.request(version, 18274, '/a', method: 'POST', body: sent, headers: headers.merge(rules, 'Content-Digest' => digest))
      [res.version, res.code, outcome(JSON.parse(res.body))]
    end
    t.assert_equal [version, 200, 'ok'], ask.call(signed(components))
    t.assert_equal [version, 200, 'Invalid digest'], ask.call(signed(components), 'hello worlD')
    t.assert_equal [version, 200, 'Invalid signature'], ask.call(signed([['"@method"', 'PUT'], components[1]]))
  end
end

t.assert('signature: request values', 'the forms of a request line and of Host') do
  verify = lambda do |line, host, target, uri, authority, path, query, rules = {}|
    components = [['"@request-target"', target], ['"@target-uri"', uri], ['"@authority"', authority], ['"@path"', path], ['"@query"', query]]
    outcome_raw(signed(components), line: line, host: host, 'authority' => 'www.example.com', **rules)
  end
  expected = ['http://www.example.com/a?b', 'www.example.com', '/a', '?b']
  # The authority of the request line counts, and Host does not.
  t.assert_equal 'ok', verify.call('GET http://www.example.com/a?b HTTP/1.1', 'other.example', 'http://www.example.com/a?b', *expected)
  t.assert_equal 'ok', verify.call('GET http://WWW.example.com:80/a?b HTTP/1.1', 'x', 'http://WWW.example.com:80/a?b', *expected)
  t.assert_equal 'ok', verify.call('GET http://www.example.com:/a?b HTTP/1.1', 'x', 'http://www.example.com:/a?b', *expected)
  t.assert_equal 'ok', verify.call('GET http://www.example.com?b HTTP/1.1', 'x', 'http://www.example.com?b',
                                   'http://www.example.com/?b', 'www.example.com', '/', '?b')
  t.assert_equal 'ok', verify.call('GET http://www.example.com HTTP/1.1', 'x', 'http://www.example.com',
                                   'http://www.example.com/', 'www.example.com', '/', '?')
  # The default port and the case of Host
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', 'WWW.Example.COM:80', '/a?b', *expected)
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', 'www.example.com:', '/a?b', *expected)
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', 'www.example.com:443', '/a?b', 'https://www.example.com/a?b', *expected[1..-1],
                                   'scheme' => 'https')
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', 'www.example.com:80', '/a?b', 'https://www.example.com:80/a?b', 'www.example.com:80', '/a',
                                   '?b', 'scheme' => 'https', 'authority' => ['WWW.example.com:80', 'x.example'])
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', 'www.example.com:443', '/a?b', 'http://www.example.com:443/a?b', 'www.example.com:443', '/a',
                                   '?b', 'authority' => 'www.example.com:443')
  t.assert_equal 'ok', verify.call('GET /a?b HTTP/1.1', '[::1]:8080', '/a?b', 'http://[::1]:8080/a?b', '[::1]:8080', '/a', '?b',
                                   'authority' => '[::1]:8080')
end

t.assert('signature: request values', 'a field in several lines, with white space around its value, and empty') do
  headers = { 'X-A' => ["\t one \t", 'two, three', '', " \t"], 'x-a' => 'four', 'X-B' => '', 'X-C' => "a\tb" }
  components = [['"x-a"', 'one, two, three, , , four'], ['"x-b"', ''], ['"x-c"', "a\tb"]]
  t.assert_equal 'ok', outcome_raw(signed(components).merge(headers))
  # a byte that is not ASCII is an error of the signature base
  t.assert_equal 'Invalid malformed', outcome_raw(signed([['"x-d"', 'é']]).merge('X-D' => 'é'))
end

t.assert('signature: request values', 'the authority is the one received after a script changed Host') do
  %w[/host/a /host/deleted].each do |uri|
    components = [AUTHORITY, ['"@target-uri"', "http://api.example.com#{uri}"]]
    t.assert_equal 'ok', outcome_raw(signed(components), line: "GET #{uri} HTTP/1.1", 'authority' => 'api.example.com'), uri
    t.assert_equal 'Invalid authority', outcome_raw(signed(components), line: "GET #{uri} HTTP/1.1", 'authority' => 'other.example'), uri
  end
end

t.assert('signature: request values', 'verify in a subrequest, and after nginx ended the request, raises') do
  message = 'RuntimeError Nginx::Signature: the signature of a request is not verified in a subrequest'
  t.assert_equal message, outcome_raw(signed([METHOD]), line: 'GET /subrequest/ HTTP/1.1')
  logged = log_watcher
  headers = { 'Host' => 'api.example.com' }.merge(signed([['"@path"', '/ended/a']]), rules_header({}))
  Socket.tcp('127.0.0.1', 18200) do |s|
    s.write("GET /ended/a HTTP/1.1\r\n#{headers.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n")
    # the request waits for the upstream, which has it
    logged.call('http request line: "GET /slow/a HTTP/1.')
  end
  t.assert_include logged.call(/signature after the end: .*/),
                   'RuntimeError: Nginx::Signature: nginx does not have the target of this request;'
end

t.assert('signature: algorithms', 'a signature of each algorithm is accepted, and refused with another key or another value') do
  others = { 'ed25519' => ED_KEY, 'ecdsa-p256-sha256' => P256_KEY, 'ecdsa-p384-sha384' => P384_KEY, 'rsa-pss-sha512' => RSA_KEY,
             'rsa-v1_5-sha256' => RSA_KEY }
  others.each do |algorithm, key|
    [{}, { 'alg' => algorithm }].each do |members|
      answer = verify_raw(signed([METHOD], key: key, algorithm: algorithm, **members), 'algorithms' => [algorithm])
      t.assert_equal ['ok', algorithm, key.kid], [outcome(answer), answer['algorithm'], answer['keyid']]
    end
    refused = signed([['"@method"', 'POST']], key: key, algorithm: algorithm)
    t.assert_equal 'Invalid signature', outcome_raw(refused, 'algorithms' => [algorithm]), algorithm
  end
  # The algorithm: not accepted, another one than that of the key, and two that
  # fit an RSA key when the signature does not name one.
  pss = ->(members) { signed([METHOD], key: RSA_KEY, algorithm: 'rsa-pss-sha512', **members) }
  t.assert_equal 'Invalid algorithm', outcome_raw(pss.call('alg' => 'rsa-pss-sha512'), 'algorithms' => ['ed25519'])
  t.assert_equal 'Invalid algorithm', outcome_raw(pss.call('alg' => 'hmac-sha256'))
  t.assert_equal 'Invalid key', outcome_raw(pss.call({}), 'algorithms' => ['ed25519'])
  t.assert_equal 'Invalid key', outcome_raw(pss.call('alg' => 'ed25519'))
  t.assert_equal 'Invalid signature', outcome_raw(pss.call('alg' => 'rsa-v1_5-sha256'))
  t.assert_equal 'Invalid algorithm', outcome_raw(pss.call({}))
  t.assert_equal 'ok', outcome_raw(pss.call('alg' => 'rsa-pss-sha512'))
end

t.assert('signature: keys', 'the key: unknown, not named, and more than one') do
  t.assert_equal 'Unverified unknown_key', outcome_raw(signed([METHOD], 'keyid' => 'else'))
  t.assert_equal 'Unverified unknown_key', outcome_raw(signed([METHOD], 'keyid' => ''))
  # the thumbprint is the id of a key for WebBotAuth only
  t.assert_equal 'Unverified unknown_key', outcome_raw(signed([METHOD], 'keyid' => ED_KEY.thumbprint))
  t.assert_equal 'Invalid key', outcome_raw(signed([METHOD], 'keyid' => nil))
  two = jwks_file('two.jwks', ED_KEY.jwk, OTHER_KEY.jwk('kid' => 'ed'))
  t.assert_equal 'Invalid key', outcome_raw(signed([METHOD]), 'keys' => two)
end

t.assert('signature: keys', 'keyid of the result is the id of the key, also when the signature does not name it') do
  unnamed = signed([METHOD], 'keyid' => nil)
  answer = verify_raw(unnamed, 'algorithms' => ['ed25519'])
  t.assert_equal %w[ok ed], [outcome(answer), answer['keyid']]
  # one key of the set fits the algorithm that the signature names
  answer = verify_raw(signed([METHOD], 'keyid' => nil, 'alg' => 'ed25519'))
  t.assert_equal %w[ok ed], [outcome(answer), answer['keyid']]
  no_id = jwks_file('no_id.jwks', ED_KEY.jwk.reject { |name, _| name == 'kid' })
  answer = verify_raw(unnamed, 'algorithms' => ['ed25519'], 'keys' => no_id)
  t.assert_equal ['ok', nil], [outcome(answer), answer['keyid']]
end

t.assert('signature: result', 'what Verified has') do
  answer = verify_raw(signed([METHOD, ['"x-d";key="a"', '1;p']], 'expires' => CLOCK + 60, 'nonce' => 'n-1', 'other' => 1, label: 'one')
                        .merge('X-D' => 'b=2, a=1;p'))
  t.assert_equal({ 'label' => 'one', 'keyid' => 'ed', 'algorithm' => 'ed25519', 'created' => CLOCK - 10, 'expires' => CLOCK + 60, 'nonce' => 'n-1',
                   'tag' => TAG, 'components' => ['@method', 'x-d;key="a"'], 'agent' => nil }, answer)
end

# Acceptance test 12
t.assert('signature: refusals', 'a component that the signature does not cover, or that the request does not have') do
  needs = ->(*names) { { 'components' => names } }
  t.assert_equal 'Invalid coverage', outcome_raw(signed([METHOD]), **needs.call('@method', '@path'))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([METHOD, ['"x-a"', '1']]))
  # @target-uri covers what it is made of, and nothing else
  t.assert_equal 'ok', outcome_raw(signed([TARGET]), **needs.call('@scheme', '@authority', '@path', '@query', '@target-uri'))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([TARGET]), **needs.call('@request-target'))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([TARGET]), **needs.call('@method'))
  # a member of a field is not the field
  member = signed([['"x-d";key="a"', '1']]).merge('X-D' => 'a=1, b=2')
  t.assert_equal 'ok', outcome_raw(member)
  t.assert_equal 'Invalid coverage', outcome_raw(member, **needs.call('x-d'))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([['"x-d";key="c"', '1']]).merge('X-D' => 'a=1, b=2'))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([['"x-d";key="c"', '1']]))
  t.assert_equal 'Invalid malformed', outcome_raw(signed([['"x-d";key="a"', '1']]).merge('X-D' => 'a=1, b='))
end

t.assert('signature: refusals', 'components of a response, and those that are not supported') do
  t.assert_equal 'Invalid coverage', outcome_raw(signed([['"@status"', '200']]))
  t.assert_equal 'Invalid coverage', outcome_raw(signed([['"@method";req', 'GET']]))
  ['"@query-param";name="b"', '"@query-param"', '"@else"', '"x-a";sf', '"x-a";bs', '"x-a";tr', '"x-a";key="a";sf', '"@method";key="a"'].each do |identifier|
    t.assert_equal 'Unverified unsupported', outcome_raw(signed([[identifier, '1']]).merge('X-A' => '1')), identifier
  end
end

t.assert('signature: refusals', 'the authority is that of another server') do
  ours = { 'authority' => ['api.example.com', 'api2.example.com:8080'] }
  t.assert_equal 'ok', outcome_raw(signed([AUTHORITY]), **ours)
  t.assert_equal 'ok', outcome_raw(signed([TARGET]), **ours)
  t.assert_equal 'Invalid coverage', outcome_raw(signed([METHOD]), **ours)
  # A good signature for the name of another site that sends the request on
  # reaches this server as the default one of the port.
  t.assert_equal 'Invalid authority', outcome_raw(signed([['"@authority"', 'other.example']]), **ours, host: 'other.example')
  t.assert_equal 'Invalid authority', outcome_raw(signed([['"@authority"', 'api.example.com:8080']]), **ours, host: 'api.example.com:8080')
  t.assert_equal 'ok', outcome_raw(signed([['"@authority"', 'other.example']]), host: 'other.example')
end

t.assert('signature: refusals', 'created, max_age and expires one second inside and outside of the leeway') do
  at = ->(members, rules = {}) { outcome_raw(signed([METHOD], **members), **rules) }
  t.assert_equal 'ok', at.call('created' => CLOCK + 10)
  t.assert_equal 'Invalid not_yet_valid', at.call('created' => CLOCK + 11)
  t.assert_equal 'ok', at.call('created' => CLOCK - 309)
  t.assert_equal 'Invalid expired', at.call('created' => CLOCK - 310)
  t.assert_equal 'ok', at.call('expires' => CLOCK - 9)
  t.assert_equal 'Invalid expired', at.call('expires' => CLOCK - 10)
  t.assert_equal 'Invalid expired', at.call({ 'created' => CLOCK - 310, 'expires' => CLOCK + 1000 })
  t.assert_equal 'Invalid expired', at.call({ 'expires' => CLOCK }, 'leeway' => 0)
  t.assert_equal 'ok', at.call({ 'expires' => CLOCK + 1 }, 'leeway' => 0)
  t.assert_equal 'Invalid malformed', at.call('created' => nil)
  [:'"1"', :'1700000000.0', :'@1700000000', :'?1'].each do |value|
    t.assert_equal 'Invalid malformed', at.call('created' => value), value
    t.assert_equal 'Invalid malformed', at.call('expires' => value), value
  end
  t.assert_equal 'Invalid not_yet_valid', at.call('created' => 999_999_999_999_999)
  t.assert_equal 'Invalid expired', at.call('created' => -999_999_999_999_999)
end

t.assert('signature: refusals', 'the fields of a signature that cannot be read') do
  good = signed([METHOD])
  t.assert_equal 'Invalid missing', outcome_raw({})
  t.assert_equal 'Invalid missing', outcome_raw({ 'Signature' => good['Signature'] })
  t.assert_equal 'Invalid missing', outcome_raw(good, 'tag' => 'else')
  t.assert_equal 'Invalid missing', outcome_raw(signed([METHOD], 'tag' => :other), 'tag' => 'other')
  t.assert_equal 'Invalid missing', outcome_raw({ 'Signature-Input' => '', 'Signature' => good['Signature'] })
  t.assert_equal 'Invalid malformed', outcome_raw({ 'Signature-Input' => good['Signature-Input'] })
  input = good['Signature-Input']
  ["#{input},", input.sub('=(', '=( ('), input.sub(')', ''), input.sub(')', '!)'), "#{input}, x=1", input.sub('sig1', 'Sig1'), input.sub(/\(.*\)/, '1'),
   input.sub('"@method"', '@method'), input.sub('"@method"', 'a'), input.sub('"@method"', '"@Method"'), input.sub('"@method"', '"X-A"'),
   input.sub('"@method"', '"@method" "@method"'), input.sub('"@method"', '"@signature-params"'), input.sub('"@method"', '""'),
   input.sub('"@method"', '"@"'), input.sub('"@method"', '"x-a";key=1'), input.sub('keyid="ed"', 'keyid=ed'), input.sub('keyid="ed"', 'nonce=:YQ==:')].each do |bad|
    t.assert_equal 'Invalid malformed', outcome_raw(good.merge('Signature-Input' => bad)), bad
  end
  signature = good['Signature']
  [signature.sub('sig1', 'sig2'), signature.delete(':'), "#{signature},", signature.sub('=:', '=("a") ;a=:')].each do |bad|
    t.assert_equal 'Invalid malformed', outcome_raw(good.merge('Signature' => bad)), bad
  end
  t.assert_equal 'Invalid signature', outcome_raw(good.merge('Signature' => 'sig1=::'))
  # another way to write the same fields
  t.assert_equal 'ok', outcome_raw({ 'Signature-Input' => input.sub('"@method"', '  "@method" ').sub(';', '; '), 'Signature' => signature.sub('==:', ':') })
end

t.assert('signature: refusals', 'what a field and a signature may have') do
  # one more than what is read is refused, also when it is not of this signature
  names = ->(count) { Array.new(count) { |i| ["\"x-#{i}\"", ''] } }
  empty = ->(count) { Array.new(count) { |i| ["X-#{i}", ''] }.to_h }
  t.assert_equal 'ok', outcome_raw(signed(names.call(32)).merge(empty.call(32)))
  t.assert_equal 'Invalid too_large', outcome_raw(signed(names.call(33)).merge(empty.call(33)))
  params = ->(count) { Array.new(count) { |i| ["p#{i}", i] }.to_h }
  t.assert_equal 'ok', outcome_raw(signed([METHOD], **params.call(13)))
  t.assert_equal 'Invalid too_large', outcome_raw(signed([METHOD], **params.call(14)))
  others = ->(count) { signed([METHOD]).merge('X' => '1').tap { |h| h['Signature-Input'] += Array.new(count) { |i| ", o#{i}=()" }.join } }
  t.assert_equal 'ok', outcome_raw(others.call(31))
  t.assert_equal 'Invalid too_large', outcome_raw(others.call(32))
  sized = lambda do |size|
    pad = size - signed([METHOD], 'pad' => '')['Signature-Input'].bytesize
    signed([METHOD], 'pad' => 'a' * pad).tap { |h| raise unless h['Signature-Input'].bytesize == size }
  end
  t.assert_equal 'ok', outcome_raw(sized.call(8192))
  t.assert_equal 'Invalid too_large', outcome_raw(sized.call(8193))
end

t.assert('signature: refusals', 'several signatures: two are verified, and a good one is enough') do
  good = signed([METHOD], label: 'good')
  bad = ->(label) { signed([['"@method"', 'POST']], label: label) }
  answer = verify_raw(HttpSignatures.join(bad.call('a'), good))
  t.assert_equal %w[ok good], [outcome(answer), answer['label']]
  t.assert_equal 'ok', outcome_raw(HttpSignatures.join(good, bad.call('a')))
  t.assert_equal 'Invalid signature', outcome_raw(HttpSignatures.join(bad.call('a'), bad.call('b'), good))
  # signatures with another tag are no candidates
  t.assert_equal 'ok', outcome_raw(HttpSignatures.join(*%w[a b c].map { |label| signed([METHOD], 'tag' => 'else', label: label) }, good))
  # the reason of the first one, whatever is wrong with the other
  expired = signed([METHOD], 'created' => 1, label: 'b')
  t.assert_equal 'Invalid signature', outcome_raw(HttpSignatures.join(bad.call('a'), expired))
  t.assert_equal 'Invalid expired', outcome_raw(HttpSignatures.join(expired, bad.call('a')))
  duplicate = signed([METHOD, METHOD], label: 'a')
  t.assert_equal 'ok', outcome_raw(HttpSignatures.join(duplicate, good))
end

t.assert('signature: refusals', 'several signatures: one that is wrong is the error, also after one that is not verified') do
  bad = signed([['"@method"', 'POST']], label: 'bad')
  { 'unsupported' => signed([['"@query-param";name="a"', '1']], label: 'a'),
    'unknown_key' => signed([METHOD], 'keyid' => 'none', label: 'a') }.each do |reason, other|
    t.assert_equal "Unverified #{reason}", outcome_raw(other)
    t.assert_equal 'Invalid signature', outcome_raw(HttpSignatures.join(other, bad))
    t.assert_equal 'Invalid signature', outcome_raw(HttpSignatures.join(bad, other))
    answer = verify_raw(HttpSignatures.join(other, signed([METHOD], label: 'good')))
    t.assert_equal %w[ok good], [outcome(answer), answer['label']]
  end
  # none is wrong: the first one
  pair = [signed([METHOD], 'keyid' => 'none', label: 'a'), signed([['"@query-param";name="a"', '1']], label: 'b')]
  t.assert_equal 'Unverified unknown_key', outcome_raw(HttpSignatures.join(*pair))
  t.assert_equal 'Unverified unsupported', outcome_raw(HttpSignatures.join(*pair.reverse))
end

t.assert('signature: body', 'the digest that the signature covers is compared with the body') do
  rules = { 'components' => ['content-digest'] }
  verify = lambda do |body, digest, headers = {}, line: 'POST /a HTTP/1.1', policy: rules|
    outcome_raw(signed([['"content-digest"', digest]]).merge({ 'Content-Digest' => digest }, headers), line: line, body: body, **policy)
  end
  body = "a\0b\r\n" * 100
  digest = HttpSignatures.method(:content_digest)
  t.assert_equal 'ok', verify.call(body, digest.call(body, 'sha-256'))
  t.assert_equal 'ok', verify.call(body, digest.call(body, 'sha-512'))
  t.assert_equal 'ok', verify.call(body, digest.call(body, 'sha-512', 'sha-256'), line: 'PATCH /a HTTP/1.1')
  t.assert_equal 'ok', verify.call('', digest.call('', 'sha-256'))
  t.assert_equal 'ok', verify.call(nil, digest.call('', 'sha-256'), line: 'GET /a HTTP/1.1')
  chunked = body.scan(/.{1,120}/mn).map { |c| "#{c.bytesize.to_s(16)}\r\n#{c}\r\n" }.join + "0\r\n\r\n"
  t.assert_equal 'ok', verify.call(chunked, digest.call(body, 'sha-256'), { 'Transfer-Encoding' => 'chunked' })
  wrong = digest.call("#{body}.", 'sha-256')
  t.assert_equal 'Invalid digest', verify.call(body, wrong)
  t.assert_equal 'Invalid digest', verify.call(body, "#{digest.call(body, 'sha-512')}, #{wrong}")
  t.assert_equal 'Invalid digest', verify.call(body, "#{digest.call(body, 'sha-256').sub(':', '"').sub(/:\z/, '"')}")
  t.assert_equal 'Invalid digest', verify.call(body, 'unixsum=:YQ==:')
  t.assert_equal 'ok', verify.call(body, "unixsum=:YQ==:, #{digest.call(body, 'sha-256')}")
  t.assert_equal 'Invalid malformed', verify.call(body, 'sha-256=')
  # the policy does not ask for it: the field is only a value
  t.assert_equal 'ok', verify.call(body, wrong, policy: {})
end

t.assert('signature: body', 'a body that is not read, or in a temporary file') do
  digest = HttpSignatures.content_digest('abc', 'sha-256')
  headers = signed([['"content-digest"', digest]]).merge('Content-Digest' => digest)
  rules = { 'components' => ['content-digest'] }
  message = 'RuntimeError Nginx::Signature: the request body has not been read (mruby_enable_read_request_body on reads it)'
  t.assert_equal message, outcome_raw(headers, **rules, line: 'POST /unread/ HTTP/1.1', body: 'abc')
  t.assert_equal 'ok', outcome_raw(headers, line: 'POST /unread/ HTTP/1.1', body: 'abc')
  t.assert_equal 'Invalid too_large', outcome_raw(headers, **rules, line: 'POST /file/ HTTP/1.1', body: 'abc')
  large = 'a' * 100_000
  digest = HttpSignatures.content_digest(large, 'sha-256')
  t.assert_equal 'Invalid too_large', outcome_raw(signed([['"content-digest"', digest]]).merge('Content-Digest' => digest), **rules,
                                                  line: 'POST /a HTTP/1.1', body: large)
end

t.assert('signature: body', 'verify in a log handler: a body that nginx kept, and one that it passed on without keeping it') do
  body = 'hello'
  # Sends the body after nginx has begun to send the request to the upstream.
  # Returns the body that the upstream got, and what verify gave.
  ask = lambda do |location, digest, chunked|
    fields = signed([['"content-digest"', digest]]).merge(rules_header('components' => ['content-digest']), 'Content-Digest' => digest)
    fields = { 'Host' => 'a', 'Connection' => 'close' }.merge(chunked ? { 'Transfer-Encoding' => 'chunked' } : { 'Content-Length' => body.bytesize }, fields)
    logged = log_watcher
    Socket.tcp('127.0.0.1', 18200) do |s|
      s.write("POST #{location}a HTTP/1.1\r\n#{fields.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n")
      logged.call(location == '/streamed/' ? 'http request line: "POST /sink/a HTTP/1.' : "http request line: \"POST #{location}a HTTP/1.")
      s.write(chunked ? "#{body.bytesize.to_s(16)}\r\n#{body}\r\n0\r\n\r\n" : body)
      [s.read[/\r\n\r\n.*/m].include?(body), logged.call(/signature after the end: [^;]*/).sub('signature after the end: ', '')]
    end
  end
  empty = HttpSignatures.content_digest('', 'sha-256')
  good = HttpSignatures.content_digest(body, 'sha-256')
  not_kept = 'RuntimeError: Nginx::Signature: nginx did not keep the request body (proxy_request_buffering off)'
  [false, true].each do |chunked|
    t.assert_equal [true, 'ok'], ask.call('/logged/', good, chunked)
    t.assert_equal [true, 'Nginx::Signature::Invalid: the body is not that of Content-Digest'], ask.call('/logged/', empty, chunked)
    t.assert_equal [true, not_kept], ask.call('/streamed/', empty, chunked)
    t.assert_equal [true, not_kept], ask.call('/streamed/', good, chunked)
  end
end

# Sends a body to a location from which nginx goes on to another one, where
# verify runs in the content handler and in the log handler. Returns the size of
# the body that the upstream got, what verify gave in the content handler, and
# whether it gave the same in the log handler.
NOT_KEPT = 'RuntimeError Nginx::Signature: nginx did not keep the request body (it passed the body on or threw it away)'
def moved(version, path, body, digest, headers = {})
  fields = signed([['"content-digest"', digest]]).merge(rules_header('components' => ['content-digest']), 'Content-Digest' => digest, **headers)
  logged = log_watcher
  if version == '1.1' && body && body.bytesize < 100
    # one write, so that nginx has the whole body when it begins with it
    status, text = raw_request("POST #{path} HTTP/1.1", { 'Host' => 'a' }.merge(fields), body)
  else
    res = HttpVersions.request(version, 18274, path, method: 'POST', body: body, headers: fields)
    raise "#{path}: HTTP/#{res.version}" unless res.version == version

    status, text, size = res.code, res.body, res.headers['x-got']
  end
  raise "#{path}: #{status}" unless status == 200

  answer = JSON.parse(text)
  in_log = logged.call(/signature after the end: [^;]*/).delete_prefix('signature after the end: ')
  [size, outcome(answer), in_log == (answer['error'] ? "#{answer['error']}: #{answer['message']}" : 'ok')]
end

HttpVersions::VERSIONS.each do |version|
  t.assert('signature: body', "HTTP/#{version}: verify in the location that nginx went to after it passed the body on, or kept it") do
    # Larger than what nginx reads before it asks the upstream: the buffers of the
    # header and of the body, and over HTTP/2 the first window of the stream.
    body = 'b' * { '1.1' => 40_000, '2' => 100_000, '3' => 10_000 }[version]
    size = body.bytesize.to_s
    good = HttpSignatures.content_digest(body, 'sha-256')
    empty = HttpSignatures.content_digest('', 'sha-256')
    # with Content-Length, and without: chunked, or only the end of the stream
    without = { '1.1' => { 'Transfer-Encoding' => 'chunked' }, '2' => { 'Content-Length' => '' }, '3' => {} }[version]
    [{ 'Content-Length' => size }, without].each do |headers|
      # by a named location of error_page, and by X-Accel-Redirect
      %w[a accel].each do |by|
        t.assert_equal [size, NOT_KEPT, true], moved(version, "/passed_on/#{by}", body, empty, headers), [by, headers]
        t.assert_equal [size, NOT_KEPT, true], moved(version, "/passed_on/#{by}", body, good, headers), [by, headers]
        t.assert_equal [size, 'ok', true], moved(version, "/kept/#{by}", body, good, headers), [by, headers]
        t.assert_equal [size, 'Invalid digest', true], moved(version, "/kept/#{by}", body, empty, headers), [by, headers]
      end
    end
  end

  t.assert('signature: body', "HTTP/#{version}: verify in the location that nginx went to with a request without a body") do
    t.assert_equal ['0', 'ok', true], moved(version, '/passed_on/a', nil, HttpSignatures.content_digest('', 'sha-256'))
    t.assert_equal ['0', 'Invalid digest', true], moved(version, '/passed_on/a', nil, HttpSignatures.content_digest('a', 'sha-256'))
  end

  t.assert('signature: body', "HTTP/#{version}: verify in the location that nginx went to after it threw the body away") do
    # raw_request writes Content-Length itself
    length = version == '1.1' ? {} : { 'Content-Length' => '5' }
    good = moved(version, '/thrown_away/a', 'hello', HttpSignatures.content_digest('hello', 'sha-256'), length)
    empty = moved(version, '/thrown_away/a', 'hello', HttpSignatures.content_digest('', 'sha-256'), length)
    # Over HTTP/3, nginx throws nothing away before the next location reads it.
    t.assert_equal version == '3' ? [nil, 'ok', true] : [nil, NOT_KEPT, true], good
    t.assert_equal version == '3' ? [nil, 'Invalid digest', true] : [nil, NOT_KEPT, true], empty
  end
end

t.assert('signature: body', 'proxy_request_buffering off: a body that nginx has whole before it asks the upstream is kept') do
  ['hello', ''].each do |body|
    good = HttpSignatures.content_digest(body, 'sha-256')
    t.assert_equal [nil, 'ok', true], moved('1.1', '/passed_on/a', body, good), body
    t.assert_equal [nil, 'Invalid digest', true], moved('1.1', '/passed_on/a', body, HttpSignatures.content_digest('a', 'sha-256')), body
  end
end

t.assert('signature: body', 'a body is compared also after a script changed Content-Length') do
  { 'hello' => 'ok', 'other' => 'Invalid digest' }.each do |signed_body, expected|
    digest = HttpSignatures.content_digest(signed_body, 'sha-256')
    fields = signed([['"content-digest"', digest]]).merge(rules_header('components' => ['content-digest']), 'Content-Digest' => digest)
    # Content-Length is the last field, before and after the change.
    lines = { 'Host' => 'a', 'Connection' => 'close' }.merge(fields, 'Content-Length' => '5').map { |name, value| "#{name}: #{value}\r\n" }
    status, text = exchange(18200, "POST /length/a HTTP/1.1\r\n#{lines.join}\r\nhello")
    t.assert_equal [200, expected], [status, outcome(JSON.parse(text))]
    %w[2 3].each do |version|
      res = HttpVersions.request(version, 18274, '/length/a', method: 'POST', body: 'hello', headers: fields.merge('Content-Length' => '5'))
      t.assert_equal [version, 200, expected], [res.version, res.code, outcome(JSON.parse(res.body))]
    end
  end
end

t.assert('signature: rules', 'HTTPMessage.new names the argument that is missing or wrong') do
  build = ->(rules) { outcome_raw({}, **rules) }
  %w[algorithms authority components tag max_age].each do |name|
    t.assert_include build.call(name => nil), "ArgumentError missing keyword"
    t.assert_include build.call(name => nil), name
  end
  {
    { 'algorithms' => [] } => 'algorithms: must be', { 'algorithms' => 'ed25519' } => 'algorithms: must be',
    { 'algorithms' => ['EdDSA'] } => 'algorithms: EdDSA is not', { 'algorithms' => ['hmac-sha256'] } => 'algorithms: hmac-sha256 is not',
    { 'authority' => '' } => 'authority: must be', { 'authority' => [] } => 'authority: must be', { 'authority' => ['a', 1] } => 'authority: must be',
    { 'authority' => 'https://api.example.com' } => 'authority: must be', { 'authority' => 'api.example.com/' } => 'authority: must be',
    { 'authority' => 'api.example.com:' } => 'authority: must be',
    { 'components' => '@method' } => 'components: must be', { 'components' => ['X-A'] } => 'components: "X-A" is no field name',
    { 'components' => ['@status'] } => 'components: "@status" is no field name', { 'components' => ['x a'] } => 'components: "x a" is no field name',
    { 'components' => [''] } => 'components: "" is no field name', { 'tag' => '' } => 'tag: must be', { 'tag' => 1 } => 'tag: must be',
    { 'max_age' => 0 } => 'max_age: must be', { 'max_age' => 1.5 } => 'max_age: must be', { 'leeway' => -1 } => 'leeway: must be',
    { 'scheme' => 'ftp' } => 'scheme: must be'
  }.each do |rules, message|
    t.assert_include build.call(rules), "ArgumentError #{message}", rules.inspect
  end
end

t.assert('signature: rules', 'nginx does not start with a wrong rule, and a stream script cannot make one') do
  make = lambda do |code|
    "Nginx::Signature::HTTPMessage.new(#{code}, algorithms: [\"ed25519\"], authority: \"a.example\", components: [], tag: \"t\", max_age: 60)"
  end
  keys = "Nginx::Signature::Keys.load(\"#{KEYS}\")"
  http = ->(code) { nginx_t("http { mruby_init_code '#{code}'; }") }
  t.assert_include http.call(make.call(keys)), 'test is successful'
  t.assert_include http.call(make.call('"a"')), 'the keys must be an Nginx::Signature::Keys'
  t.assert_include http.call(make.call(keys).sub(', tag: "t"', '')), 'missing keyword: tag'
  t.assert_include http.call("Nginx::Signature::WebBotAuth.new({}, authority: :any)"), 'the agents must be a Hash'
  t.assert_include http.call("Nginx::Signature::WebBotAuth.new({ \"http://a.example\" => #{keys} }, authority: :any)"), 'starts with https://'
  t.assert_include http.call("Nginx::Signature::WebBotAuth.new({ \"https://a.example\" => 1 }, authority: :any)"), 'the keys of https://a.example must be'
  t.assert_include http.call("Nginx::Signature::WebBotAuth.new({ \"https://a.example\" => #{keys} })"), 'missing keyword: authority'
  t.assert_include http.call("#{make.call(keys)}.verify(1)"), 'the request must be an Nginx::Request'
  t.assert_include nginx_t("stream { mruby_stream_init_code '#{make.call(keys)}'; }"), 'in http {} only'
end

# Acceptance test 13
AGENT_A = 'https://a.agent.example'
AGENT_B = 'https://b.agent.example'
B_KEY = new_key.call('Ed25519')
AGENTS = { AGENT_A => jwks_file('a.jwks', ED_KEY.jwk), AGENT_B => jwks_file('b.jwks', B_KEY.jwk) }.freeze
AGENT_RULES = { 'keys' => nil, 'algorithms' => nil, 'components' => nil, 'tag' => nil, 'max_age' => nil, 'agents' => AGENTS,
                'authority' => 'api.example.com' }.freeze

# The fields of a request that an agent signs. field is the text of
# Signature-Agent, component the identifier and the value that are signed.
def agent_signed(key: ED_KEY, agent: AGENT_A, label: 'sig1', components: [AUTHORITY], component: nil, field: nil, **members)
  component ||= ["\"signature-agent\";key=\"#{label}\"", "\"#{agent}\""]
  members = { 'tag' => 'web-bot-auth', 'keyid' => key.thumbprint, 'expires' => CLOCK + 60 }.merge(members)
  signed(components + [component].reject(&:empty?), key: key, label: label, **members).merge('Signature-Agent' => field || "#{label}=\"#{agent}\"")
end

t.assert('signature: agents', 'both forms of Signature-Agent give the agent') do
  answer = verify_raw(agent_signed, **AGENT_RULES)
  t.assert_equal ['ok', AGENT_A, ED_KEY.thumbprint, 'web-bot-auth', ['@authority', 'signature-agent;key="sig1"']],
                 [outcome(answer), answer['agent'], answer['keyid'], answer['tag'], answer['components']]
  string = ->(agent) { { component: ['"signature-agent"', "\"#{agent}\""], field: "\"#{agent}\"" } }
  answer = verify_raw(agent_signed(key: B_KEY, agent: AGENT_B, **string.call(AGENT_B)), **AGENT_RULES)
  t.assert_equal ['ok', AGENT_B], [outcome(answer), answer['agent']]
  # the members of other signatures do not matter
  answer = verify_raw(agent_signed(field: "other=1, sig1=\"#{AGENT_A}\", sig2=\"#{AGENT_B}\""), **AGENT_RULES)
  t.assert_equal ['ok', AGENT_A], [outcome(answer), answer['agent']]
  # the oldest signature that is accepted by default
  t.assert_equal 'ok', outcome_raw(agent_signed('created' => CLOCK - 86_409), **AGENT_RULES)
  t.assert_equal 'Invalid expired', outcome_raw(agent_signed('created' => CLOCK - 86_410), **AGENT_RULES)
end

t.assert('signature: agents', 'an agent that is not known, or not covered, and the key of another agent') do
  t.assert_equal 'Unverified unknown_agent', outcome_raw(agent_signed(agent: 'https://c.agent.example'), **AGENT_RULES)
  t.assert_equal 'Unverified unknown_agent', outcome_raw(agent_signed(agent: "#{AGENT_A}/"), **AGENT_RULES)
  t.assert_equal 'Unverified unknown_key', outcome_raw(agent_signed(agent: AGENT_B), **AGENT_RULES)
  t.assert_equal 'Unverified unknown_key', outcome_raw(agent_signed('keyid' => 'ed'), **AGENT_RULES)
  t.assert_equal 'Invalid signature', outcome_raw(agent_signed('keyid' => B_KEY.thumbprint, agent: AGENT_B), **AGENT_RULES)
  t.assert_equal 'Invalid coverage', outcome_raw(agent_signed(component: []), **AGENT_RULES)
  t.assert_equal 'Invalid coverage', outcome_raw(agent_signed.reject { |name, _| name == 'Signature-Agent' }, **AGENT_RULES)
  # An algorithm that is not accepted says nothing about an agent that is not
  # known: its request is not refused for it.
  t.assert_equal 'Unverified unknown_agent',
                 outcome_raw(agent_signed(agent: 'https://c.agent.example', 'alg' => 'ecdsa-p256-sha256'), **AGENT_RULES)
  # the thumbprint of the Ed25519 key of RFC 9421, whose private part is public
  t.assert_equal 'Invalid key', outcome_raw(agent_signed('keyid' => 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U'), **AGENT_RULES)
  # the member of another label, the whole field when it is a dictionary, a
  # member that is no String, and one with a parameter
  other = { component: ['"signature-agent";key="sig2"', "\"#{AGENT_A}\""], field: "sig1=\"#{AGENT_A}\", sig2=\"#{AGENT_A}\"" }
  t.assert_equal 'Invalid coverage', outcome_raw(agent_signed(**other), **AGENT_RULES)
  t.assert_equal 'Invalid coverage', outcome_raw(agent_signed(component: ['"signature-agent"', "sig1=\"#{AGENT_A}\""]), **AGENT_RULES)
  [':YQ==:', 'a', "\"#{AGENT_A}\";a", "(\"#{AGENT_A}\")"].each do |value|
    refused = agent_signed(component: ['"signature-agent";key="sig1"', value], field: "sig1=#{value}")
    t.assert_equal 'Invalid coverage', outcome_raw(refused, **AGENT_RULES), value
  end
  # a change of the agent after the signature
  t.assert_equal 'Invalid signature', outcome_raw(agent_signed('keyid' => B_KEY.thumbprint).merge('Signature-Agent' => "sig1=\"#{AGENT_B}\""), **AGENT_RULES)
end

t.assert('signature: agents', 'what a signature of an agent needs besides') do
  t.assert_equal 'Invalid malformed', outcome_raw(agent_signed('expires' => nil), **AGENT_RULES)
  t.assert_equal 'Invalid malformed', outcome_raw(agent_signed('keyid' => nil), **AGENT_RULES)
  t.assert_equal 'Invalid algorithm', outcome_raw(agent_signed('alg' => 'ecdsa-p256-sha256'), **AGENT_RULES)
  t.assert_equal 'Invalid missing', outcome_raw(agent_signed('tag' => TAG), **AGENT_RULES)
  t.assert_equal 'Invalid coverage', outcome_raw(agent_signed(components: [METHOD]), **AGENT_RULES)
  t.assert_equal 'Invalid authority', outcome_raw(agent_signed(components: [['"@authority"', 'other.example']]), **AGENT_RULES, host: 'other.example')
  t.assert_equal 'Invalid expired', outcome_raw(agent_signed('expires' => CLOCK - 10), **AGENT_RULES)
end

t.assert('signature: agents', 'the id of a key is its thumbprint, for each type of key') do
  { P256_KEY => 'ecdsa-p256-sha256', P384_KEY => 'ecdsa-p384-sha384', RSA_KEY => 'rsa-pss-sha512' }.each do |key, algorithm|
    file = jwks_file("#{key.kid}.jwks", key.jwk('kid' => 'else'))
    pem = File.join(SignatureTokens.dir, "#{key.kid}.pub")
    File.write(pem, key.pem)
    members = { 'created' => CLOCK, 'expires' => CLOCK + 60, 'keyid' => key.thumbprint, 'tag' => 'web-bot-auth' }
    headers = signed([AUTHORITY, ['"signature-agent"', "\"#{AGENT_A}\""]], key: key, algorithm: algorithm, **members).merge('Signature-Agent' => "\"#{AGENT_A}\"")
    [file, pem].each do |path|
      t.assert_equal 'ok', outcome_raw(headers, **AGENT_RULES.merge('agents' => { AGENT_A => path }, 'algorithms' => [algorithm])), "#{algorithm} #{path}"
    end
  end
end

t.assert('signature: agents', 'nbf and exp of a key one second inside and outside of the leeway') do
  at = lambda do |members, rules = AGENT_RULES|
    file = jwks_file("a#{members.hash}.jwks", ED_KEY.jwk(members))
    rules.key?('agents') ? outcome_raw(agent_signed, **rules.merge('agents' => { AGENT_A => file })) : outcome_raw(signed([METHOD]), 'keys' => file)
  end
  t.assert_equal 'ok', at.call('nbf' => CLOCK + 10, 'exp' => CLOCK - 9)
  t.assert_equal 'Unverified unknown_key', at.call('nbf' => CLOCK + 11)
  t.assert_equal 'Unverified unknown_key', at.call('exp' => CLOCK - 10)
  t.assert_equal 'ok', at.call('nbf' => CLOCK + 0.5, 'exp' => CLOCK + 0.5)
  t.assert_equal 'Unverified unknown_key', at.call('nbf' => CLOCK.to_s)
  t.assert_equal 'Unverified unknown_key', at.call('exp' => [CLOCK + 60])
  # RFC 7517 has no such members, and only WebBotAuth reads them
  t.assert_equal 'ok', at.call({ 'exp' => CLOCK - 10 }, {})
end

# The set of a RemoteKeys, which /_remote/NAME gives, and whether it was fetched
# since the last time. An earlier run in the same directory has left its sets.
FileUtils.rm_rf(html_path('signature_remote'))
def remote_set(name, *jwks)
  FileUtils.mkdir_p(html_path('signature_remote'))
  File.write(html_path("signature_remote/#{name}"), JSON.generate('keys' => jwks))
end

def fetched?(name)
  raw_request("GET /_fetched/#{name} HTTP/1.1", { 'Host' => 'a' })[1] == 'true'
end

t.assert('signature: remote keys', 'a partner: the set is fetched when there is none, and when no key has the keyid') do
  rules = { 'keys' => '/_remote/partner', 'algorithms' => ['ed25519'], 'components' => ['content-digest'] }
  body = 'hello'
  digest = HttpSignatures.content_digest(body, 'sha-256')
  post = ->(**members) { signed([['"content-digest"', digest]], **members).merge('Content-Digest' => digest) }
  ask = ->(headers, sent = body) { verify_raw(headers, **rules, line: 'POST /a HTTP/1.1', body: sent) }
  answer = ask.call(post.call)
  t.assert_equal ['Unavailable no_keys', 'there are no keys to verify with', true], [outcome(answer), answer['message'], fetched?('partner')]
  remote_set('partner', ED_KEY.jwk)
  # the body is compared after the wait for the keys
  t.assert_equal 'ok', outcome(ask.call(post.call))
  t.assert_equal true, fetched?('partner')
  t.assert_equal 'Invalid digest', outcome(ask.call(post.call, 'hellO'))
  t.assert_equal 'Invalid signature', outcome(ask.call(post.call(key: OTHER_KEY, 'keyid' => 'ed')))
  answer = ask.call(post.call('keyid' => nil))
  t.assert_equal ['ok', 'ed', false], [outcome(answer), answer['keyid'], fetched?('partner')]
  t.assert_equal 'Unverified unknown_key', outcome(ask.call(post.call(key: OTHER_KEY)))
  remote_set('partner', ED_KEY.jwk, OTHER_KEY.jwk)
  # not again so soon
  t.assert_equal 'Unverified unknown_key', outcome(ask.call(post.call(key: OTHER_KEY)))
  t.assert_equal true, fetched?('partner')
  answer = ask.call(post.call(key: OTHER_KEY))
  t.assert_equal ['ok', 'other', true], [outcome(answer), answer['keyid'], fetched?('partner')]
end

t.assert('signature: remote keys', 'an agent: the set is fetched when no key of now has the thumbprint') do
  rules = AGENT_RULES.merge('agents' => { AGENT_A => '/_remote/agent', AGENT_B => AGENTS[AGENT_B] })
  ask = ->(headers) { verify_raw(headers, **rules) }
  # An agent that is not known, and the keys of another one, fetch nothing.
  t.assert_equal 'Unverified unknown_agent', outcome(ask.call(agent_signed(agent: 'https://c.agent.example')))
  t.assert_equal 'ok', outcome(ask.call(agent_signed(key: B_KEY, agent: AGENT_B)))
  t.assert_equal 'Unverified unknown_key', outcome(ask.call(agent_signed(agent: AGENT_B)))
  t.assert_equal false, fetched?('agent')
  t.assert_equal 'Unavailable no_keys', outcome(ask.call(agent_signed))
  t.assert_equal true, fetched?('agent')
  # the kid of the set does not count
  remote_set('agent', ED_KEY.jwk('kid' => 'else'))
  answer = ask.call(agent_signed)
  t.assert_equal ['ok', AGENT_A, ED_KEY.thumbprint], [outcome(answer), answer['agent'], answer['keyid']]
  t.assert_equal true, fetched?('agent')
  t.assert_equal 'Invalid signature', outcome(ask.call(agent_signed(key: B_KEY, 'keyid' => ED_KEY.thumbprint)))
  t.assert_equal 'ok', outcome(ask.call(agent_signed))
  t.assert_equal false, fetched?('agent')
  # a new key, and the same key with another time
  remote_set('agent', ED_KEY.jwk('exp' => CLOCK - 60), OTHER_KEY.jwk)
  t.assert_equal 'ok', outcome(ask.call(agent_signed(key: OTHER_KEY)))
  t.assert_equal true, fetched?('agent')
  remote_set('agent', ED_KEY.jwk('exp' => CLOCK + 60), OTHER_KEY.jwk)
  t.assert_equal 'ok', outcome(ask.call(agent_signed))
  t.assert_equal true, fetched?('agent')
end

t.assert('signature: agents', 'the limit of an agent counts the requests with a good signature only') do
  File.write(html_path('signature_agent_a.jwks'), JSON.generate('keys' => [ED_KEY.jwk]))
  File.write(html_path('signature_agent_b.jwks'), JSON.generate('keys' => [B_KEY.jwk]))
  now = Time.now.to_i
  www = [['"@authority"', 'www.example.com']]
  signed_by = ->(key, agent, members = {}) { agent_signed(key: key, agent: agent, components: www, 'created' => now, 'expires' => now + 300, **members) }
  ask = ->(headers = {}) { raw_request('GET / HTTP/1.1', { 'Host' => 'www.example.com' }.merge(headers), nil, 18281) }
  a = signed_by.call(ED_KEY, AGENT_A)
  # a refused signature counts for no limit
  t.assert_equal 403, ask.call(a.merge('Signature' => a['Signature'].sub(/=:.{4}/, '=:AAAA')))[0]
  t.assert_equal 403, ask.call(signed_by.call(ED_KEY, AGENT_A, 'expires' => now - 60))[0]
  # a signature that is not verified does not make the request one of an agent
  t.assert_equal [200, 'agent='], ask.call(signed_by.call(ED_KEY, AGENT_B))
  t.assert_equal 503, ask.call(signed_by.call(ED_KEY, 'https://c.agent.example'))[0]
  t.assert_equal 503, ask.call[0]
  t.assert_equal 503, ask.call('Signature-Agent' => "sig1=\"#{AGENT_A}\"")[0]
  t.assert_equal [200, "agent=#{AGENT_A}"], ask.call(a)
  t.assert_equal 503, ask.call(a)[0]
  t.assert_equal [200, "agent=#{AGENT_B}"], ask.call(signed_by.call(B_KEY, AGENT_B))
end

t.assert('signature: agents', 'two locations of a worker each have the rules of their own name') do
  now = Time.now.to_i
  ask = lambda do |name|
    fields = agent_signed(components: [['"@authority"', name]], 'created' => now, 'expires' => now + 300)
    raw_request('GET /other/ HTTP/1.1', { 'Host' => name }.merge(fields), nil, 18281)
  end
  # / has had its requests for www.example.com
  t.assert_equal [200, "agent=#{AGENT_A}"], ask.call('other.example.com')
  t.assert_equal [200, 'agent=authority'], ask.call('www.example.com')
end

# Acceptance test 14. nginx itself writes each header of a request to the error
# log at the level debug, so the case looks at the other lines.
t.assert('signature: log', 'a refusal writes its reason, and nothing of the signature or the key') do
  kid = 'keyid0123456789'
  nonce = 'nonce0123456789'
  file = jwks_file('access.jwks', ED_KEY.jwk('kid' => kid))
  now = Time.now.to_i
  make = lambda do |path, members = {}, components = []|
    signed([METHOD, ['"@target-uri"', "http://api.example.com#{path}"]] + components, 'created' => now, 'keyid' => kid, 'nonce' => nonce, **members)
  end
  refusals = {
    'signature' => ->(path) { make.call("#{path}x") }, 'expired' => ->(path) { make.call(path, 'created' => now - 3600) },
    'not_yet_valid' => ->(path) { make.call(path, 'created' => now + 3600) }, 'unknown_key' => ->(path) { make.call(path, 'keyid' => "#{kid}x") },
    'algorithm' => ->(path) { make.call(path, 'alg' => "#{kid}x") }, 'malformed' => ->(path) { make.call(path, 'created' => kid) },
    'coverage' => ->(path) { make.call(path, {}, [["\"#{kid}\"", '']]) }, 'unsupported' => ->(path) { make.call(path, {}, [["\"@#{kid}\"", '']]) },
    'too_large' => ->(path) { make.call(path, 'pad' => nonce * 600) }, 'missing' => ->(path) { make.call(path, 'tag' => kid) }
  }
  get = ->(path, headers) { raw_request("GET #{path} HTTP/1.1", { 'Host' => 'api.example.com', 'X-Keys' => file }.merge(headers)) }
  t.assert_equal [200, kid], get.call('/access/a', make.call('/access/a'))
  refusals.each do |reason, request|
    headers = %w[/access/a /unrescued/a].map { |path| request.call(path) }
    size = File.size(HTTP_MESSAGE_LOG)
    res = get.call('/access/a', headers[0])
    unrescued = get.call('/unrescued/a', headers[1])
    lines = File.binread(HTTP_MESSAGE_LOG, nil, size).lines.reject { |line| line.include?(' [debug] ') }.join
    t.assert_equal [403, 500], [res[0], unrescued[0]], reason
    t.assert_include lines, "request refused: #{reason}: "
    unverified = %w[unknown_key unsupported].include?(reason)
    t.assert_include lines, "#<Nginx::Signature::#{unverified ? 'Unverified' : 'Invalid'}: "
    secrets = [kid, nonce, "#{now - 3600}", "#{now + 3600}", 'error:0'] + headers.flat_map { |h| h['Signature'].scan(/[^:]{12}/) }
    secrets.uniq.each do |secret|
      t.assert_false lines.include?(secret), "#{reason}: the log holds #{secret}"
      t.assert_false (res[1] + unrescued[1]).include?(secret), "#{reason}: the answer holds #{secret}"
    end
  end
end

t.report
