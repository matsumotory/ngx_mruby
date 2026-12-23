# frozen_string_literal: true

# The published test vectors for Nginx::Signature (mrbgems/signature): the
# examples of RFC 7515, 7638, 8037, 9421 and 9530 and of the draft of Web Bot
# Auth, Wycheproof, and the suite of the HTTP working group for Structured
# Fields (CRuby 3.0 or later).
# docs/test/README.md, "Published vectors for Nginx::Signature".
#
#   ruby test/signature/vectors.rb [MRUBY]
#
# MRUBY is the mruby command of a build of this checkout, which holds the gem
# (default: mruby/build/host/bin/mruby); no nginx runs. The script downloads
# each file of FILES to a temporary directory, compares its SHA-256, and gives
# the cases to test/signature/vectors_mruby.rb, and those for Structured Fields
# to test/signature/random_inputs.c, which it builds with AddressSanitizer and
# UndefinedBehaviorSanitizer (CC names another compiler than cc). No vector is
# in the repository, and test.sh does not run this script, because the suite needs no
# site for its cases. When a site cannot be reached, it says so and exits with
# 0; a file with another SHA-256 or a case with another result exits with 1.
#
# SIGNATURE_VECTORS_DIR names a directory with the files already downloaded.

require 'digest'
require 'json'
require 'net/http'
require 'open3'
require 'tmpdir'
require 'uri'

WYCHEPROOF = 'https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/'
FIELDS = 'https://raw.githubusercontent.com/httpwg/structured-field-tests/d2631437ac370a3a231be9f1d71aa8bfbf91a007/'
WEB_BOT_AUTH = 'draft-ietf-webbotauth-httpsig-protocol-01'
FILES = {
  **{
    'rfc7515.txt' => 'ecbf84674118e62526511c1237e1deaa86aada86d25b247623a2a7e04ae62e40',
    'rfc7638.txt' => '98b29ab9652070e6a5fec748d43e221bbedc66b6b22e05903fb5366c04ef3110',
    'rfc8037.txt' => 'f14347f9d8eead78ef6e7a1ea3d795d35d664033095a76a80fcd567904aaedaa',
    'rfc9421.txt' => '612655786bf4293bfc486e4177571467fbb3de6e6f0eea90cb74c346a34fdf3c',
    'rfc9530.txt' => '544dbb7d9afceafa8c9931d9924ca6cff2b4807274166d7ed2483342ef2cdd6a'
  }.to_h { |name, sha256| [name, ["https://www.rfc-editor.org/rfc/#{name}", sha256]] },
  "#{WEB_BOT_AUTH}.txt" => ["https://www.ietf.org/archive/id/#{WEB_BOT_AUTH}.txt",
                            '28d85996810063563cd3fd65611275b2b118d7dbc68d380bc51c24b180ba1193'],
  **{
    'ecdsa_secp256r1_sha256_p1363_test.json' => 'c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986',
    'ecdsa_secp384r1_sha384_p1363_test.json' => 'e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be',
    'ecdsa_secp521r1_sha512_p1363_test.json' => 'd294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840',
    'ed25519_test.json' => 'ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3',
    'json_web_key_test.json' => 'be983255bce26406f97020ec5458b33930a90d5f868e604fcd569c300aba2862',
    'json_web_signature_test.json' => '8e687a06fe8359f4ec51480f1a9f73c8faebd6f4c01b818b843b44eee54fd5d9',
    'rsa_pss_2048_sha256_mgf1_32_test.json' => '7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c',
    'rsa_signature_2048_sha256_test.json' => '94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393'
  }.to_h { |name, sha256| [name, [WYCHEPROOF + name, sha256]] },
  **{
    'binary.json' => '653da96a89c829c7c8f18ce05c315a9b622e1b7c9f140a52d23c02163fbed4ab',
    'boolean.json' => '0413a8dd07dae5a794e9c968cce11dd913d448892a6ff0b102c6530fa4b9446f',
    'date.json' => '187b13bc54e017a26a18fe0270792fc2b9a3819faac3cfbc7490c38d8a7653b3',
    'dictionary.json' => '3e7626a312b6463bbbf6d4cface0492e8880029b33bbdcf0c5691c137862059a',
    'display-string.json' => '819283e6992e3040c377417c2a2e2e7bff3aa480eb2f1a9db66b27c865529169',
    'examples.json' => 'f180e525adcb8bf0199e6fdae3e915e030aef28529de138ad2967d2115fd6835',
    'item.json' => '6104e2be2fdc269071973a577ae5460e55c25e40ee138a064a3dabcacf9d99a0',
    'key-generated.json' => '7cf177687eadfa15e8aafe158788348e067dbadc675987823a2a08a414ebeafc',
    'large-generated.json' => 'ade790e9425083bb8e8f5082a6c0b7565877feefdd59d37ed76b4dbfab14d3c4',
    'list.json' => 'd8d21cac1f5814363a5cfe56b1bd80963bce36cacbb0c1a59d59c14ae7622ba7',
    'listlist.json' => '82b961c02b55753d122a8f72bffde93d178575f03a43154818afb73091f688cf',
    'number-generated.json' => '32b672b3cc61bc0b26d9d7da4b2d86508e05bab029bfce43a65afc8fd355c922',
    'number.json' => '2f48ca6756431007f97b50c74fe7ac189cdb30f0f99284bc7f9fff131aee7064',
    'param-dict.json' => 'dd49405593566b7d926827ffd5c8119a3402718c5df299d5c853950db6923a0e',
    'param-list.json' => '034a73075120ec0d9c79c4b4fd7533aa1d23f353ae5fe93f9c1683c7f0e57a1e',
    'param-listlist.json' => 'fde5860376f2be0d2d497fb2e2c5a36ee2bdace0ecfc511ba474ec14e6852321',
    'string-generated.json' => '99c4d3dac05e0452a0b8bee2b6b1d78898cfb6ccda2cc34aa6d1fcf1dfd2864a',
    'string.json' => '247080f284048c5931c49e6b63064fd3caa49e737b565084b5efa3ccace33137',
    'token-generated.json' => '33f8cb0f15958126f682608efb99eea8214ce92a04d5fb56999c3c5f01046439',
    'token.json' => '9fd251e8ac0cb3ef71533b6063affb09c6faef1cdefa9568ce8c94a0041381ef'
  }.to_h { |name, sha256| [name, [FIELDS + name, sha256]] }
}.freeze

# The files of signatures over bytes, with their algorithm.
RAW = { 'ecdsa_secp256r1_sha256_p1363_test.json' => 'ES256', 'ecdsa_secp384r1_sha384_p1363_test.json' => 'ES384',
        'ecdsa_secp521r1_sha512_p1363_test.json' => 'ES512', 'ed25519_test.json' => 'Ed25519',
        'rsa_pss_2048_sha256_mgf1_32_test.json' => 'PS256', 'rsa_signature_2048_sha256_test.json' => 'RS256' }.freeze

# The cases of Wycheproof whose result differs, by file and tcId, with the
# reason.
DIFFERENT = {
  'json_web_signature_test.json' => {
    **[259, 264, 268, 272, 320, 325].to_h { |id| [id, ['refused', 'an empty payload is a JWS and no JWT']] },
    **[346, 350].to_h { |id| [id, ['refused', 'the JWK has "alg": "PS256", and the token PS384']] },
    **[347, 351].to_h { |id| [id, ['refused', 'the JWK has "alg": "ES521", which is no algorithm of JOSE']] }
  },
  'json_web_key_test.json' => {
    7 => ['accepted', 'an RSA key with the weakness ROCA is not looked for']
  }
}.freeze

class Unreachable < StandardError; end

def fetch(url, redirects = 3)
  uri = URI(url)
  response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 20, read_timeout: 60) { |h| h.get(uri.request_uri) }
  case response
  when Net::HTTPSuccess then response.body
  when Net::HTTPRedirection
    raise Unreachable, "#{url}: too many redirects" if redirects.zero?

    fetch(URI.join(url, response['location']).to_s, redirects - 1)
  else raise Unreachable, "#{url}: #{response.code}"
  end
rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError => e
  raise Unreachable, "#{url}: #{e.message}"
end

def files
  FILES.to_h do |name, (url, sha256)|
    dir = ENV['SIGNATURE_VECTORS_DIR']
    text = dir ? File.binread(File.join(dir, name)) : fetch(url)
    actual = Digest::SHA256.hexdigest(text)
    abort "#{name}: SHA-256 #{actual}, expected #{sha256}" unless actual == sha256
    [name, text]
  end
end

# A section of an RFC without the lines between its pages.
def section(text, from, to)
  body = text.gsub(/\n+[^\n]*\[Page \d+\]\n\f?\n?(?:RFC|Internet-Draft)[^\n]*\n+/, "\n")
  start = body.index(/^#{Regexp.escape(from)}/)
  body[start...body.index(/^#{Regexp.escape(to)}/, start)]
end

# The compact form in a section, which breaks it over lines for display.
def compact(text)
  blocks = text.scan(/^ +[\w.-]+\n(?: +[\w.-]+\n)*/).map { |block| block.delete(" \n") }
  blocks.select { |block| block.start_with?('ey') && block.count('.') == 2 }.last
end

# The public members of the JWK in a section.
def jwk(text)
  JSON.parse(text[/\{\s*"kty".*?\}/m].gsub(/\s+/, '')).slice('kty', 'crv', 'n', 'e', 'x', 'y')
end

def rfc_cases(files)
  rfc7515 = ->(from, to) { section(files['rfc7515.txt'], from, to) }
  rs256 = rfc7515.call('A.2.1.', 'A.2.2.')
  es256 = rfc7515.call('A.3.1.', 'A.3.2.')
  es512 = rfc7515.call('A.4.1.', 'A.4.2.')
  key = jwk(es256)
  claims = { 'claims' => { 'iss' => 'joe', 'exp' => 1_300_819_380, 'http://example.com/is_root' => true } }
  rfc8037 = files['rfc8037.txt']
  eddsa = compact(section(rfc8037, 'A.4.', 'A.5.'))
  now = 1_300_819_379
  [
    ['RFC 7515, A.1 (HS256)', key, compact(rfc7515.call('A.1.1.', 'A.1.2.')), now, 'algorithm'],
    ['RFC 7515, A.2 (RS256)', jwk(rs256), compact(rs256), now, claims],
    ['RFC 7515, A.2, after exp', jwk(rs256), compact(rs256), now + 61, 'expired'],
    ['RFC 7515, A.3 (ES256)', key, compact(es256), now, claims],
    ['RFC 7515, A.4 (ES512)', jwk(es512), compact(es512), nil, { 'payload' => 'Payload' }],
    ['RFC 7515, A.5 (none)', key, compact(rfc7515.call('A.5.', 'A.6.')), now, 'algorithm'],
    # its alg is none, which is refused before crit
    ['RFC 7515, E (crit, none)', key, compact(rfc7515.call('Appendix E.', 'Appendix F.')), now, 'algorithm'],
    ['RFC 8037, A.4 (EdDSA)', jwk(section(rfc8037, 'A.2.', 'A.3.')), eddsa, nil, { 'payload' => 'Example of Ed25519 signing' }],
    ['RFC 8037, A.5 (EdDSA)', jwk(section(rfc8037, 'A.2.', 'A.3.')), compact(section(rfc8037, 'A.5.', 'A.6.')), nil,
     { 'payload' => 'Example of Ed25519 signing' }]
  ].map do |name, public_key, token, time, expected|
    { 'name' => name, 'keys' => JSON.generate(public_key), 'jws' => token, 'now' => time, 'expected' => expected }
  end
end

# Joins the lines that RFC 8792 folds with a backslash.
def unfold(text)
  text.gsub(/\\\n */, '')
end

# The fields of the message in a section, the last value of each name.
def fields(text)
  text.scan(/^ *([A-Z][A-Za-z-]+): (.+)$/).to_h { |name, value| [name.downcase, value] }
end

# RFC 7638 (section 3.1), RFC 8037 (A.3), RFC 9421 (B.2), RFC 9530 (D) and the
# draft of Web Bot Auth (E), whose signatures are of the request and with the
# keys of RFC 9421.
def message_cases(files)
  rfc9421 = ->(from, to) { unfold(section(files['rfc9421.txt'], from, to)) }
  request = rfc9421.call('B.2.  Test', 'B.2.1.')[/POST .*?\{"hello": "world"\}/m]
  message = { 'headers' => fields(request), 'body' => request.lines.last.strip, 'target' => request[/POST (\S+)/, 1] }
  rsa = jwk(rfc9421.call('B.1.2.', 'B.1.3.'))
  ed25519 = jwk(rfc9421.call('B.1.4.', 'B.1.5.'))
  other = jwk(section(files['rfc8037.txt'], 'A.2.', 'A.3.'))
  verify = lambda do |name, key, text, now, expected, extra = {}|
    { 'name' => name, 'keys' => JSON.generate(key), 'now' => now, 'expected' => expected,
      'request' => message.merge('headers' => message['headers'].merge(fields(text))) }.merge(extra)
  end
  created = 1_618_884_473
  pss = { 'algorithm' => 'rsa-pss-sha512', 'agent' => nil }
  eddsa = { 'algorithm' => 'ed25519', 'agent' => nil }
  named = ->(key, kid) { key.merge('kid' => kid) }
  cases = [
    verify.call('RFC 9421, B.2.1', named.call(rsa, 'test-key-rsa-pss'), rfc9421.call('B.2.1.', 'B.2.2.'), created, pss),
    # it covers a component of section 2.2.8, which is not supported
    verify.call('RFC 9421, B.2.2', named.call(rsa, 'test-key-rsa-pss'), rfc9421.call('B.2.2.', 'B.2.3.'), created, 'unsupported'),
    verify.call('RFC 9421, B.2.3', named.call(rsa, 'test-key-rsa-pss'), rfc9421.call('B.2.3.', 'B.2.4.'), created, pss,
                'components' => %w[@method @path @query @authority date content-type content-digest]),
    verify.call('RFC 9421, B.2.6', named.call(ed25519, 'test-key-ed25519'), rfc9421.call('B.2.6.', 'B.3.'), created, eddsa),
    verify.call('RFC 9421, B.2.6, another key', named.call(other, 'test-key-ed25519'), rfc9421.call('B.2.6.', 'B.3.'), created, 'signature'),
    verify.call('RFC 9421, B.2.6, too old', named.call(ed25519, 'test-key-ed25519'), rfc9421.call('B.2.6.', 'B.3.'), created + 3610, 'expired')
  ]
  { 'E.1.1.' => [rsa, 'E.1.2.', pss], 'E.1.2.' => [rsa, 'E.2.  ', pss], 'E.2.1.' => [ed25519, 'E.2.2.', eddsa],
    'E.2.2.' => [ed25519, 'E.2.3.', eddsa] }.each do |from, (key, to, expected)|
    text = unfold(section(files["#{WEB_BOT_AUTH}.txt"], from, to))
    agent = 'https://signature-agent.test'
    name = "Web Bot Auth, #{from.chomp('.')}"
    cases << verify.call(name, key, text, 1_735_689_600, expected.merge('agent' => agent), 'agent' => agent)
    # anyone can sign with the keys of RFC 9421, so the class refuses them
    cases << verify.call("#{name}, a published key", key, text, 1_735_689_600, 'key', 'agent' => agent, 'refuse_published' => true)
  end

  digests = unfold(section(files['rfc9530.txt'], 'Appendix D.', 'Appendix E.')).scan(/^ *([\w-]+) - +(:\S+:)$/)
  digests += [%w[sha-256 sha-512].map { |name| [name, digests.to_h[name]] }.flatten]
  digests.each do |name, value, *rest|
    field = [[name, value], rest].reject(&:empty?).map { |pair| pair.join('=') }.join(', ')
    expected = %w[sha-256 sha-512].include?(name) ? { 'digest' => true } : 'digest'
    cases << { 'name' => "RFC 9530, D (#{name})", 'digest' => { 'headers' => { 'content-digest' => field }, 'body' => '{"hello": "world"}' },
               'expected' => expected }
  end

  rfc7638 = section(files['rfc7638.txt'], '3.1.  Example', '3.2.')
  rfc8037 = files['rfc8037.txt']
  { 'RFC 7638, 3.1' => [rfc7638, rfc7638, 'rsa-v1_5-sha256'],
    'RFC 8037, A.3' => [section(rfc8037, 'A.2.', 'A.3.'), section(rfc8037, 'A.3.', 'A.4.'), 'ed25519'] }.each do |name, (key, text, algorithm)|
    thumbprint = text.scan(/(?<![\w-])[\w-]{43}(?![\w-])/).last
    call = { 'keys' => JSON.generate(jwk(key)), 'algorithm' => algorithm }
    # The key is found by it, and then the signature is not one.
    cases << call.merge('name' => name, 'thumbprint' => thumbprint, 'expected' => 'signature')
    cases << call.merge('name' => "#{name}, another one", 'thumbprint' => thumbprint.tr('A-Za-z', 'B-ZAb-za'), 'expected' => 'unknown_key')
  end
  cases
end

# The suite for Structured Fields. The gem reads Dictionaries and Items. A List
# with one member has the syntax of a member of a Dictionary, which is how the
# suite's tests of Inner Lists run here; the other Lists do not run.
def field_cases(files)
  files.select { |_, text| text.start_with?('[') }.flat_map do |file, text|
    JSON.parse(text, max_nesting: false).filter_map do |test|
      raw = test['raw'].join(', ')
      canonical = (test['canonical'] || test['raw']).join(', ')
      expected = test['expected']
      if test['header_type'] == 'list'
        next { 'file' => file, 'skipped' => true } unless test['must_fail'] ? !raw.include?(',') : expected.size == 1

        raw = "a=#{raw.sub(/\A +/, '')}"
        # true has no text in a Dictionary
        canonical = "a=#{canonical}".sub(/\Aa=\?1(?=;|\z)/, 'a')
      end
      value = expected[0]['value'] if test['header_type'] == 'item' && expected && expected[0].is_a?(Hash) && %w[binary].include?(expected[0]['__type'])
      value = value ? base32(value) : (expected[0] if test['header_type'] == 'item' && expected && expected[0].is_a?(String))
      { 'file' => file, 'name' => "#{file} (#{test['name']})", 'raw' => raw.b, 'item' => test['header_type'] == 'item', 'must_fail' => test['must_fail'],
        'can_fail' => test['can_fail'], 'canonical' => canonical.b, 'value' => value&.b, 'beyond' => beyond?(raw, test['header_type'], expected) }
    end
  end
end

# The suite writes the bytes of a Byte Sequence in base32.
def base32(text)
  bits = text.delete('=').chars.map { |c| format('%05b', [*'A'..'Z', *'2'..'7'].index(c)) }.join
  [bits[0, bits.size / 8 * 8]].pack('B*')
end

# Whether a test has more than the limits of the gem (fields.h).
def beyond?(raw, type, expected)
  return true if raw.bytesize > 8192
  return false if expected.nil?

  members = type == 'item' ? [expected] : expected.map { |member| type == 'dictionary' ? member[1] : member }
  members.size > 32 || members.any? do |value, params|
    params.size > 16 || (value.is_a?(Array) && (value.size > 32 || value.any? { |_, inner| inner.size > 16 }))
  end
end

def run_fields(cases, dir)
  command = File.join(dir, 'fields')
  system(ENV.fetch('CC', 'cc'), '-g', '-O1', '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
         '-o', command, File.join(__dir__, 'random_inputs.c'), exception: true)
  out, status = Open3.capture2(command, stdin_data: cases.map { |c| [c['raw'].bytesize].pack('V') + c['raw'] }.join, binmode: true)
  abort "random_inputs.c: #{status}" unless status.success?

  # The third line is the answer for a Dictionary, and the fourth for an Item.
  # The names and values of a Dictionary come in hexadecimal.
  out.split("\n", -1).each_slice(4).first(cases.size).zip(cases).map do |(_, _, dictionary, item), c|
    answer = c['item'] ? item : dictionary
    next answer unless answer.start_with?('+')

    if c['item']
      text, value = answer[1..-1].split('=', 2)
      { 'text' => hex(text), 'value' => value && hex(value) }
    else
      members = answer[1..-1].split(',').map { |member| member.split('=').map { |part| hex(part) } }
      # "a=?1" is written "a"
      { 'text' => members.map { |name, value| "#{name}#{value.start_with?('?1') ? value[2..-1] : "=#{value}"}" }.join(', '), 'value' => nil }
    end
  end
end

def hex(text)
  [text].pack('H*')
end

# What is wrong with the answer for a test of Structured Fields, or nil.
def field_problem(test, answer)
  return (test['beyond'] ? nil : 'more than the limits') if answer == 'limit'
  return (test['must_fail'] || test['can_fail'] ? nil : 'refused') if answer == '-'
  return 'accepted' if test['must_fail']
  return "serialized as #{answer['text'].inspect}" unless answer['text'] == test['canonical']

  "has the value #{answer['value'].inspect}" unless test['value'].nil? || answer['value'] == test['value']
end

def wycheproof_cases(files)
  files.select { |name, _| name.end_with?('_test.json') }.flat_map do |file, text|
    JSON.parse(text)['testGroups'].flat_map do |group|
      group['tests'].map do |test|
        call = { 'name' => "#{file} #{test['tcId']} (#{test['comment']})" }
        if RAW.key?(file)
          keys = [group['publicKeyPem'], group['publicKeyJwk'] && JSON.generate(group['publicKeyJwk'])].compact
          call.merge!('keys' => keys, 'algorithm' => RAW[file], 'signature' => test['sig'], 'data' => test['msg'])
          expected = { 'valid' => 'accepted', 'invalid' => 'refused', 'acceptable' => 'any' }.fetch(test['result'])
          # Wycheproof leaves the result of these open; Keys leaves out the key.
          expected = 'refused' if test['flags'].include?('SmallOrderPublicKey')
        else
          # A group with an HMAC key has only a private part, whose keys this
          # gem leaves out: refused, also where the published result is valid.
          call.merge!('keys' => JSON.generate(group['public'] || group['private']), 'jws' => test['jws'])
          expected = group['public'] && test['result'] == 'valid' ? 'accepted' : 'refused'
          expected = DIFFERENT[file][test['tcId']]&.first || expected
        end
        call.merge('expected' => expected, 'file' => file)
      end
    end
  end
end

mruby = File.expand_path(ARGV[0] || '../../mruby/build/host/bin/mruby', ARGV[0] ? Dir.pwd : __dir__)
abort "#{mruby}: no such command; build ngx_mruby first (sh test.sh)" unless File.executable?(mruby)

begin
  texts = files
rescue Unreachable => e
  puts "skipped: #{e.message}"
  exit 0
end

cases = rfc_cases(texts) + message_cases(texts) + wycheproof_cases(texts)
field_tests, lists = field_cases(texts.slice(*FILES.select { |_, (url, _)| url.start_with?(FIELDS) }.keys)).partition { |c| !c['skipped'] }
field_answers = nil
results = Dir.mktmpdir do |dir|
  field_answers = run_fields(field_tests, dir)
  path = File.join(dir, 'cases.json')
  File.write(path, cases.map { |c| "#{JSON.generate(c)}\n" }.join)
  out, status = Open3.capture2(mruby, File.join(__dir__, 'vectors_mruby.rb'), path)
  abort "#{mruby}: #{status}" unless status.success?
  out.lines.map { |line| JSON.parse(line) }
end
abort "#{results.size} results for #{cases.size} cases" unless results.size == cases.size

failed = 0
open = 0
counts = Hash.new { |hash, file| hash[file] = Hash.new(0) }
cases.zip(results) do |c, result|
  outcome = result.is_a?(String) ? 'refused' : 'accepted'
  file = c['file'] || 'RFCs and drafts'
  counts[file][outcome] += 1
  open += 1 if c['expected'] == 'any'
  next if c['expected'] == 'any' || c['expected'] == result || (c['file'] && c['expected'] == outcome)

  failed += 1
  puts "#{c['name']}: #{result.inspect}, expected #{c['expected'].inspect}"
end
counts.each { |file, count| puts "#{file}: #{count['accepted']} accepted, #{count['refused']} refused" }
DIFFERENT.each { |file, list| list.each { |id, (outcome, reason)| puts "#{file} #{id}: #{outcome}, because #{reason}" } }
puts "#{cases.size} cases, #{failed} failed; #{open} not compared, whose published result is \"acceptable\""

counts = Hash.new { |hash, file| hash[file] = Hash.new(0) }
field_tests.zip(field_answers) do |test, answer|
  counts[test['file']][{ '-' => 'refused', 'limit' => 'beyond a limit' }.fetch(answer, 'accepted')] += 1
  problem = field_problem(test, answer) || next
  failed += 1
  puts "#{test['name']}: #{test['raw'].inspect} is #{problem}"
end
counts.each { |file, count| puts "#{file}: #{count.map { |outcome, n| "#{n} #{outcome}" }.join(', ')}" }
puts "#{field_tests.size} tests of Structured Fields, #{failed} failed in all; #{lists.size} not run, Lists that are no member of a Dictionary"
exit 1 unless failed.zero?
