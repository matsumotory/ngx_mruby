# frozen_string_literal: true

# The published test vectors for Nginx::Signature (mrbgems/signature): the
# examples of RFC 7515 and RFC 8037, and Wycheproof (CRuby 3.0 or later).
# docs/test/README.md, "Published vectors for Nginx::Signature".
#
#   ruby test/signature/vectors.rb [MRUBY]
#
# MRUBY is the mruby command of a build of this checkout, which holds the gem
# (default: mruby/build/host/bin/mruby); no nginx runs. The script downloads
# each file of FILES to a temporary directory, compares its SHA-256, and gives
# the cases to test/signature/vectors_mruby.rb. No vector is in the
# repository, and test.sh does not run this script, because the suite needs no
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
FILES = {
  'rfc7515.txt' => ['https://www.rfc-editor.org/rfc/rfc7515.txt',
                    'ecbf84674118e62526511c1237e1deaa86aada86d25b247623a2a7e04ae62e40'],
  'rfc8037.txt' => ['https://www.rfc-editor.org/rfc/rfc8037.txt',
                    'f14347f9d8eead78ef6e7a1ea3d795d35d664033095a76a80fcd567904aaedaa'],
  **{
    'ecdsa_secp256r1_sha256_p1363_test.json' => 'c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986',
    'ecdsa_secp384r1_sha384_p1363_test.json' => 'e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be',
    'ecdsa_secp521r1_sha512_p1363_test.json' => 'd294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840',
    'ed25519_test.json' => 'ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3',
    'json_web_key_test.json' => 'be983255bce26406f97020ec5458b33930a90d5f868e604fcd569c300aba2862',
    'json_web_signature_test.json' => '8e687a06fe8359f4ec51480f1a9f73c8faebd6f4c01b818b843b44eee54fd5d9',
    'rsa_pss_2048_sha256_mgf1_32_test.json' => '7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c',
    'rsa_signature_2048_sha256_test.json' => '94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393'
  }.to_h { |name, sha256| [name, [WYCHEPROOF + name, sha256]] }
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
  body = text.gsub(/\n+[^\n]*\[Page \d+\]\n\f?\n?RFC[^\n]*\n+/, "\n")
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

def wycheproof_cases(files)
  files.select { |name, _| name.end_with?('.json') }.flat_map do |file, text|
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

cases = rfc_cases(texts) + wycheproof_cases(texts)
results = Dir.mktmpdir do |dir|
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
  file = c['file'] || 'RFC 7515 and RFC 8037'
  counts[file][outcome] += 1
  open += 1 if c['expected'] == 'any'
  next if c['expected'] == 'any' || c['expected'] == result || (c['file'] && c['expected'] == outcome)

  failed += 1
  puts "#{c['name']}: #{result.inspect}, expected #{c['expected'].inspect}"
end
counts.each { |file, count| puts "#{file}: #{count['accepted']} accepted, #{count['refused']} refused" }
DIFFERENT.each { |file, list| list.each { |id, (outcome, reason)| puts "#{file} #{id}: #{outcome}, because #{reason}" } }
puts "#{cases.size} cases, #{failed} failed; #{open} not compared, whose published result is \"acceptable\""
exit 1 unless failed.zero?
