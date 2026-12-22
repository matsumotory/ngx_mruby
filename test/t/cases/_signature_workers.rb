# The mode "signature" of test/t/cases/_workers.rb, which loads this file:
# requests and stream sessions with tokens to two workers, whose keys
# mruby_init and mruby_stream_init have read from a file in the master
# (test/conf/workers/signature.conf), before and after a reload with another
# key in the file. Case: test/t/cases/signature.rb. The keys that it prints:
#
#   http_first      "STATUS|BODY" of each of 40 requests with a token of the
#                   first key
#   http_workers    how many workers answered them
#   http_none       the status of a request without a token
#   http_second_before  the status of a request with a token of the second
#                   key, before the reload
#   stream_first, stream_bad, stream_second_before  what a session got for a
#                   token of the first key, the same one with another
#                   signature, and one of the second key
#   http_second, http_first_after, stream_second, stream_first_after  the same
#                   after the reload, with only the second key in the file
require 'json'
require_relative '_signature_tokens'

def signature_get(port, token)
  field = token ? "Authorization: Bearer #{token}\r\n" : ''
  raw = exchange(port, "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n#{field}\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [head.to_s[/\AHTTP\S+ (\d+)/, 1], head.to_s[/^X-Worker: (\d+)/i, 1], body]
end

def signature_http(port, token)
  status, _, body = signature_get(port, token)
  status == '200' ? "200|#{body}" : status
end

def signature_stream(nginx, port, token)
  File.write(nginx.prefix_path('token'), token)
  size = nginx.log.size
  exchange(port)
  nginx.log[size..-1].map { |l| l[/signature stream: (.*?);/, 1] }.compact.join(',')
end

def run_signature(nginx)
  http = MODES['signature'][:http][0]
  stream = MODES['signature'][:stream][0]
  first = SignatureTokens::Key.new('P-256', 'first')
  second = SignatureTokens::Key.new('Ed25519', 'second')
  now = Time.now.to_i
  claims = { 'iss' => 'https://auth.example.com', 'aud' => ['https://api.example.com'], 'sub' => 'user-1',
             'iat' => now, 'exp' => now + 3600 }
  token1 = first.token('ES256', claims, 'typ' => 'at+jwt')
  token2 = second.token('Ed25519', claims, 'typ' => 'at+jwt')
  bad = SignatureTokens.flip(token1, 2, 0)
  write = ->(key) { File.write(nginx.prefix_path('keys.jwks'), JSON.generate('keys' => [key.jwk])) }

  old = nginx.start(1) { write.call(first) }
  out 'workers', old.join(',')
  answers = Array.new(40) { signature_get(http, token1) }
  answers.each { |status, _, body| out 'http_first', "#{status}|#{body}" }
  out 'http_workers', answers.map { |a| a[1] }.uniq.size
  out 'http_none', signature_http(http, nil)
  out 'http_second_before', signature_http(http, token2)
  out 'stream_first', signature_stream(nginx, stream, token1)
  out 'stream_bad', signature_stream(nginx, stream, bad)
  out 'stream_second_before', signature_stream(nginx, stream, token2)

  write.call(second)
  nginx.reload(2)
  wait_until('every old worker to end') { old.none? { |p| nginx.alive?(p) } }
  out 'http_second', signature_http(http, token2)
  out 'http_first_after', signature_http(http, token1)
  out 'stream_second', signature_stream(nginx, stream, token2)
  out 'stream_first_after', signature_stream(nginx, stream, token1)
end
