# The mode "remote_keys" of test/t/cases/_workers.rb, which loads this file:
# requests with tokens to two workers, whose keys are those of
# Nginx::Signature::RemoteKeys (test/conf/workers/remote_keys.conf), and two
# reloads, the second with another max_age. The key server answers the set of a
# file. Case: test/t/cases/signature_remote_keys.rb. The keys that it prints:
#
#   start, rotated  "STATUS|BODY" of each of 20 requests at once: with the
#                   first token and no set in the dictionary, and with the
#                   token of a key that the key server has added since
#   reloaded        the same for requests one after the other, until each of
#                   the workers of the second configuration has answered
#   max_age         the same after the second reload, with a set older than
#                   max_age
#   withdrawn       the same once the key server has withdrawn the key and
#                   max_age is over again
#   start_workers, rotated_workers, reloaded_workers, max_age_workers,
#   withdrawn_workers  how many workers gave these answers
#   start_fetches, rotated_fetches, reloaded_fetches, max_age_fetches,
#   withdrawn_fetches  the requests that the key server has got up to then
require 'json'
require_relative '_signature_tokens'

REMOTE_KEYS_PORT = MODES['remote_keys'][:http][0]

# "STATUS|BODY", without the body of an error page, and the worker.
def remote_keys_get(token)
  raw = exchange(REMOTE_KEYS_PORT, "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer #{token}\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  status = head.to_s[/\AHTTP\S+ (\d+)/, 1]
  ["#{status}|#{body if status == '200'}", head.to_s[/^X-Worker: (\d+)/i, 1]]
end

def remote_keys_out(step, answers)
  answers.each { |answer, _| out step, answer }
  out "#{step}_workers", answers.map { |a| a[1] }.uniq.size
  out "#{step}_fetches", get(REMOTE_KEYS_PORT, '/count').split('|')[1]
end

# Requests one after the other until both workers have answered, at most 200.
def remote_keys_both(token)
  answers = []
  answers << remote_keys_get(token) while answers.map { |a| a[1] }.uniq.size < 2 && answers.size < 200
  answers
end

def remote_keys_reload(nginx, generation)
  old = nginx.workers
  nginx.reload(generation)
  wait_until('every old worker to end') { old.none? { |p| nginx.alive?(p) } }
  nginx.workers
end

def run_remote_keys(nginx)
  first = SignatureTokens::Key.new('P-256', 'key-1')
  second = SignatureTokens::Key.new('Ed25519', 'key-2')
  now = Time.now.to_i
  claims = { 'iss' => 'https://auth.example.com', 'aud' => 'https://api.example.com', 'iat' => now, 'exp' => now + 3600 }
  token1 = first.token('ES256', claims.merge('sub' => 'key-1'))
  token2 = second.token('Ed25519', claims.merge('sub' => 'key-2'))
  write = ->(*keys) { File.write(nginx.prefix_path('keys.jwks'), JSON.generate('keys' => keys.map(&:jwk))) }
  # as many as in signature_remote_keys.rb, which says why not more
  at_once = ->(token) { Array.new(20) { Thread.new { remote_keys_get(token) } }.map(&:value) }

  out 'workers', nginx.start(1) { write.call(first) }.join(',')
  remote_keys_out 'start', at_once.call(token1)

  write.call(first, second)
  get(REMOTE_KEYS_PORT, '/retry')
  remote_keys_out 'rotated', at_once.call(token2)

  remote_keys_reload(nginx, 2)
  remote_keys_out 'reloaded', remote_keys_both(token2)

  remote_keys_reload(nginx, 3)
  sleep 1.1
  get(REMOTE_KEYS_PORT, '/retry')
  remote_keys_out 'max_age', remote_keys_both(token2)

  write.call(first)
  sleep 1.1
  get(REMOTE_KEYS_PORT, '/retry')
  remote_keys_out 'withdrawn', remote_keys_both(token2)
end
