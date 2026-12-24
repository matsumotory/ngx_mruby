# Nginx::Signature::RemoteKeys (mrbgems/signature,
# docs/proposals/archive/signature-verification.md). Config:
# test/conf/conf.d/115-signature-remote-keys.conf (ports 18271 and 18298),
# test/conf/workers/remote_keys.conf for several workers and a reload, and
# test/conf/conf.d/116-guide-remote-keys.conf (port 18294), the second sample
# of docs/guides/verify-tokens.md.
#
# Each test takes a set of a name of its own, so that the requests that the key
# server counts for it are those of the test. The openssl command makes every
# key and token at run time (test/t/cases/_signature_tokens.rb).

require suite_path('test/t/cases/_signature_tokens.rb')
require suite_path('test/t/cases/_h2_client.rb')

t = SimpleTest.new "ngx_mruby test: Nginx::Signature::RemoteKeys (test/conf/conf.d/115-signature-remote-keys.conf)"

FIRST = SignatureTokens::Key.new('P-256', 'key-1')
SECOND = SignatureTokens::Key.new('Ed25519', 'key-2')
REMOTE_LOG = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')

def remote_token(key, algorithm, members = {}, header = {})
  now = Time.now.to_i
  claims = { 'iss' => 'https://auth.example.com', 'aud' => 'https://api.example.com', 'sub' => "user of #{key.kid}",
             'iat' => now, 'exp' => now + 3600 }
  key.token(algorithm, claims.merge(members), header)
end

def remote_jwks(*keys)
  JSON.generate('keys' => keys.map(&:jwk))
end

TOKEN1 = remote_token(FIRST, 'ES256')
TOKEN2 = remote_token(SECOND, 'Ed25519')
ONE = remote_jwks(FIRST)
BOTH = remote_jwks(FIRST, SECOND)
OK1 = '200 user of key-1'
OK2 = '200 user of key-2'
NO_KEYS = '503 no_keys: there are no keys to verify with'
UNKNOWN = '401 unknown_key'

def remote_get(path, headers = {})
  res = HttpRequest.new.get(base(18271) + path, nil, headers)
  "#{res.code} #{res['body']}"
end

def remote_verify(name, token, headers = {})
  remote_get("/verify/#{name}", { 'Authorization' => "Bearer #{token}" }.merge(headers))
end

# What the key server answers for the name from now on.
def remote_answer(name, answer)
  answer = { 'body' => answer } if answer.is_a?(String)
  HttpRequest.new.post(base(18271) + "/_setup/#{name}", JSON.generate(answer))
end

def remote_state(name)
  JSON.parse(HttpRequest.new.get(base(18271) + "/_state/#{name}")['body'])
end

# How many requests the key server got for the name.
def remote_fetches(name)
  remote_state(name)['count']
end

# Makes the set that many seconds older, and ends the time after a fetch in
# which there is no other.
def remote_older(name, seconds)
  remote_get("/_entries/#{name}", 'X-Age' => seconds.to_s, 'X-Retry' => '1')
end

def remote_retry(name)
  remote_get("/_entries/#{name}", 'X-Retry' => '1')
end

# Whether the entry of a fetch is there. It goes away 5 seconds after a fetch
# that has not ended.
def remote_fetching?(name)
  remote_get("/_entries/#{name}").include?('fetch')
end

# Whether so many requests of the name wait for the fetch that another one
# makes, or went on at once because of max_waiting:. Each of them adds 1 to the
# entry of the fetch. The number is gone when the fetch has ended, so it shows
# that a request that has its answer did not wait.
def remote_waiting?(name, count)
  remote_get("/_entries/#{name}", 'X-Fetch' => '1') == "200 #{count + 1}"
end

# The responses that nginx keeps for 10 seconds, for the locations that have the
# directives of the samples.
def remote_cached
  Dir[File.join(ENV['NGINX_INSTALL_DIR'], '{remote,issuer}_keys_cache', '*')]
end

# Removes them, so that no test has to wait for the 10 seconds.
def remote_empty_cache
  File.delete(*remote_cached)
end

# Up to a minute, as the waits of test.sh, for a machine under load. After a wait
# in vain, which has failed the case, the next ones end after a second.
$remote_wait_limit = 60
def remote_wait
  started = Time.now
  until yield
    if Time.now - started > $remote_wait_limit
      $remote_wait_limit = 1
      return false
    end
    sleep 0.1
  end
  true
end

# What nginx wrote to the error log during the block.
def remote_log
  size = File.size(REMOTE_LOG)
  yield
  File.binread(REMOTE_LOG).byteslice(size..-1).to_s
end

# The lines of RemoteKeys among them, without the time, and without what nginx
# adds about the request.
def remote_errors(log, level = 'error')
  log.split("\n").grep(/\[#{level}\].*RemoteKeys/).map { |line| line[/Nginx::Signature::RemoteKeys: (.*?)(?: while .*)?, client: /, 1] }
end

t.assert('remote keys: fetch', 'the first request fetches the set, and the next ones do not, also for another handler') do
  remote_answer('first', BOTH)
  t.assert_equal OK1, remote_verify('first', TOKEN1)
  t.assert_equal OK2, remote_verify('first', TOKEN2)
  t.assert_equal OK1, remote_get('/access/first', 'Authorization' => "Bearer #{TOKEN1}")
  t.assert_equal '401 signature', remote_verify('first', SignatureTokens.flip(TOKEN1, 2, 0))
  t.assert_equal 1, remote_fetches('first')
  t.assert_equal '200 fetch,text,time', remote_get('/_entries/first')
end

t.assert('remote keys: fetch', 'the key server gets a GET with no header and no body of the client') do
  remote_answer('private', ONE)
  res = HttpRequest.new.post(base(18271) + '/verify/private', 'a body', 'Authorization' => "Bearer #{TOKEN1}", 'Cookie' => 'a=b',
                             'X-Of-The-Client' => 'x', 'Content-Type' => 'text/plain')
  t.assert_equal [200, 'user of key-1'], [res.code, res['body']]
  method, uri, fields = JSON.parse(remote_state('private')['request'])
  # nginx before 1.29.7 adds Connection: close
  t.assert_equal ['GET', '/_server/private', ['Host']], [method, uri, fields - ['Connection']]
end

# 20 at once and not more: they share the worker with the fetch. Under valgrind on
# one CPU, a fetch beside 50 requests took more than 4 seconds, and beside 20 less
# than 1.5. A fetch may take 5 seconds, FETCH_LIMIT, before its entry expires and
# the others give up, and longer with 'limit', which the tests set whose requests
# meet a fetch that goes on (test/html/signature_key_server.rb).
t.assert('remote keys: fetch', '20 requests at once without a set: one fetches it, and the others wait for it') do
  remote_answer('start', 'body' => ONE, 'delay' => 500, 'limit' => 60)
  answers = Array.new(20) { Thread.new { remote_verify('start', TOKEN1) } }.map(&:value)
  t.assert_equal [OK1], answers.uniq
  t.assert_equal 1, remote_fetches('start')
end

t.assert('remote keys: fetch', 'wait: 0 does not wait for another request') do
  remote_answer('impatient', 'body' => ONE, 'hold' => 'impatient-go', 'limit' => 60)
  first = Thread.new { remote_verify('impatient', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('impatient') == 1 }
  t.assert_equal NO_KEYS, remote_verify('impatient', TOKEN1)
  remote_answer('impatient-go', '')
  t.assert_equal OK1, first.value
  t.assert_equal OK1, remote_verify('impatient', TOKEN1)
  t.assert_equal 1, remote_fetches('impatient')
end

t.assert('remote keys: fetch', 'a request does not wait longer than wait: for another request') do
  remote_answer('brief', 'body' => ONE, 'hold' => 'brief-go', 'limit' => 60)
  first = Thread.new { remote_verify('brief', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('brief') == 1 }
  t.assert_equal NO_KEYS, remote_verify('brief', TOKEN1)
  t.assert_true first.alive?
  remote_answer('brief-go', '')
  t.assert_equal OK1, first.value
  t.assert_equal 1, remote_fetches('brief')
end

t.assert('remote keys: max_age', 'after max_age one request fetches the set again, and the others go on with the keys of before') do
  remote_answer('age', ONE)
  t.assert_equal OK1, remote_verify('age', TOKEN1)
  remote_older('age', 590)
  t.assert_equal OK1, remote_verify('age', TOKEN1)
  t.assert_equal 1, remote_fetches('age')

  remote_answer('age', 'body' => remote_jwks(SECOND), 'hold' => 'age-go', 'limit' => 60)
  remote_older('age', 20)
  first = Thread.new { remote_verify('age', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('age') == 2 }
  t.assert_equal OK1, remote_verify('age', TOKEN1)
  t.assert_true first.alive?, 'the request that fetches still waits'
  remote_answer('age-go', '')
  # the new set no longer has the key
  t.assert_equal UNKNOWN, first.value
  t.assert_equal UNKNOWN, remote_verify('age', TOKEN1)
  t.assert_equal OK2, remote_verify('age', TOKEN2)
  t.assert_equal 2, remote_fetches('age')
end

t.assert('remote keys: max_age', 'max_age: 1 and retry_after: 1, with the clock') do
  remote_answer('real', ONE)
  t.assert_equal OK1, remote_verify('real', TOKEN1)
  sleep 1.2
  remote_answer('real', BOTH)
  t.assert_equal OK2, remote_verify('real', TOKEN2)
  t.assert_equal 2, remote_fetches('real')
end

t.assert('remote keys: kid', 'a new key is found by its kid: one request fetches, and the others with this kid wait for it') do
  remote_answer('rotated', ONE)
  t.assert_equal OK1, remote_verify('rotated', TOKEN1)
  remote_answer('rotated', 'body' => BOTH, 'delay' => 500, 'limit' => 60)
  # a fetch has just ended, so there is no other for retry_after
  t.assert_equal UNKNOWN, remote_verify('rotated', TOKEN2)
  t.assert_equal 1, remote_fetches('rotated')

  remote_retry('rotated')
  answers = Array.new(20) { Thread.new { remote_verify('rotated', TOKEN2) } }.map(&:value)
  t.assert_equal [OK2], answers.uniq
  t.assert_equal OK1, remote_verify('rotated', TOKEN1)
  t.assert_equal 2, remote_fetches('rotated')
end

t.assert('remote keys: kid', '1000 unknown key ids cause one fetch') do
  remote_answer('unknown', ONE)
  t.assert_equal OK1, remote_verify('unknown', TOKEN1)
  t.assert_equal 1, remote_fetches('unknown')
  t.assert_equal '200 {"Unverified unknown_key" => 1000}', remote_get('/unknown/unknown')
  t.assert_equal 1, remote_fetches('unknown')
  remote_retry('unknown')
  t.assert_equal '200 {"Unverified unknown_key" => 1000}', remote_get('/unknown/unknown')
  t.assert_equal 2, remote_fetches('unknown')
end

# Each answer that is no new set: what the error log says about it. The location
# /_server/moved-to has a set as well.
remote_moved = lambda do |name|
  "the response came from another location. /_keys/#{name} needs proxy_ignore_headers X-Accel-Redirect, and no try_files or rewrite to another location"
end
{
  'status' => [{ 'status' => 500, 'body' => ONE }, 'the status is 500'],
  'timeout' => [{ 'body' => ONE, 'delay' => 1500 }, 'the status is 504'],
  'json' => [{ 'body' => ONE.chop }, 'the keys are not JSON, or an object of it has a name twice'],
  'html' => [{ 'body' => '<html>not found</html>' }, 'the keys are neither a JWK Set, a JWK nor one public key in PEM (BEGIN PUBLIC KEY)'],
  'empty' => [{ 'body' => '' }, 'the keys are neither a JWK Set, a JWK nor one public key in PEM (BEGIN PUBLIC KEY)'],
  'keyless' => [{ 'body' => '{"keys":[]}' }, 'the JWK Set has no public key that verifies a signature here'],
  'unusable' => [{ 'body' => '{"keys":[{"kty":"EC","crv":"secp256k1","kid":"key-3","x":"AA","y":"AA"}]}' },
                 'the JWK Set has no public key that verifies a signature here'],
  'redirect' => [{ 'status' => 302, 'headers' => { 'Location' => 'http://127.0.0.1:18271/_server/redirected' }, 'body' => ONE }, 'the status is 302'],
  'moved' => [{ 'headers' => { 'X-Accel-Redirect' => '/_server/moved-to' }, 'body' => ONE }, remote_moved.call('moved')],
}.each do |name, (answer, reason)|
  t.assert('remote keys: failure', "#{name}: the keys of before stay until stale is over, and the error log says why") do
    error = "no new keys from /_keys/#{name}: #{reason}"
    remote_answer('redirected', ONE)
    remote_answer('moved-to', ONE)
    # without a set
    remote_answer(name, answer)
    log = remote_log { t.assert_equal NO_KEYS, remote_verify(name, TOKEN1) }
    t.assert_equal [error], remote_errors(log)
    # retry_after holds after a failure, too
    log = remote_log { t.assert_equal NO_KEYS, remote_verify(name, TOKEN1) }
    t.assert_equal [], remote_errors(log)
    t.assert_equal 1, remote_fetches(name)

    # with a set that is old
    remote_answer(name, ONE)
    remote_retry(name)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    remote_answer(name, answer)
    remote_older(name, 700)
    log = remote_log { t.assert_equal OK1, remote_verify(name, TOKEN1) }
    t.assert_equal [error], remote_errors(log)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    t.assert_equal 3, remote_fetches(name)
    remote_older(name, 86400 - 200)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    t.assert_equal 4, remote_fetches(name)

    # after max_age and stale
    remote_older(name, 200)
    t.assert_equal NO_KEYS, remote_verify(name, TOKEN1)
    t.assert_equal NO_KEYS, remote_verify(name, TOKEN1)
    t.assert_equal 5, remote_fetches(name)
    remote_answer(name, ONE)
    remote_retry(name)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    t.assert_equal 0, remote_fetches('redirected')
  end
end

t.assert('remote keys: failure', 'the set of a location that try_files leads to is not that of the location') do
  remote_answer('moved-to', ONE)
  log = remote_log { t.assert_equal NO_KEYS, remote_verify('moved-by-try-files', TOKEN1) }
  t.assert_equal ["no new keys from /_keys/moved-by-try-files: #{remote_moved.call('moved-by-try-files')}"], remote_errors(log)
end

t.assert('remote keys: failure', 'stale: 0 has no keys after max_age when the fetch fails') do
  remote_answer('once', ONE)
  t.assert_equal OK1, remote_verify('once', TOKEN1)
  remote_answer('once', 'status' => 503)
  remote_older('once', 601)
  t.assert_equal NO_KEYS, remote_verify('once', TOKEN1)
end

# A set of 64 KB is the largest that Keys and the buffer of the location take.
t.assert('remote keys: max_age', 'a dictionary of 256k has room for a set of 64 KB and for the one that replaces it') do
  log = remote_log do
    4.times do |i|
      set = [ONE, BOTH][i % 2]
      remote_answer('large', 'body' => set, 'pad' => 65_536 - set.bytesize)
      remote_older('large', 700) if i > 0
      t.assert_equal OK1, remote_verify('large', TOKEN1)
      t.assert_equal i.odd? ? OK2 : UNKNOWN, remote_verify('large', TOKEN2)
      t.assert_equal i + 1, remote_fetches('large')
    end
  end
  t.assert_equal [], remote_errors(log)
end

t.assert('remote keys: failure', 'a response above subrequest_output_buffer_size ends the request that fetched it, and the others keep the keys') do
  remote_answer('large', 'body' => BOTH, 'pad' => 65_537 - BOTH.bytesize)
  remote_older('large', 700)
  log = remote_log do
    status, raw = tcp_client(18271, "GET /verify/large HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer #{TOKEN1}\r\n\r\n")
    t.assert_equal ['EOF', ''], [status, raw]
  end
  t.assert_include log, 'too big subrequest response'
  t.assert_equal 5, remote_fetches('large')
  t.assert_equal OK1, remote_verify('large', TOKEN1)
end

t.assert('remote keys: failure', 'a set for which the dictionary has no room is not used') do
  remote_answer('small', 'body' => ONE, 'pad' => 40_000)
  log = remote_log { t.assert_equal NO_KEYS, remote_verify('small', TOKEN1) }
  t.assert_equal ['no new keys from /_keys/small: the shared dictionary "remote_keys_small" has no room for the entry'], remote_errors(log)
  remote_answer('small', ONE)
  remote_retry('small')
  t.assert_equal OK1, remote_verify('small', TOKEN1)
end

# A request whose client leaves during the fetch. The connection is closed once
# the key server has the request.
remote_leave = lambda do |name|
  remote_answer(name, 'body' => ONE, 'delay' => 700)
  Socket.tcp('127.0.0.1', 18271) do |sock|
    sock.write("GET /verify/#{name} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer #{TOKEN1}\r\n\r\n")
    t.assert_true remote_wait { remote_fetches(name) == 1 }
  end
end

t.assert('remote keys: client', 'after a client that closes its connection during the fetch, a request that waits does not fetch, and the next one does') do
  remote_leave.call('patient')
  # this request waits until the entry of the fetch that never ended expires
  t.assert_equal NO_KEYS, remote_verify('patient', TOKEN1)
  t.assert_equal 1, remote_fetches('patient')
  t.assert_equal OK1, remote_verify('patient', TOKEN1)
  t.assert_equal 2, remote_fetches('patient')
end

t.assert('remote keys: client', 'with proxy_ignore_client_abort, the fetch goes on without the client') do
  remote_leave.call('left-ignored')
  t.assert_true remote_wait { remote_get('/_entries/left-ignored') == '200 fetch,text,time' }
  t.assert_equal OK1, remote_verify('left-ignored', TOKEN1)
  t.assert_equal 1, remote_fetches('left-ignored')
end

# Over HTTP/2, a client cancels a request and keeps the connection. nginx then
# runs no code of the request after a fetch, but the code goes on after
# Nginx::Async.sleep. The locations /_keys/cached-* have the directives of the
# samples. The headers of the key server forbid a cache to keep the response.
no_store = { 'X-Accel-Expires' => '0', 'X-Accel-Buffering' => 'no', 'Cache-Control' => 'no-store',
             'Expires' => '0', 'Set-Cookie' => 'a=b', 'Vary' => '*' }
# A good form and an accepted algorithm, and a key id that no set has.
stranger = { 'Authorization' => "Bearer #{remote_token(SignatureTokens::Key.new('P-256', 'key-0'), 'ES256')}" }

t.assert('remote keys: canceled requests', 'the request after a fetch that was canceled gets its response from the cache, also when it is canceled at once') do
  name = 'cached-withdrawn'
  remote_answer(name, ONE)
  t.assert_equal OK1, remote_verify(name, TOKEN1)
  remote_empty_cache
  # the issuer withdraws the key
  remote_answer(name, 'body' => remote_jwks(SECOND), 'headers' => no_store, 'hold' => "#{name}-go")
  remote_older(name, 700)
  client = H2Client.new(18271)
  stream = client.get("/verify/#{name}", stranger)
  t.assert_true remote_wait { remote_fetches(name) == 2 }
  client.cancel(stream)
  remote_answer("#{name}-go", '')
  t.assert_true remote_wait { !remote_cached.empty? }
  t.assert_equal OK1, remote_verify(name, TOKEN1)
  t.assert_true remote_wait { !remote_fetching?(name) }

  client.get_and_cancel("/verify/#{name}", stranger)
  client.close
  t.assert_equal UNKNOWN, remote_verify(name, TOKEN1)
  t.assert_equal OK2, remote_verify(name, TOKEN2)
  t.assert_equal 2, remote_fetches(name)
end

t.assert('remote keys: canceled requests', 'a canceled request that waits does not fetch, and the next request gets the set') do
  name = 'cached-waiting'
  remote_answer(name, 'body' => ONE, 'headers' => no_store, 'hold' => "#{name}-go")
  client = H2Client.new(18271)
  streams = [client.get("/verify/#{name}", stranger)]
  t.assert_true remote_wait { remote_fetches(name) == 1 }
  5.times { streams << client.get("/verify/#{name}", stranger) }
  client.cancel(*streams)
  remote_answer("#{name}-go", '')
  # They go on waiting for up to 30 seconds. The entry of the fetch ends after 5.
  sleep 7
  client.close
  t.assert_equal '200 ', remote_get("/_entries/#{name}")
  t.assert_equal OK1, remote_verify(name, TOKEN1)
end

t.assert('remote keys: canceled requests', 'a client that goes on canceling requests does not keep a withdrawn key in use, nor the first set away') do
  new = remote_jwks(SECOND)
  names = %w[cached-many-withdrawn cached-many-start]
  remote_answer(names[0], ONE)
  t.assert_equal OK1, remote_verify(names[0], TOKEN1)
  remote_empty_cache
  names.each { |name| remote_answer(name, 'body' => new, 'headers' => no_store, 'delay' => 300) }
  remote_older(names[0], 700)
  before = names.map { |name| remote_fetches(name) }

  # Each request is canceled about 0.1 seconds after it is sent, and a fetch
  # takes 0.3. No other request can fetch.
  started = Time.now
  stop = false
  canceling = Thread.new do
    until stop
      # nginx refuses more than 128 requests at a time on a connection, and those
      # that are canceled while they wait count
      client = H2Client.new(18271)
      streams = []
      100.times do |i|
        break if stop
        streams << client.get("/verify/#{names[i % 2]}", stranger)
        sleep 0.01
        client.cancel(streams.shift) if streams.size > 10
      end
      client.cancel(*streams)
      client.close
    end
  end
  t.assert_true remote_wait { names.all? { |name| remote_get("/_entries/#{name}", 'X-Text' => '1') == "200 #{new}" } }
  # The entry of a fetch that was canceled ends after 5 seconds, so the key server
  # gets at most one request in each 5 seconds, and not one for each canceled
  # request. The time until the sets are there depends on the load of the machine,
  # so there is no check of it but the limit of remote_wait.
  fetches = names.zip(before).map { |name, count| remote_fetches(name) - count }
  seconds = Time.now - started
  t.assert_true fetches.all? { |count| count.between?(1, 1 + seconds / 5) }, "#{fetches} fetches in #{seconds} seconds"
  stop = true
  canceling.join
  t.assert_equal UNKNOWN, remote_verify(names[0], TOKEN1)
  names.each { |name| t.assert_equal OK2, remote_verify(name, TOKEN2) }
end

t.assert('remote keys: fetch', 'of two fetches at a time, the set of the one that began later stays, whichever ends first') do
  names = %w[overtaken in-order]
  first = names.map do |name|
    remote_answer(name, ONE)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    remote_answer(name, 'body' => ONE, 'hold' => "#{name}-first")
    remote_older(name, 700)
    fetch = Thread.new { remote_verify(name, TOKEN1) }
    t.assert_true remote_wait { remote_fetches(name) == 2 }
    fetch
  end
  # the issuer withdraws the key, and the first fetch lasts longer than 5 seconds
  names.each { |name| remote_answer(name, 'body' => remote_jwks(SECOND), 'hold' => "#{name}-second") }
  second = names.map do |name|
    t.assert_true remote_wait { !remote_fetching?(name) }
    fetch = Thread.new { remote_verify(name, TOKEN2) }
    t.assert_true remote_wait { remote_fetches(name) == 3 }
    fetch
  end

  remote_answer('overtaken-second', '')
  t.assert_equal OK2, second[0].value
  log = remote_log do
    remote_answer('overtaken-first', '')
    t.assert_equal UNKNOWN, first[0].value
  end
  t.assert_equal ['the response from /_keys/overtaken came after the one of a later fetch and is not used'], remote_errors(log, 'warn')
  t.assert_equal [], remote_errors(log)

  remote_answer('in-order-first', '')
  t.assert_equal OK1, first[1].value
  remote_answer('in-order-second', '')
  t.assert_equal OK2, second[1].value

  names.each do |name|
    t.assert_equal UNKNOWN, remote_verify(name, TOKEN1)
    t.assert_equal OK2, remote_verify(name, TOKEN2)
    t.assert_equal 3, remote_fetches(name)
  end
end

# The handlers that cannot wait for a subrequest: they fetch nothing, and do
# not keep the next request from doing so.
remote_handlers = {
  'set' => ->(name) { remote_get("/set/#{name}") },
  'header_filter' => ->(name) { "200 #{HttpRequest.new.get(base(18271) + "/header_filter/#{name}")['x-probe']}" },
  'body_filter' => ->(name) { remote_get("/body_filter/#{name}") },
  'log' => lambda do |name|
    log = remote_log { remote_get("/log/#{name}") }
    "200 #{log[/remote keys in a log handler: #{name}: (.*?);/, 1]}"
  end,
  'handshake' => lambda do |name|
    log = remote_log do
      `curl -sk --resolve #{name}.remote-keys.test:18298:127.0.0.1 https://#{name}.remote-keys.test:18298/`
    end
    "200 #{log[/remote keys in a handshake: #{name}: (.*?);/, 1]}"
  end,
}
remote_handlers.each do |handler, probe|
  t.assert('remote keys: handlers', "#{handler}: a handler that cannot wait uses the keys that are there") do
    name = "in-#{handler.tr('_', '-')}"
    remote_answer(name, ONE)
    log = remote_log { t.assert_equal '200 Unavailable no_keys', probe.call(name) }
    t.assert_equal 1, remote_errors(log).size, log
    t.assert_equal 0, remote_fetches(name)
    t.assert_equal '200 ', remote_get("/_entries/#{name}")
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    t.assert_equal '200 Invalid signature', probe.call(name)
    # with an old set, it leaves the fetch to a request that can wait
    remote_older(name, 700)
    log = remote_log { t.assert_equal '200 Invalid signature', probe.call(name) }
    t.assert_equal [], remote_errors(log)
    t.assert_equal 1, remote_fetches(name)
    t.assert_equal OK1, remote_verify(name, TOKEN1)
    t.assert_equal 2, remote_fetches(name)
  end
end

t.assert('remote keys: handlers', 'a block that a method in C calls cannot wait, and its fetch counts') do
  remote_answer('block', ONE)
  log = remote_log { t.assert_equal '200 Unavailable no_keys', remote_get('/block/block') }
  t.assert_equal 1, remote_errors(log).size, log
  t.assert_equal '200 Unavailable no_keys', remote_get('/block/block')
  t.assert_equal 1, remote_fetches('block')
  remote_retry('block')
  t.assert_equal OK1, remote_verify('block', TOKEN1)
  t.assert_equal '200 Invalid signature', remote_get('/block/block')
end

t.assert('remote keys: handlers', 'mruby_set waits for the fetch of another request, and a block that a method in C calls does not') do
  %w[set block].each do |handler|
    name = "#{handler}-wait"
    remote_answer(name, 'body' => ONE, 'hold' => "#{name}-go", 'limit' => 60)
    first = Thread.new { remote_verify(name, TOKEN1) }
    t.assert_true remote_wait { remote_fetches(name) == 1 }
    second = Thread.new { remote_get("/#{handler}/#{name}") }
    if handler == 'set'
      t.assert_true remote_wait { remote_waiting?(name, 1) }
    else
      t.assert_equal '200 Unavailable no_keys', second.value
    end
    remote_answer("#{name}-go", '')
    t.assert_equal '200 Invalid signature', second.value if handler == 'set'
    t.assert_equal OK1, first.value
    t.assert_equal '200 Invalid signature', remote_get("/#{handler}/#{name}")
    t.assert_equal 1, remote_fetches(name)
  end
end

t.assert('remote keys: configuration', 'nginx -t shows a wrong dictionary or argument, and RemoteKeys is not available in stream') do
  check = ->(arguments) { nginx_t("http { mruby_shared_dict sets 256k; mruby_init_code 'Nginx::Signature::RemoteKeys.new(#{arguments})'; }") }
  t.assert_include check.call('"/_jwks", "sets"'), 'test is successful'
  t.assert_include check.call('"/_jwks", "sets", max_age: 1, retry_after: 1, stale: 0, wait: 0, max_waiting: 0'), 'test is successful'
  {
    '"/_jwks", "other"' => 'KeyError: no mruby_shared_dict directive with the name "other"',
    '"_jwks", "sets"' => 'ArgumentError: the location must be a String that starts with /',
    ':jwks, "sets"' => 'ArgumentError: the location must be a String that starts with /',
    '"/_jwks", "sets", max_age: 0' => 'ArgumentError: max_age: must be an Integer of 1 or more',
    '"/_jwks", "sets", retry_after: 0' => 'ArgumentError: retry_after: must be an Integer of 1 or more',
    '"/_jwks", "sets", stale: -1' => 'ArgumentError: stale: must be an Integer of 0 or more',
    '"/_jwks", "sets", wait: 1.5' => 'ArgumentError: wait: must be an Integer of 0 or more',
    '"/_jwks", "sets", max_waiting: -1' => 'ArgumentError: max_waiting: must be an Integer of 0 or more',
  }.each do |arguments, message|
    out = check.call(arguments)
    t.assert_include out, message
    t.assert_include out, 'test failed'
  end
  out = nginx_t("stream { mruby_stream_init_code 'Nginx::Signature::RemoteKeys.new(\"/_jwks\", \"sets\")'; }")
  t.assert_include out, 'RuntimeError: Nginx::Signature::RemoteKeys is not available in the stream module'
end

# The second sample of the guide "Verify access tokens in nginx".
guide_get = lambda do |token|
  res = HttpRequest.new.get(base(18294) + '/reports/2026', nil, token ? { 'Authorization' => "Bearer #{token}" } : {})
  [res.code, res['www-authenticate'], res['retry-after']]
end
guide_token = remote_token(FIRST, 'ES256', { 'sub' => 'user-1' }, 'typ' => 'at+jwt')
t.assert('remote keys: guide', 'guide_remote_keys.request to 18294 gets guide_remote_keys.response, and 503 while there are no keys') do
  remote_empty_cache
  # the stand-in answers 404
  t.assert_equal [503, nil, '5'], guide_get.call(guide_token)
  remote_answer('guide', ONE)
  remote_retry('guide')
  request = File.read(html_path('guide_remote_keys.request')).sub('ACCESS_TOKEN', guide_token)
  status, raw = tcp_client(18294, request.split("\n").join("\r\n") + "\r\n\r\n")
  t.assert_equal 'EOF', status
  head, body = raw.split("\r\n\r\n", 2)
  body = body.split("\r\n")[1] if head =~ /^Transfer-Encoding: chunked/i
  expected_head, expected_body = File.read(html_path('guide_remote_keys.response')).split("\n\n", 2)
  t.assert_equal expected_head, head.split("\r\n")[0]
  t.assert_equal expected_body, body
end

t.assert('remote keys: guide', 'what the sample refuses, and the token of a key that the issuer has added') do
  invalid = [401, 'Bearer error="invalid_token"', nil]
  t.assert_equal [401, 'Bearer', nil], guide_get.call(nil)
  t.assert_equal invalid, guide_get.call(SignatureTokens.flip(guide_token, 2, 0))
  t.assert_equal invalid, guide_get.call(remote_token(FIRST, 'ES256', { 'aud' => 'https://other.example.com' }, 'typ' => 'at+jwt'))
  new_token = remote_token(SECOND, 'Ed25519', {}, 'typ' => 'at+jwt')
  remote_empty_cache
  remote_retry('guide')
  t.assert_equal invalid, guide_get.call(new_token)
  t.assert_equal 3, remote_fetches('guide')
  remote_answer('guide', BOTH)
  remote_empty_cache
  remote_retry('guide')
  t.assert_equal [200, nil, nil], guide_get.call(new_token)
  t.assert_equal [200, nil, nil], guide_get.call(guide_token)
  t.assert_equal 4, remote_fetches('guide')
end

t.assert('remote keys: guide', 'a client gets 404 for the location of the keys') do
  t.assert_equal 404, HttpRequest.new.get(base(18294) + '/_jwks').code
  t.assert_equal 4, remote_fetches('guide')
end

t.assert('remote keys: fetch', 'max_waiting: 2: two requests wait for the fetch, and the next one goes on at once') do
  remote_answer('crowded', 'body' => ONE, 'hold' => 'crowded-go', 'limit' => 60)
  first = Thread.new { remote_verify('crowded', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('crowded') == 1 }
  waiting = Array.new(2) { Thread.new { remote_verify('crowded', TOKEN1) } }
  t.assert_true remote_wait { remote_waiting?('crowded', 2) }
  t.assert_equal NO_KEYS, remote_verify('crowded', TOKEN1)
  t.assert_true remote_waiting?('crowded', 3), 'the fetch goes on'
  t.assert_equal [true, true], waiting.map(&:alive?)
  remote_answer('crowded-go', '')
  t.assert_equal [OK1, OK1, OK1], [first, *waiting].map(&:value)
  t.assert_equal 1, remote_fetches('crowded')
end

t.assert('remote keys: fetch', 'max_waiting: 2: requests that go on with an old set do not count') do
  remote_answer('crowded-old', ONE)
  t.assert_equal OK1, remote_verify('crowded-old', TOKEN1)
  # the issuer adds a key
  remote_answer('crowded-old', 'body' => BOTH, 'hold' => 'crowded-old-go', 'limit' => 60)
  remote_older('crowded-old', 700)
  first = Thread.new { remote_verify('crowded-old', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('crowded-old') == 2 }
  t.assert_equal [OK1] * 5, Array.new(5) { remote_verify('crowded-old', TOKEN1) }
  waiting = Array.new(2) { Thread.new { remote_verify('crowded-old', TOKEN2) } }
  t.assert_true remote_wait { remote_waiting?('crowded-old', 2) }
  t.assert_equal UNKNOWN, remote_verify('crowded-old', TOKEN2)
  t.assert_true remote_waiting?('crowded-old', 3), 'the fetch goes on'
  t.assert_equal OK1, remote_verify('crowded-old', TOKEN1)
  remote_answer('crowded-old-go', '')
  t.assert_equal [OK1, OK2, OK2], [first, *waiting].map(&:value)
  t.assert_equal 2, remote_fetches('crowded-old')
end

# 63 of the 64 are a number in the entry of the fetch: so many requests at once
# take a long time under valgrind.
t.assert('remote keys: fetch', 'without max_waiting:, the 64th request waits for the fetch, and the next one goes on at once') do
  remote_answer('crowded-default', 'body' => ONE, 'hold' => 'crowded-default-go', 'limit' => 60)
  first = Thread.new { remote_verify('crowded-default', TOKEN1) }
  t.assert_true remote_wait { remote_fetches('crowded-default') == 1 }
  remote_get('/_entries/crowded-default', 'X-Waiting' => '63')
  last = Thread.new { remote_verify('crowded-default', TOKEN1) }
  t.assert_true remote_wait { remote_waiting?('crowded-default', 64) }
  t.assert_equal NO_KEYS, remote_verify('crowded-default', TOKEN1)
  t.assert_true remote_waiting?('crowded-default', 65), 'the fetch goes on'
  t.assert_true last.alive?
  remote_answer('crowded-default-go', '')
  t.assert_equal [OK1, OK1], [first, last].map(&:value)
end

# Several workers and a reload (test/t/cases/_remote_keys_workers.rb)
workers = workers_nginx('remote_keys')
t.assert('remote keys: workers', 'the workers share the set and the fetches, also with the workers of a reload') do
  one = ->(key) { (workers[key] || [])[0] }
  t.assert_nil one.call('error')
  t.assert_equal ['200|key-1'], (workers['start'] || []).uniq
  t.assert_equal 20, (workers['start'] || []).size
  t.assert_equal '2', one.call('start_workers')
  t.assert_equal '1', one.call('start_fetches')
  t.assert_equal ['200|key-2'], (workers['rotated'] || []).uniq
  t.assert_equal 20, (workers['rotated'] || []).size
  t.assert_equal '2', one.call('rotated_workers')
  t.assert_equal '2', one.call('rotated_fetches')
  # the workers of the new configuration have the set of before
  t.assert_equal ['200|key-2'], (workers['reloaded'] || []).uniq
  t.assert_equal '2', one.call('reloaded_workers')
  t.assert_equal '2', one.call('reloaded_fetches')
  # after a second reload, with max_age: 1
  t.assert_equal ['200|key-2'], (workers['max_age'] || []).uniq
  t.assert_equal '2', one.call('max_age_workers')
  t.assert_equal '3', one.call('max_age_fetches')
  t.assert_equal ['401|'], (workers['withdrawn'] || []).uniq
  t.assert_equal '2', one.call('withdrawn_workers')
  t.assert_equal '4', one.call('withdrawn_fetches')
  t.assert_equal 'master exited 0; 6 of 6 workers ended', one.call('exit')
  t.assert_equal '0', one.call('error_lines')
  (workers['valgrind'] || []).each { |summary| t.assert_equal '0', summary.split(':', 2)[1] }
  t.assert_nil one.call('sanitizer')
end

t.report
