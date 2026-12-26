# The options method:, body: and headers: of
# Nginx::Async::HTTP.sub_request. Config:
# test/conf/conf.d/112-sub-request-options.conf (the gateway on port 18277,
# the service on 18278, which answers with the request that it received);
# the calls are in test/html/sub_request_options.rb. The sample of the guide
# "Call an HTTP API from a handler" (docs/guides/http-api.md) runs at the end,
# on port 18279 (test/conf/conf.d/113-guide-http-api.conf).
#
# The credentials are made at run time.

require 'digest'
require 'json'
require 'securerandom'

t = SimpleTest.new "ngx_mruby test: the options of Nginx::Async::HTTP.sub_request"

# Sends a raw request to port and returns the status of the connection, the
# status line, the header fields (names in lower case) and the body.
# later, the rest of the body, is sent when the response has begun.
def sro_send(port, head, body = '', later = nil)
  status, raw = tcp_client(port, "#{head}Connection: close\r\n\r\n#{body}", later, after_response: !later.nil?)
  top, rest = raw.split("\r\n\r\n", 2)
  lines = top.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  rest = rest.to_s
  if fields['transfer-encoding'] == 'chunked'
    decoded = ''
    loop do
      size, rest = rest.split("\r\n", 2)
      size = size.to_s.to_i(16)
      break if size == 0
      decoded += rest.to_s.byteslice(0, size).to_s
      rest = rest.to_s.byteslice(size + 2, rest.to_s.bytesize).to_s
    end
    rest = decoded
  end
  [status, lines[0].to_s, fields, rest]
end

# The JSON that the handler of path on 18277 answers with, or the response
# itself when it is not a 200 that ends the connection.
def sro_call(path, fields = {}, body = '')
  head = "#{body.empty? ? 'GET' : 'POST'} #{path} HTTP/1.1\r\nHost: gateway.example\r\n"
  fields.each { |name, value| head += "#{name}: #{value}\r\n" }
  head += "Content-Length: #{body.bytesize}\r\n" unless body.empty?
  res = sro_send(18277, head, body)
  return res unless res[0] == 'EOF' && res[1] == 'HTTP/1.1 200 OK'

  JSON.parse(res[3])
end

def sro_count(key)
  sro_send(18278, "GET /count HTTP/1.1\r\nHost: service\r\nX-Count: #{key}\r\n")[3].to_i
end

# What the service received, from its answer.
def sro_received(answer)
  JSON.parse(answer['body'])
end

SRO_HOST = { 'Host' => '127.0.0.1:18278' }.freeze

t.assert('sub_request options', 'a POST with a body and two headers reaches the service, and its answer the handler') do
  before = sro_count('POST /service/created')
  res = sro_call('/content/post')
  got = sro_received(res)
  t.assert_equal 201, res['status']
  t.assert_equal 'sub-request-options', res['service']
  t.assert_equal true, res['last_response']
  t.assert_equal 'POST', got['method']
  t.assert_equal '/service/created?tenant=7', got['uri']
  t.assert_equal 'token=abc&hint=x', got['body']
  expected = SRO_HOST.merge('Content-Length' => '16', 'Content-Type' => 'application/x-www-form-urlencoded', 'X-Purpose' => 'introspection')
  t.assert_equal expected, got['headers']
  t.assert_equal before + 1, sro_count('POST /service/created')
end

t.assert('sub_request options', 'each method reaches the service, with a body and without one') do
  methods = %w[GET HEAD POST PUT DELETE OPTIONS PATCH MKCOL COPY MOVE PROPFIND PROPPATCH LOCK UNLOCK]
  heads = sro_count('HEAD /service/methods')
  res = sro_call('/content/methods')
  t.assert_equal methods, res.map { |r| r[0] }
  res.each do |method, empty, full|
    t.assert_equal [method, 200, 200], [method, empty['status'], full['status']]
    if method == 'HEAD'
      # the status and the headers, and no body
      t.assert_equal ['sub-request-options', ''], [empty['service'], empty['body']]
      t.assert_equal ['sub-request-options', ''], [full['service'], full['body']]
      next
    end
    # Content-Length: 0 for the methods whose request has a content
    length = %w[POST PUT PATCH].include?(method) ? { 'Content-Length' => '0' } : {}
    got = sro_received(empty)
    t.assert_equal [method, SRO_HOST.merge(length), ''], [got['method'], got['headers'], got['body']]
    got = sro_received(full)
    t.assert_equal [method, SRO_HOST.merge('Content-Length' => '6'), 'a body'], [got['method'], got['headers'], got['body']]
  end
  t.assert_equal heads + 2, sro_count('HEAD /service/methods')
end

t.assert('sub_request options', 'a call with one option is a GET with that option and nothing else') do
  headers, body, empty, none = sro_call('/content/defaults', 'X-Client' => 'client').map { |res| sro_received(res) }
  t.assert_equal ['GET', SRO_HOST.merge('X-Only' => 'headers'), ''], [headers['method'], headers['headers'], headers['body']]
  t.assert_equal ['GET', SRO_HOST.merge('Content-Length' => '11'), 'only a body'], [body['method'], body['headers'], body['body']]
  t.assert_equal ['GET', SRO_HOST.merge('Content-Length' => '0'), ''], [empty['method'], empty['headers'], empty['body']]
  t.assert_equal ['GET', SRO_HOST, ''], [none['method'], none['headers'], none['body']]
end

t.assert('sub_request options', 'a call with options sends nothing of the request of the client') do
  authorization = "Bearer #{SecureRandom.hex(16)}"
  cookie = "session=#{SecureRandom.hex(16)}"
  options, plain, added = sro_call('/content/client', { 'Authorization' => authorization, 'Cookie' => cookie, 'User-Agent' => 'client/1.0',
                                                        'X-Forwarded-For' => '198.51.100.7' }, 'the body of the client')
  got = sro_received(options)
  t.assert_equal ['GET', ''], [got['method'], got['body']]
  expected = SRO_HOST.merge('X-Purpose' => 'options', 'X-Added' => 'by the subrequest', 'X-Cookie-Variable' => '[]', 'X-Agent-Variable' => '[]',
                            'X-Forwarded-Variable' => '[]', 'X-Host-Variable' => '[first.sub-request.example]', 'X-Host-Header' => '[]')
  t.assert_equal expected, got['headers']

  # without options: the headers of the client, and no body
  got = sro_received(plain)
  t.assert_equal ['GET', ''], [got['method'], got['body']]
  t.assert_equal SRO_HOST.merge('Authorization' => authorization, 'Cookie' => cookie, 'User-Agent' => 'client/1.0', 'X-Forwarded-For' => '198.51.100.7'),
                 got['headers']

  # the header that a handler of the subrequest added stays there
  t.assert_equal nil, added
end

t.assert('sub_request options', '$host is that of the Host in headers:, or the first name of the server, and never that of the client') do
  # a request of the client with the port in its Host
  body = sro_send(18277, "GET /content/host HTTP/1.1\r\nHost: gateway.example:8080\r\n")[3]
  *calls, hostname = JSON.parse(body)
  got = calls.map { |res| sro_received(res)['headers'] }.map { |h| %w[X-Host-Header X-Host-Variable X-Port-Variable].map { |name| h[name] } }
  t.assert_equal [%w([] [first.sub-request.example] []),
                  %w([service.example] [service.example] []),
                  %w([Service.Example:8443] [service.example] [8443]),
                  %w([[2001:DB8::1]:8443] [[2001:db8::1]] [8443]),
                  %w([] [first.sub-request.example] []),
                  # without options
                  %w([gateway.example:8080] [gateway.example] [8080])], got
  # the request of the client keeps its own
  t.assert_equal 'gateway.example', hostname
end

t.assert('sub_request options', 'the length of the body of the call stays when a handler of the subrequest assigns another one') do
  got = sro_call('/content/length').map { |res| sro_received(res) }
  t.assert_equal [['6', '[6]', '[6]', 'a body'], ['0', '[0]', '[0]', ''], [nil, '[]', '[]', '']],
                 got.map { |g| [*%w[Content-Length X-Length-Variable X-Length-Map].map { |name| g['headers'][name] }, g['body']] }
  t.assert_equal [nil, nil, nil], got.map { |g| g['headers']['Transfer-Encoding'] }
end

t.assert('sub_request options', 'an mruby handler of the subrequest reads the method, the headers and the body of the call') do
  res = sro_send(18277, "GET /content/local HTTP/1.1\r\nHost: gateway.example\r\nCookie: a=1\r\n")
  t.assert_equal '["POST", "a body", "local", nil, true]', JSON.parse("[#{res[3]}]")[0]
end

t.assert('sub_request options', 'the values of headers:') do
  lists, variables, bytes, sent = sro_call('/content/headers')
  got = sro_received(lists)
  t.assert_equal %w[one two three], got['repeated']
  t.assert_equal %w[Host X-Empty X-Repeated X-Symbol], got['headers'].keys.sort
  t.assert_equal ['', 'symbol'], [got['headers']['X-Empty'], got['headers']['X-Symbol']]

  # nginx reads the headers of the call where it keeps those of a client
  got = sro_received(variables)['headers']
  t.assert_equal ['[a=1; b=2]', '[gateway/1.0]', '[192.0.2.1, 192.0.2.2]'],
                 [got['X-Cookie-Variable'], got['X-Agent-Variable'], got['X-Forwarded-Variable']]
  t.assert_equal ['127.0.0.1:18278', '[service.example]', '[service.example]'], [got['Host'], got['X-Host-Variable'], got['X-Host-Header']]

  # a name that nginx knows and keeps no field for, after the header with
  # three values has filled the first part of the list of headers
  got = sro_received(sro_call('/content/no_field'))['headers']
  t.assert_equal ['sent', '[]'], [got['X-After'], got['X-Host-Header']]

  # every byte that RFC 9110 allows in a value
  t.assert_equal sent, sro_received(bytes)['bytes']
end

t.assert('sub_request options', 'a Hash in the place of the query') do
  res = sro_call('/content/query')
  t.assert_equal ['[q1=foo]', '[q1=foo&q2=a%20b]', '[method=x&body=y]', '[q1=foo]', '[method=x]', '[q=1]', '[]', '[]'], res[0, 8]
  t.assert_true res[8].start_with?('ArgumentError: :q1 is not an option of Nginx::Async::HTTP.sub_request')
  t.assert_equal 'ArgumentError: the options of Nginx::Async::HTTP.sub_request are a Hash, not String', res[9]
  t.assert_equal 0, sro_count('POST /service/query')
end

t.assert('sub_request options', 'a mistake raises before the subrequest is posted') do
  res = sro_call('/content/errors')
  t.assert_equal 'ArgumentError: the header "Content-Length" is set from body:, not from headers:', res['tchar']

  t.assert_equal 26, res['names'].size
  res['names'].each { |e| t.assert_true e.start_with?('ArgumentError: the header name "') && e.end_with?('" is not a token of RFC 9110') }
  t.assert_equal 'ArgumentError: the header name "a\r\nX-Injected: b" is not a token of RFC 9110', res['names'][3]

  # the message names the header, and does not hold its value
  t.assert_equal ['ArgumentError: the value of the header "Authorization" holds a control character'], res['values'].uniq
  t.assert_equal 8, res['values'].size

  t.assert_equal ['ArgumentError: the header "Host" is not one host, with or without a port'], res['hosts'].uniq
  t.assert_equal 8, res['hosts'].size

  t.assert_equal 6, res['framing'].size
  res['framing'].each { |e| t.assert_true e.start_with?('ArgumentError: the header ') && e.end_with?(' is set from body:, not from headers:') }

  t.assert_equal 8, res['methods'].size
  res['methods'].each { |e| t.assert_true e.start_with?('ArgumentError: method: of Nginx::Async::HTTP.sub_request does not take "') }

  t.assert_equal 10, res['types'].size
  res['types'].each { |e| t.assert_true e.start_with?('TypeError: ') }

  t.assert_equal 3, res['options'].size
  res['options'].each { |e| t.assert_true e.start_with?('ArgumentError: ') && e.include?(' is not an option of Nginx::Async::HTTP.sub_request') }

  t.assert_equal 'RuntimeError: http_sub_request path len is 0', res['location']
  t.assert_equal 'ArgumentError: the query must not contain CR, LF or NUL', res['query']

  # the service got nothing, and the handler goes on
  %w[GET POST].each { |method| t.assert_equal 0, sro_count("#{method} /service/errors") }
  t.assert_equal '[after=1]', res['after']
end

t.assert('sub_request options', 'a body of 64 KB arrives whole') do
  res, sha = sro_call('/content/large')
  got = sro_received(res)
  t.assert_equal "65536 bytes #{sha}", got['body']
  t.assert_equal '65536', got['headers']['Content-Length']
end

t.assert('sub_request options', 'proxy_next_upstream sends the whole body to the next server') do
  posts = sro_count('POST /closing/post')
  res, body, post = sro_call('/content/retry')
  got = sro_received(res)
  t.assert_equal [200, 'PUT', '/closing/put', body], [res['status'], got['method'], got['uri'], got['body']]
  t.assert_equal body.bytesize.to_s, got['headers']['Content-Length']
  t.assert_equal [502, posts], [post, sro_count('POST /closing/post')]
end

t.assert('sub_request options', 'the body reaches a service over HTTP/2') do
  post, body, empty = sro_call('/content/http2')
  got = sro_received(post)
  t.assert_equal ['POST', body, 'http2', body.bytesize.to_s],
                 [got['method'], got['body'], got['headers']['x-purpose'], got['headers']['content-length']]
  got = sro_received(empty)
  t.assert_equal ['POST', '', '0'], [got['method'], got['body'], got['headers']['content-length']]
end

t.assert('sub_request options', 'a HEAD has the status and the headers, whatever the length of the response') do
  local, service = sro_call('/content/head')
  t.assert_equal [200, ''], [local['status'], local['body']]
  t.assert_equal [200, 'sub-request-options', ''], [service['status'], service['service'], service['body']]
end

t.assert('sub_request options', 'client_max_body_size of the location bounds the body') do
  before = sro_count('POST /small/limit')
  t.assert_equal [200, 413], sro_call('/content/small')
  t.assert_equal before + 1, sro_count('POST /small/limit')
end

t.assert('sub_request options', 'a handler that runs while nginx discards the body of the client sends its own body') do
  status, line, _, body = sro_send(18277, "POST /discarded HTTP/1.1\r\nHost: gateway.example\r\nContent-Length: 20\r\n", '0123456789', '0123456789')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK'], [status, line]
  got = sro_received(JSON.parse(body))
  t.assert_equal ['POST', '16', 'token=abc&hint=x'], [got['method'], got['headers']['Content-Length'], got['body']]
end

# The variables: a request to the server variables.example of 18277, whose
# proxy_set_header sends them to the service for the request and for the calls
# that its access handler makes (test/html/sub_request_options_variables.rb).
# Returns the X-*-Variable and X-Forwarded-For that the service received from
# the request, what it received from the two calls and the variables after
# them, and the line of the request in the access log.
SRO_CLIENT = { 'Cookie' => "session=#{SecureRandom.hex(16)}", 'User-Agent' => 'client/1.0', 'X-Forwarded-For' => '198.51.100.7', 'X-Role' => 'admin' }.freeze
SRO_LOG = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'logs', 'sub_request_options.log')

def sro_variables(path)
  id = SecureRandom.hex(8)
  head = "GET #{path} HTTP/1.1\r\nHost: variables.example\r\nX-Case: #{id}\r\n"
  SRO_CLIENT.each { |name, value| head += "#{name}: #{value}\r\n" }
  _, _, fields, body = sro_send(18277, head)

  # nginx writes the line after the response
  line = nil
  600.times do
    line = File.readlines(SRO_LOG).find { |l| l.include?(id) }
    break if line

    sleep 0.1
  end
  [sro_seen(JSON.parse(body)['headers']), JSON.parse(fields['x-calls'] || '[]'), JSON.parse(line).reject { |name, _| name == 'case' }]
end

def sro_seen(headers)
  headers.select { |name, _| name.end_with?('-Variable') || name == 'X-Forwarded-For' }
end

# What the service and the access log get from the request of a client when
# its handler makes no call.
SRO_SEEN = { 'X-Forwarded-For' => '198.51.100.7, 127.0.0.1', 'X-Cookie-Variable' => "[#{SRO_CLIENT['Cookie']}]", 'X-Agent-Variable' => '[client/1.0]',
             'X-Role-Variable' => '[admin]', 'X-Set-Variable' => '[by set]', 'X-Ruby-Variable' => '[by Ruby]' }.freeze
SRO_LOGGED = { 'forwarded' => '198.51.100.7, 127.0.0.1', 'cookie' => SRO_CLIENT['Cookie'], 'agent' => 'client/1.0', 'role' => 'admin', 'set' => 'by set',
               'ruby' => 'by Ruby', 'upstream' => '200 127.0.0.1:18278' }.freeze

t.assert('sub_request options', 'a call does not change the variables of the request of the client') do
  %w[/request/none /used/none /request/options /used/options].each do |path|
    seen, calls, logged = sro_variables(path)
    id = seen.delete('X-Id-Variable')
    t.assert_equal [path, 32], [path, id.length]
    t.assert_equal [path, SRO_SEEN], [path, seen]
    t.assert_equal [path, SRO_LOGGED.merge('id' => id)], [path, logged]
    t.assert_equal [path, { 'set' => 'by set', 'ruby' => 'by Ruby', 'id' => id }], [path, calls[2]] if path.end_with?('options')
  end
end

t.assert('sub_request options', 'the variables of a call come from its headers, and keep what the configuration and Ruby decided') do
  # a map that the request used before the call keeps its value; another one
  # is computed from the headers of the call. $request_id is that of the
  # request, also when nothing used it before the call (/request/).
  { '/request/options' => 'none', '/used/options' => 'admin' }.each do |path, role|
    seen, calls, = sro_variables(path)
    read, write = calls.map { |headers| sro_seen(headers) }
    expected = { 'X-Forwarded-For' => '127.0.0.1', 'X-Cookie-Variable' => '[]', 'X-Agent-Variable' => '[]', 'X-Role-Variable' => "[#{role}]",
                 'X-Set-Variable' => '[by set]', 'X-Ruby-Variable' => '[by Ruby]', 'X-Id-Variable' => seen['X-Id-Variable'] }
    t.assert_equal [path, expected], [path, read]
    written = { 'X-Set-Variable' => '[by the location]', 'X-Ruby-Variable' => '[by the location]' }
    t.assert_equal [path, expected.merge(written)], [path, write]
  end
end

t.assert('sub_request options', 'each call of a handler has the variables of its own headers') do
  got = JSON.parse(sro_send(18277, "GET /twice HTTP/1.1\r\nHost: variables.example\r\n")[3]).map { |res| res['headers'] }
  t.assert_equal [['one.example', '[one]'], ['two.example', '[two]']], got.map { |headers| [headers['Host'], headers['X-Tenant-Variable']] }
end

t.assert('sub_request options', 'a call without options shares the variables of the request') do
  %w[/request/plain /used/plain].each do |path|
    seen, calls, logged = sro_variables(path)
    id = seen['X-Id-Variable']
    shared = SRO_SEEN.merge('X-Id-Variable' => id)
    written = { 'X-Set-Variable' => '[by the location]', 'X-Ruby-Variable' => '[by the location]' }
    t.assert_equal [path, shared, shared.merge(written)], [path, sro_seen(calls[0]), sro_seen(calls[1])]
    t.assert_equal [path, { 'set' => 'by the location', 'ruby' => 'by the location', 'id' => id }], [path, calls[2]]
    t.assert_equal [path, shared.merge(written)], [path, seen]
    t.assert_equal [path, SRO_LOGGED.merge('set' => 'by the location', 'ruby' => 'by the location', 'id' => id)], [path, logged]
  end
end

%w[content rewrite access].each do |kind|
  %w[wait sleep].each do |name|
    path = "/#{kind}/#{name}"
    t.assert('sub_request options', "#{path}: the handler resumes once") do
      befores = sro_count("before #{path}")
      afters = sro_count("after #{path}")
      res = sro_call(path)
      got = sro_received(res)
      t.assert_equal [200, 'POST', path], [res['status'], got['method'], got['body']]
      t.assert_equal [befores + 1, afters + 1], [sro_count("before #{path}"), sro_count("after #{path}")]
    end
  end
end

# The sample of docs/guides/http-api.md: an access handler on 18279 that asks
# a stand-in of an authorization server about the token of each request.
def http_api_setup(dict, key, value)
  sro_send(18278, "GET /_setup HTTP/1.1\r\nHost: auth.example.com\r\nX-Dict: #{dict}\r\nX-Key: #{key}\r\nX-Value: #{value}\r\n")[3]
end

def http_api_get(authorization)
  head = "GET /documents/42 HTTP/1.1\r\nHost: 127.0.0.1:18279\r\n"
  head += "Authorization: #{authorization}\r\n" if authorization
  sro_send(18279, head)
end

access_token = SecureRandom.hex(16)
gateway_credentials = ["gateway:#{SecureRandom.hex(16)}"].pack('m0')

t.assert('guide http-api', 'the request and the response of the sample') do
  t.assert_equal 'ok', http_api_setup('http_api_credentials', 'gateway', gateway_credentials)
  t.assert_equal 'ok', http_api_setup('http_api_stand_in', 'gateway', gateway_credentials)
  t.assert_equal 'ok', http_api_setup('http_api_stand_in', "subject #{access_token}", 'agent-7')

  request = File.read(html_path('guide_http_api.request')).sub('ACCESS_TOKEN', access_token)
  status, raw = tcp_client(18279, request.split("\n").join("\r\n") + "\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  expected_head, expected_body = File.read(html_path('guide_http_api.response')).split("\n\n", 2)
  lines = head.split("\r\n")
  t.assert_equal 'EOF', status
  t.assert_equal [], expected_head.split("\n") - lines
  t.assert_equal expected_head.split("\n")[0], lines[0]
  t.assert_equal expected_body.chomp, body
end

t.assert('guide http-api', 'a request without an active token gets 401') do
  [nil, 'Basic abc', 'Bearer', 'Bearer '].each do |authorization|
    res = http_api_get(authorization)
    t.assert_equal ['HTTP/1.1 401 Unauthorized', 'Bearer realm="documents"'], [res[1], res[2]['www-authenticate']]
  end
  res = http_api_get("Bearer #{SecureRandom.hex(16)}")
  t.assert_equal ['HTTP/1.1 401 Unauthorized', 'Bearer realm="documents", error="invalid_token"'], [res[1], res[2]['www-authenticate']]
end

t.assert('guide http-api', 'the token of the client is escaped in the form') do
  res = http_api_get("Bearer a+b/c==&token=#{access_token}")
  t.assert_equal 'HTTP/1.1 401 Unauthorized', res[1]
  form = sro_send(18278, "GET /_form HTTP/1.1\r\nHost: auth.example.com\r\n")[3]
  t.assert_equal "token=a%2Bb%2Fc%3D%3D%26token%3D#{access_token}&token_type_hint=access_token", form
end

t.assert('guide http-api', 'an answer that is not 200 with JSON lets no request pass') do
  broken = SecureRandom.hex(16)
  http_api_setup('http_api_stand_in', "answer #{broken}", '<html>')
  t.assert_equal 'HTTP/1.1 503 Service Temporarily Unavailable', http_api_get("Bearer #{broken}")[1]

  http_api_setup('http_api_credentials', 'gateway', 'other')
  t.assert_equal 'HTTP/1.1 503 Service Temporarily Unavailable', http_api_get("Bearer #{access_token}")[1]
  http_api_setup('http_api_credentials', 'gateway', gateway_credentials)
  t.assert_equal 'HTTP/1.1 200 OK', http_api_get("Bearer #{access_token}")[1]
end

t.assert('guide http-api', 'a token without a subject that fits a header lets no request pass') do
  ['', ',"sub":7', ',"sub":""', ',"sub":"agent\\r\\n7"', ',"sub":"agent\\u00007"', ',"sub":"agent\\u007f7"'].each do |sub|
    token = SecureRandom.hex(16)
    t.assert_equal 'ok', http_api_setup('http_api_stand_in', "answer #{token}", "{\"active\":true,\"aud\":\"https://api.example.com/documents\",\"scope\":\"documents\"#{sub}}")
    t.assert_equal [sub, 'HTTP/1.1 503 Service Temporarily Unavailable'], [sub, http_api_get("Bearer #{token}")[1]]
  end
end

# The answer of http_api_get for a token whose introspection answer has these
# fields: the status line, WWW-Authenticate and the subject that the API got.
def http_api_answer(fields)
  token = SecureRandom.hex(16)
  http_api_setup('http_api_stand_in', "answer #{token}", JSON.generate({ 'active' => true, 'sub' => 'agent-7' }.merge(fields)))
  res = http_api_get("Bearer #{token}")
  [res[1], res[2]['www-authenticate'], res[3][/"subject":"([^"]*)"/, 1]]
end

t.assert('guide http-api', 'an active token for another service, or one that names no service, gets 401') do
  api = 'https://api.example.com/documents'
  other = 'https://other.example.com'
  [other, [other], [], nil, "#{api}/", { api => true }].each do |aud|
    fields = { 'scope' => 'documents' }
    fields['aud'] = aud unless aud.nil?
    t.assert_equal [aud, ['HTTP/1.1 401 Unauthorized', 'Bearer realm="documents", error="invalid_token"', nil]],
                   [aud, http_api_answer(fields)]
  end
  [api, [other, api]].each do |aud|
    t.assert_equal [aud, ['HTTP/1.1 200 OK', nil, 'agent-7']], [aud, http_api_answer('aud' => aud, 'scope' => 'openid documents')]
  end
end

t.assert('guide http-api', 'a token without the scope gets 403') do
  [nil, '', 'openid', 'documents:list'].each do |scope|
    fields = { 'aud' => 'https://api.example.com/documents' }
    fields['scope'] = scope unless scope.nil?
    t.assert_equal [scope, ['HTTP/1.1 403 Forbidden', 'Bearer realm="documents", error="insufficient_scope", scope="documents"', nil]],
                   [scope, http_api_answer(fields)]
  end
end

t.report
