# What nginx reads for a request header after a script changed it with
# Nginx::Headers_in#delete or #[]=. nginx keeps a field for the headers that it
# uses itself ($http_user_agent, $proxy_add_x_forwarded_for and Range read
# one), and the field of a header that the client sent follows the change: it
# has the headers that the request has then, in their order. A header that a
# script adds without one of the client, or after it deleted that one, does not
# come into the field: nginx itself goes on without it.
# Config: test/conf/conf.d/58-header-fields.conf (port 18299), which runs
# test/html/request_header_fields.rb for the changes that the query names.

t = SimpleTest.new "ngx_mruby test: the request headers that nginx reads after a script changed them"

# One request of HTTP/1.0 on its own connection with exactly the given header
# lines. Returns the head and the body of the response.
def header_fields(path, headers, method = 'GET', body = '')
  request = "#{method} #{path} HTTP/1.0\r\n" + headers.map { |line| "#{line}\r\n" }.join + "\r\n" + body
  status, raw = tcp_client(18299, request)
  return ["#{status} without a response", ''] if raw.empty?

  head, rest = raw.split("\r\n\r\n", 2)
  [head.to_s, rest.to_s]
end

# The lines "name=value" of a body, as a Hash
def header_values(body)
  values = {}
  body.split("\n").each do |line|
    name, value = line.split('=', 2)
    values[name] = value
  end
  values
end

def last_log_lines(count)
  File.open(File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'request_header_fields.log')) { |f| f.read }.split("\n").last(count)
end

def last_log_line
  last_log_lines(1)[0]
end

CLIENT = ['Host: localhost', 'User-Agent: client', 'Referer: http://localhost/', 'X-Last: last']
TWENTY = (1..20).map { |i| 'X-H%02d: %d' % [i, i] }

# [what, changes, headers of the request, what nginx reads after the changes]
[
  ['a header in the middle, deleted', '-User-Agent', CLIENT,
   { 'agent' => '', 'referer' => 'http://localhost/', 'last' => 'last' }],
  ['the first header, deleted', '-User-Agent', ['User-Agent: client', 'X-Last: last'],
   { 'agent' => '', 'last' => 'last' }],
  ['the last header, deleted', '-User-Agent', ['X-Last: last', 'User-Agent: client'],
   { 'agent' => '', 'last' => 'last' }],
  ['the only header, deleted', '-User-Agent', ['User-Agent: client'], { 'agent' => '' }],
  ['Referer, deleted', '-Referer', CLIENT, { 'agent' => 'client', 'referer' => '' }],
  ['Host, deleted: $host stays', '-Host', CLIENT, { 'http_host' => '', 'host' => 'localhost' }],
  ['a header deleted by a name in other case', '-user-agent', CLIENT, { 'agent' => '' }],
  ['the last header deleted, and another one added', '-User-Agent&X-Added:script', ['X-Last: last', 'User-Agent: client'],
   { 'agent' => '', 'added' => 'script', 'last' => 'last' }],
  ['the only header deleted, and another one added', '-User-Agent&X-Added:script', ['User-Agent: client'],
   { 'agent' => '', 'added' => 'script' }],
  ['a header, replaced', 'User-Agent:script', CLIENT, { 'agent' => 'script', 'referer' => 'http://localhost/' }],
  ['the last header, replaced twice', 'User-Agent:one&User-Agent:two', ['X-Last: last', 'User-Agent: client'],
   { 'agent' => 'two', 'last' => 'last' }],
  ['Host, replaced: $host stays', 'Host:script', CLIENT, { 'http_host' => 'script', 'host' => 'localhost' }],
  ['a header that the client did not send, added', 'User-Agent:script', ['Host: localhost'], { 'agent' => '' }],
  ['a header that the client did not send, added and replaced', 'User-Agent:one&User-Agent:two', ['Host: localhost'],
   { 'agent' => '' }],
  ['a header, added and deleted', 'User-Agent:script&-User-Agent', ['Host: localhost'], { 'agent' => '' }],
  ['a header, deleted and added', '-User-Agent&User-Agent:script', CLIENT, { 'agent' => '' }],
  ['the 21st header, deleted', '-User-Agent', TWENTY + ['User-Agent: client', 'X-Last: last'],
   { 'agent' => '', 'last' => 'last' }],
  ['the 21st and last header deleted, and another one added', '-User-Agent&X-Added:script', TWENTY + ['User-Agent: client'],
   { 'agent' => '', 'added' => 'script' }],
  ['a header before 20 others, deleted', '-User-Agent', ['User-Agent: client'] + TWENTY + ['X-Last: last'],
   { 'agent' => '', 'last' => 'last' }],
  ['a header after 20 others, replaced', 'User-Agent:script', TWENTY + ['User-Agent: client', 'X-Last: last'],
   { 'agent' => 'script', 'last' => 'last' }],
].each do |what, changes, headers, expected|
  t.assert('request header fields', "#{what} (/read?#{changes})") do
    _, body = header_fields("/read?#{changes}", headers)
    values = header_values(body)
    t.assert_equal expected, expected.keys.inject({}) { |h, name| h.merge(name => values[name]) }
  end
end

t.assert('request header fields', 'a request of HTTP/0.9, which has no headers: a header, added (/read?User-Agent:script)') do
  _, body = tcp_client(18299, "GET /read?User-Agent:script\r\n")
  t.assert_equal '', header_values(body)['agent']
end

# Two or more lines of one name. #delete of the 2.x line deletes one line, the
# first one; #[]= replaces all of them.
LINES = ['Cookie: a=1', 'X-Forwarded-For: 192.0.2.1', 'Cookie: b=2', 'X-Forwarded-For: 192.0.2.2', 'X-Forwarded-For: 192.0.2.3']
[
  ['the first line, deleted', '-Cookie&-X-Forwarded-For',
   { 'cookie' => 'b=2', 'forwarded' => '192.0.2.2, 192.0.2.3', 'cookie_a' => '', 'cookie_b' => '2' }],
  ['two lines, deleted', '-Cookie&-Cookie&-X-Forwarded-For&-X-Forwarded-For',
   { 'cookie' => '', 'forwarded' => '192.0.2.3', 'cookie_a' => '', 'cookie_b' => '' }],
  ['all lines, deleted', '-X-Forwarded-For&-X-Forwarded-For&-X-Forwarded-For', { 'cookie' => 'a=1; b=2', 'forwarded' => '' }],
  ['all lines deleted, and one added', '-X-Forwarded-For&-X-Forwarded-For&-X-Forwarded-For&X-Forwarded-For:198.51.100.1',
   { 'cookie' => 'a=1; b=2', 'forwarded' => '' }],
  ['the first line deleted, and the others replaced', '-X-Forwarded-For&X-Forwarded-For:198.51.100.1',
   { 'forwarded' => '198.51.100.1' }],
  ['all lines, replaced by one', 'X-Forwarded-For:198.51.100.1&Cookie:c=3',
   { 'cookie' => 'c=3', 'forwarded' => '198.51.100.1', 'cookie_a' => '' }],
  ['all lines, replaced by two', 'X-Forwarded-For:198.51.100.1,198.51.100.2&Cookie:c=3,a=4',
   { 'cookie' => 'c=3; a=4', 'forwarded' => '198.51.100.1, 198.51.100.2', 'cookie_a' => '4', 'cookie_b' => '' }],
  ['replaced by two lines, and the first of them deleted',
   'X-Forwarded-For:198.51.100.1,198.51.100.2&-X-Forwarded-For', { 'forwarded' => '198.51.100.2' }],
].each do |what, changes, expected|
  t.assert('request header fields', "lines of one name: #{what} (/read?#{changes})") do
    _, body = header_fields("/read?#{changes}", LINES)
    values = header_values(body)
    t.assert_equal expected, expected.keys.inject({}) { |h, name| h.merge(name => values[name]) }
  end
end

# The upstream receives $proxy_add_x_forwarded_for and $http_user_agent in
# X-Seen, and the headers of the request themselves.
[
  ['X-Forwarded-For, deleted', '-X-Forwarded-For', ['X-Forwarded-For: 192.0.2.1'],
   'seen=127.0.0.1;client forwarded= agent=client'],
  ['X-Forwarded-For, not changed', 'X-Added:script', ['X-Forwarded-For: 192.0.2.1'],
   'seen=192.0.2.1, 127.0.0.1;client forwarded=192.0.2.1 agent=client'],
  ['X-Forwarded-For, replaced by two lines', 'X-Forwarded-For:198.51.100.1,198.51.100.2', ['X-Forwarded-For: 192.0.2.1'],
   'seen=198.51.100.1, 198.51.100.2, 127.0.0.1;client forwarded=198.51.100.1, 198.51.100.2 agent=client'],
  ['X-Forwarded-For that the client did not send, added', 'X-Forwarded-For:198.51.100.1', [],
   'seen=127.0.0.1;client forwarded=198.51.100.1 agent=client'],
  ['User-Agent, deleted', '-User-Agent', ['X-Forwarded-For: 192.0.2.1'],
   'seen=192.0.2.1, 127.0.0.1; forwarded=192.0.2.1 agent='],
  ['User-Agent, replaced', 'User-Agent:script', [], 'seen=127.0.0.1;script forwarded= agent=script'],
].each do |what, changes, headers, expected|
  t.assert('request header fields', "sent to an upstream: #{what} (/forward?#{changes})") do
    _, body = header_fields("/forward?#{changes}", headers + ['User-Agent: client'])
    t.assert_equal expected, body
  end
end

# The access log, which nginx writes after the response
[
  ['the last header deleted, and another one added', '-User-Agent&X-Added:script', ['User-Agent: client'], 'agent=- added=script'],
  ['a header, replaced', 'User-Agent:script', ['User-Agent: client'], 'agent=script added=-'],
  ['a header that the client did not send, added', 'User-Agent:script', [], 'agent=- added=-'],
  ['no change', '', ['User-Agent: client'], 'agent=client added=-'],
].each do |what, changes, headers, expected|
  t.assert('request header fields', "in the access log: #{what} (/logged?#{changes})") do
    header_fields("/logged?#{changes}", ['Host: localhost'] + headers)
    t.assert_equal expected, last_log_line
  end
end

# nginx's filters for a part of a file, a file that did not change, and a
# compressed one. /file is a file of 10 bytes, "0123456789".
[
  ['Range, not changed', '/file', ['Range: bytes=0-3'], '206', '0123'],
  ['Range, deleted', '/file?-Range', ['Range: bytes=0-3'], '200', '0123456789'],
  ['Range, replaced', '/file?Range:bytes=4-5', ['Range: bytes=0-3'], '206', '45'],
  ['Range that the client did not send, added', '/file?Range:bytes=7-9', [], '200', '0123456789'],
  ['If-None-Match, deleted', '/file?-If-None-Match', ['If-None-Match: *'], '200', '0123456789'],
  ['If-None-Match, replaced', '/file?If-None-Match:*', ['If-None-Match: "other"', 'X-Last: last'], '304', ''],
  ['If-None-Match that the client did not send, added', '/file?If-None-Match:*', [], '200', '0123456789'],
].each do |what, path, headers, status, expected|
  t.assert('request header fields', "nginx's filters for a file: #{what} (#{path})") do
    head, body = header_fields(path, headers)
    t.assert_equal status, head.split(' ')[1]
    t.assert_equal expected, body
  end
end
[
  ['Accept-Encoding, not changed', '/gzip', ['Accept-Encoding: gzip'], 'gzip'],
  ['Accept-Encoding, deleted', '/gzip?-Accept-Encoding', ['Accept-Encoding: gzip'], nil],
  ['Accept-Encoding, replaced', '/gzip?Accept-Encoding:gzip', ['Accept-Encoding: identity', 'X-Last: last'], 'gzip'],
  ['Accept-Encoding that the client did not send, added', '/gzip?Accept-Encoding:gzip', [], nil],
].each do |what, path, headers, encoding|
  t.assert('request header fields', "nginx's gzip filter: #{what} (#{path})") do
    head, _ = header_fields(path, headers)
    line = head.split("\r\n").find { |l| l.start_with?('Content-Encoding:') }
    t.assert_equal encoding, line && line.split(': ', 2)[1]
  end
end

# A subrequest has the headers that the request had when it was made. A change
# in one of the two does not reach the other.
t.assert('request header fields', 'a subrequest deletes a header and adds one (/subrequest)') do
  _, body = header_fields('/subrequest', ['Host: localhost', 'User-Agent: client'])
  t.assert_equal "sub: agent=nil added=\"sub\"\nmain: agent=\"client\" added=nil", body
  t.assert_equal 'agent=client added=-', last_log_line
end
[
  ['no change before the mirror subrequest', '', 'seen=192.0.2.1, 127.0.0.1;client forwarded=192.0.2.1 agent=client added=-'],
  ['a header deleted before it', '-X-Forwarded-For', 'seen=127.0.0.1;client forwarded=- agent=client added=-'],
  ['a header replaced before it', 'User-Agent:script', 'seen=192.0.2.1, 127.0.0.1;script forwarded=192.0.2.1 agent=script added=-'],
].each do |what, changes, expected|
  t.assert('request header fields', "a mirror subrequest, and changes after it was made: #{what} (/mirrored?#{changes})") do
    _, body = header_fields("/mirrored?#{changes}", ['X-Forwarded-For: 192.0.2.1', 'User-Agent: client'])
    t.assert_equal 'main: agent=nil added="main"', body
    t.assert_equal expected, last_log_line
  end
end

t.assert('request header fields', 'a request and its mirror subrequest add a header each (/mirrored_add)') do
  _, body = header_fields('/mirrored_add', ['Host: localhost', 'User-Agent: client'])
  t.assert_equal 'main', body
  t.assert_equal 'agent=client added=main', last_log_line
end

# The first subrequest of the page waits in the second request of these two.
t.assert('request header fields', 'two subrequests of a page add a header each, and one of them waits (/page)') do
  2.times do
    _, body = header_fields('/page', ['Host: localhost'])
    t.assert_equal 'first=first second=second', body
  end
end

# Variables that nginx evaluated before the change: it reads those of a header
# that the script deleted or replaced again. The variable of a header that the
# script only adds keeps its value, and so does one that the configuration set.
CLIENT_USER, SCRIPT_USER = %w(client script).map { |user| 'Basic ' + ["#{user}:"].pack('m').delete("\n") }
[
  ['headers deleted', '-X-Forwarded-For&-User-Agent&-Cookie&-Authorization', ['X-Forwarded-For: 192.0.2.1', 'Cookie: a=1', "Authorization: #{CLIENT_USER}"],
   'before=192.0.2.1, 127.0.0.1;client;1;client;;declared seen=127.0.0.1;;;;;declared', 'agent=- added=-'],
  ['headers replaced', "User-Agent:script&Cookie:a=2&Authorization:#{SCRIPT_USER}", ['Cookie: a=1', "Authorization: #{CLIENT_USER}"],
   'before=127.0.0.1;client;1;client;;declared seen=127.0.0.1;script;2;client;;declared', 'agent=script added=-'],
  ['headers that the client did not send, added', "X-Forwarded-For:198.51.100.1&Cookie:a=2&Authorization:#{SCRIPT_USER}&X-Added:script", [],
   'before=127.0.0.1;client;;;;declared seen=127.0.0.1;client;;;;declared', 'agent=client added=-'],
  ['a header deleted, and another one added', '-User-Agent&X-Added:script', [],
   'before=127.0.0.1;client;;;;declared seen=127.0.0.1;;;;;declared', 'agent=- added=-'],
].each do |what, changes, headers, expected, log|
  t.assert('request header fields', "variables evaluated before the change: #{what}") do
    _, body = header_fields("/evaluated?#{changes.gsub(' ', '+')}", ['Host: localhost', 'User-Agent: client', 'X-Declared: client'] + headers)
    t.assert_equal expected, body
    t.assert_equal log, last_log_line
  end
end

# auth_basic checks the credentials that the client sent, and $remote_user is
# their user, also when a script puts those of an upstream in their place. A
# client whose credentials the script deleted has none.
def credentials(user, password)
  'Basic ' + ["#{user}:#{password}"].pack('m').delete("\n")
end
RIGHT, WRONG, SCRIPT = credentials('client', 'client'), credentials('client', 'other'), credentials('script', 'script')
[
  ['no change, the right password', '', ["Authorization: #{RIGHT}"], '200', "user=client authorization=#{RIGHT}"],
  ['no change, a wrong password', '', ["Authorization: #{WRONG}"], '401', nil],
  ['replaced, the right password', "Authorization:#{SCRIPT}", ["Authorization: #{RIGHT}", 'X-Last: last'], '200', "user=client authorization=#{SCRIPT}"],
  ['replaced, the right password in the last header', "Authorization:#{SCRIPT}", ['X-First: first', "Authorization: #{RIGHT}"], '200', "user=client authorization=#{SCRIPT}"],
  ['replaced, a wrong password', "Authorization:#{SCRIPT}", ["Authorization: #{WRONG}", 'X-Last: last'], '401', nil],
  ['replaced, a wrong password in the last header', "Authorization:#{SCRIPT}", ['X-First: first', "Authorization: #{WRONG}"], '401', nil],
  ['replaced twice, a wrong password', "Authorization:#{RIGHT}&Authorization:#{SCRIPT}", ["Authorization: #{WRONG}", 'X-Last: last'], '401', nil],
  ['replaced and deleted, the right password', "Authorization:#{SCRIPT}&-Authorization", ["Authorization: #{RIGHT}", 'X-Last: last'], '401', nil],
  ['added, no credentials of the client', "Authorization:#{SCRIPT}", ['X-First: first'], '401', nil],
  ['deleted, the right password', '-Authorization', ["Authorization: #{RIGHT}", 'X-Last: last'], '401', nil],
  ['deleted and added, the right password', "-Authorization&Authorization:#{SCRIPT}", ["Authorization: #{RIGHT}", 'X-Last: last'], '401', nil],
].each do |what, changes, headers, status, expected|
  t.assert('request header fields', "auth_basic: Authorization, #{what}") do
    File.open(File.join(ENV['NGINX_INSTALL_DIR'], 'html', 'request_header_fields.users'), 'w') do |f|
      f.write "client:{PLAIN}client\nscript:{PLAIN}script\n"
    end
    head, body = header_fields("/auth_basic?#{changes.gsub(' ', '+')}", ['Host: localhost'] + headers)
    t.assert_equal expected, body if expected
    t.assert_equal status, head.split(' ')[1]
  end
end

# The variables of a subrequest that changes its headers stay in it. The
# request that made it gets the variable that the subrequest set.
t.assert('request header fields', 'a subrequest changes headers, and both use the variables (/subrequest_variables)') do
  _, body = header_fields('/subrequest_variables', ['Host: localhost', 'User-Agent: client', 'Cookie: a=client'])
  t.assert_equal 'sub=;sub;a=sub seen=client;;a=client', body
  t.assert_equal 'agent=client added=-', last_log_line
end
t.assert('request header fields', 'a mirror subrequest changes headers, and the access log (/mirrored_variables)') do
  _, body = header_fields('/mirrored_variables', ['Host: localhost', 'User-Agent: client'])
  t.assert_equal 'received=[]', body
  t.assert_equal 'agent=client added=-', last_log_line
end
t.assert('request header fields', 'a request changes headers after two mirror subrequests were made, and one of them does too (/mirrored_twice)') do
  _, body = header_fields('/mirrored_twice', ['Host: localhost', 'User-Agent: client'])
  t.assert_equal 'main', body
  t.assert_equal ['seen=second; forwarded=- agent=client added=-', 'agent=client added=main'], last_log_lines(2)
end

# The body of a request, and the request after it on the same connection.
# nginx reads the body as it came, whatever happens to the headers. /read
# discards it, and /forward_body sends it to an upstream.
AFTER = "GET /read HTTP/1.1\r\nHost: after\r\nConnection: close\r\n\r\n"
LENGTH_5 = "Content-Length: 5\r\n\r\nhello"
CHUNKED_5 = "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
def two_responses(path, rest)
  _, raw = tcp_client(18299, "POST #{path} HTTP/1.1\r\nHost: first\r\n#{rest}#{AFTER}")
  raw.split("HTTP/1.1 200 OK\r\n")[1..-1] || []
end
[
  ['Content-Length, deleted', '-Content-Length', LENGTH_5],
  ['Content-Length, replaced by a smaller one', 'Content-Length:1', LENGTH_5],
  ['Content-Length, replaced by a larger one', 'Content-Length:500', LENGTH_5],
  ['Content-Length, added to a body in chunks', 'Content-Length:1', CHUNKED_5],
  ['Transfer-Encoding, deleted', '-Transfer-Encoding', CHUNKED_5],
].each do |what, changes, rest|
  t.assert('request header fields', "a body that nginx discards, and the next request: #{what} (/read?#{changes})") do
    responses = two_responses("/read?#{changes}", rest)
    t.assert_equal %w(first after), responses.map { |response| header_values(response)['http_host'] }
  end
end
[
  ['Content-Length, deleted', '-Content-Length', LENGTH_5],
  ['Transfer-Encoding, deleted', '-Transfer-Encoding', CHUNKED_5],
].each do |what, changes, rest|
  t.assert('request header fields', "a body sent to an upstream, and the next request: #{what} (/forward_body?#{changes})") do
    responses = two_responses("/forward_body?#{changes}", rest)
    t.assert_equal 2, responses.length
    t.assert_equal 'variable=5 length=5 body=hello', responses[0].to_s.split("\r\n").find { |line| line.include?('variable=') }
    t.assert_equal 'after', header_values(responses[1].to_s)['http_host']
  end
end

# Two passes to FastCGI in one request: nginx reads the lines of one name that
# the script set before the second pass. No server listens on the socket.
t.assert('request header fields', 'two lines of Cookie, set between two passes to FastCGI (/fastcgi)') do
  head, _ = header_fields('/fastcgi', ['Host: localhost', 'Cookie: a=1'])
  t.assert_equal 'HTTP/1.1 502 Bad Gateway', head.split("\r\n").first
  _, body = header_fields('/read', ['Host: after'])
  t.assert_equal 'after', header_values(body)['http_host']
end

t.report
