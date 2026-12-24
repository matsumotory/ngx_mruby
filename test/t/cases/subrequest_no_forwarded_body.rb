# Nginx::Async::HTTP.sub_request sends a body-less GET to the subrequest's
# location, so the upstream that the subrequest's location proxies to receives
# no Content-Length and no body, whatever the client sent. Config:
# test/conf/conf.d/77-subrequest-no-forwarded-body.conf (ports 18291, 18292).
#
# - a client that sends a Content-Length and a body: the recorder receives no
#   Content-Length (the length the client declared and the subrequest never
#   read does not reach the upstream);
# - a client that sends a chunked body: the recorder receives no
#   Transfer-Encoding and no Content-Length;
# - the method the recorder receives is GET in both cases;
# - the same for a location of the subrequest that passes $content_length,
#   $http_content_length and $http_transfer_encoding on: nginx sends those of the
#   subrequest, which has no body, and the client's request keeps its own. A
#   handler of that location reads those of the client;
# - a proxy_set_header of the server block that passes $content_length on for
#   both requests, where the subrequest is the first one to use the variable:
#   the upstream receives the client's request once, with its length and body.

t = SimpleTest.new "ngx_mruby test: sub_request forwards no body or Content-Length"

# Send a raw request to /c2_main on 18291 and return the body, which is the
# recorder's "cl=[...] te=[...] method=..." line.
def subrequest_recorder_body(raw_request)
  _status, raw = tcp_client(18291, raw_request)
  _head, body = raw.to_s.split("\r\n\r\n", 2)
  body.to_s
end

t.assert('sub_request no body - a client Content-Length is not forwarded', 'POST /c2_main with Content-Length on 18291') do
  body = subrequest_recorder_body("POST /c2_main HTTP/1.0\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n0123456789")
  t.assert_equal 'cl=[] te=[] method=GET', body
end

t.assert('sub_request no body - a chunked client body is not forwarded', 'POST /c2_main chunked on 18291') do
  body = subrequest_recorder_body("POST /c2_main HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\na\r\n0123456789\r\n0\r\n\r\n")
  t.assert_equal 'cl=[] te=[] method=GET', body
end

# [the answer of the subrequest's location, what the handler of the client's
# request had before the call, whether it has the same after the call, and the
# variable that the location of the subrequest can set]
def subrequest_length(location, lines, body)
  request = "POST /c2_length?#{location} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n#{lines}\r\n#{body}"
  subrequest_recorder_body(request.sub('POST', body.empty? ? 'GET' : 'POST')).split("\r\n").find { |l| l.include?('|') }.to_s.split('|')
end

MANY = (1..23).map { |i| "X-Many-#{i}: #{i}\r\n" }.join
LENGTH = ["Content-Length: 10\r\n", '0123456789']
CHUNKS = ["Transfer-Encoding: chunked\r\n", "a\r\n0123456789\r\n0\r\n\r\n"]
[
  ['variable', '$content_length', 'cl=[] te=[] method=GET'],
  ['header', '$http_content_length and $http_transfer_encoding', 'cl=[] te=[] method=GET'],
].each do |location, what, expected|
  t.assert("sub_request no body - a location that passes #{what} on", 'the client sent Content-Length') do
    t.assert_equal [expected, '["10", "10", nil, "10", nil, 3]', 'true', 'parent'], subrequest_length(location, *LENGTH)
  end
  t.assert("sub_request no body - a location that passes #{what} on", 'the client sent a body in chunks') do
    t.assert_equal [expected, '["10", nil, "chunked", nil, "chunked", 3]', 'true', 'parent'],
                   subrequest_length(location, *CHUNKS)
  end
  t.assert("sub_request no body - a location that passes #{what} on", 'the client sent no body') do
    t.assert_equal [expected, '[nil, nil, nil, nil, nil, 2]', 'true', 'parent'], subrequest_length(location, '', '')
  end
end

# The handler of the subrequest's location. nginx keeps 20 headers in the first
# part of its list, and the next ones in another.
{
  'the only header after Host and Connection' => ['', '', 3],
  'before another header' => ['', "X-Last: last\r\n", 4],
  'after 23 other headers' => [MANY, '', 26],
  'between 23 other headers and another one' => [MANY, "X-Last: last\r\n", 27],
  'before 23 other headers' => ['', "#{MANY}X-Last: last\r\n", 27],
}.each do |where, (first, last, all)|
  t.assert('sub_request no body - the headers and the variables of the subrequest', "Content-Length #{where}") do
    x_last = last.empty? ? nil : 'last'
    t.assert_equal [['10', '10', '10', nil, x_last, all].inspect, ['10', '10', nil, '10', nil, all].inspect, 'true', 'subrequest'],
                   subrequest_length('read', "#{first}#{LENGTH[0]}#{last}", LENGTH[1])
  end
end

t.assert("sub_request no body - the client's request goes on with its body", 'POST /c2_length_then_proxy on 18291') do
  body = subrequest_recorder_body("POST /c2_length_then_proxy HTTP/1.0\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n0123456789")
  t.assert_equal 'cl=[10] te=[] method=POST', body
end

# The number of requests that the upstream of c2-server-block has received since
# the last call, and the requests.
def requests_of_the_upstream
  _status, raw = tcp_client(18292, "GET /c2_app_requests HTTP/1.0\r\nHost: localhost\r\n\r\n")
  raw.to_s.split("\r\n\r\n", 2).last.to_s.split('|')
end

# The list has every request that the upstream has read, with its length and its
# body. The second round can use the connection that the first one has left.
t.assert('sub_request no body - the server block passes $content_length on', 'POST /post to c2-server-block on 18291') do
  text = "GET /c2_app/body HTTP/1.1\r\nHost: localhost\r\n\r\n"
  expected = "POST /c2_app/post cl=[#{text.size}] body=[#{text}]"
  requests_of_the_upstream
  2.times do
    _status, raw = tcp_client(18291, "POST /post HTTP/1.0\r\nHost: c2-server-block\r\nContent-Length: #{text.size}\r\n\r\n#{text}")
    t.assert_equal expected, raw.to_s.split("\r\n\r\n", 2).last
    t.assert_equal ['2', 'GET /c2_app/auth cl=[] body=[]', expected], requests_of_the_upstream
  end
end

t.report
