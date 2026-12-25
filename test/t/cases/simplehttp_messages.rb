# SimpleHttp and HttpRequest of mrbgems/mruby-simplehttp and
# mrbgems/mruby-httprequest: the bytes that the server gets for the values of
# a script, and what the script gets for the bytes of a response. The checks, the requests and the server are in
# test/t/cases/_simplehttp_messages.rb, which runs with CRuby. Config:
# test/conf/conf.d/160-simplehttp-messages.conf (port 18396; the server is on
# port 18397). Hook script: test/html/simplehttp_messages.rb.

t = SimpleTest.new "ngx_mruby test: the messages of SimpleHttp and HttpRequest (test/conf/conf.d/160-simplehttp-messages.conf)"

got = {}
`ruby test/t/cases/_simplehttp_messages.rb`.split("\n").each do |line|
  check, value = line.split("=", 2)
  got[check] = value
end

def simplehttp_request(*lines)
  # as CRuby writes the String
  '["200", "ok", ["' + lines.join('\r\n') + '"]]'
end

# A request has the lines that the script gave, and no others.
{
  'path' => simplehttp_request('GET /a/b HTTP/1.0', 'Accept: */*', 'Connection: close', 'Host: 127.0.0.1', '', ''),
  'header_value' => simplehttp_request('GET / HTTP/1.0', 'Accept: */*', 'Connection: close', 'Host: 127.0.0.1',
                                       'X-user: bob: \"a\"', '', ''),
  'url_header' => simplehttp_request('GET / HTTP/1.0', 'Accept: */*', 'Connection: close', 'Host: 127.0.0.1',
                                     'X-user: bob', '', ''),
  'post' => simplehttp_request('POST /post HTTP/1.0', 'Accept: */*', 'Connection: close', 'Content-Length: 6',
                               'Host: 127.0.0.1', 'X-number: 1', '', 'a', 'b\x00c'),
  'url_post' => simplehttp_request('POST /post?a=1 HTTP/1.0', 'Accept: */*', 'Connection: close', 'Content-length: 14',
                                   'Host: 127.0.0.1', 'X-number: 1', '', 'k=a%0D%0Ab%00c'),
}.each do |check, value|
  t.assert('SimpleHttp and HttpRequest, the request', check) do
    t.assert_equal value, got[check]
  end
end

# A Hash of headers that a script uses for more than one request stays as the
# script made it, so a request has nothing of the request before it.
t.assert('SimpleHttp and HttpRequest, the request', 'same_headers') do
  common = 'Accept: */*\r\nConnection: close\r\n'
  first = 'POST /first HTTP/1.0\r\n' + common +
          'Content-length: 17\r\nHost: 127.0.0.1\r\nX-user: bob\r\n\r\nbody of the first'
  second = 'GET /second HTTP/1.0\r\n' + common + 'Host: 127.0.0.1\r\nX-user: bob\r\n\r\n'
  t.assert_equal '["200", "X-User", ["' + first + '", "' + second + '"]]', got['same_headers']
end

# A CR, an LF or a NUL would end the line. The method raises, and the server
# gets nothing.
%w[path_crlf path_cr path_lf path_nul method_crlf header_name_crlf header_value_crlf header_value_cr header_value_lf
   header_value_nul url_header_crlf].each do |check|
  t.assert('SimpleHttp and HttpRequest, a CR, an LF or a NUL in a line of the request', check) do
    t.assert_equal '["200", "ArgumentError: a CR, an LF or a NUL in the method, the path or a header of the request", []]',
                   got[check]
  end
end

# The code, the status, the body and the header are those of the response,
# whatever the names of its headers are, and #headers has all headers.
{
  'response' => '[[200, "200 OK", "ok", 200, "ok", String, "stand-in"], [["x-server", "stand-in"]]]',
  'response_names' => '[[200, "200 OK", "ok", 200, "ok", String, ["a", "b"]], [["body", "x"], ["code", ["500", "501"]], ' \
                      '["header", "h"], ["status", "s"], ["x-server", ["a", "b"]]]]',
  'response_blank' => '[[nil, nil, "ok", nil, "ok", String, nil], []]',
  'response_no_name' => '[[200, "200 OK", "ok", 200, "ok", String, "stand-in"], [["x-empty", nil], ["x-server", "stand-in"]]]',
}.each do |check, value|
  t.assert('SimpleHttp and HttpRequest, the response', check) do
    t.assert_equal ["200", value, []].inspect, got[check]
  end
end

t.report
