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
# - the method the recorder receives is GET in both cases.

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

t.report
