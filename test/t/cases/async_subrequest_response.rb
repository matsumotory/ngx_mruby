# The status, the body and the headers of Nginx::Async::HTTP.last_response for
# each way a single subrequest can end. A subrequest that ends before a
# response header reports the status nginx ends it with, an empty body and its
# own headers, and nothing of an earlier response.
# Config: test/conf/conf.d/86-async-subrequest-response.conf (port 18211).
#
# Each line is "<status>|<body>|<header names>" of the response of the
# subrequest to <location>. Before the fix such a subrequest reported status 0.
t = SimpleTest.new "ngx_mruby test: the response of Nginx::Async::HTTP.sub_request"

def async_subrequest_response(path)
  res = HttpRequest.new.get base(18211) + path
  [res['code'], res['body']]
end

[
  ['/ok', '200|ok|X-Ok', 'a response with a header and a body'],
  ['/not_found', '404||', 'return 404'],
  ['/moved', '301||Location', 'return 301 with a URI'],
  ['/unavailable', '503||', 'return 503'],
  ['/refused', '502||', 'an upstream that cannot be connected to'],
  ['/slow_upstream', '504||', 'an upstream that does not answer within proxy_read_timeout'],
  ['/bad_header', '502||', 'an upstream whose response header nginx cannot parse'],
  ['/raises', '500||', 'a content handler that raises'],
  ['/forbidden', '403||', 'a rewrite handler that returns 403'],
  ['/no_output', '200||', 'a content handler without output'],
].each do |location, line, what|
  t.assert('async sub_request', "the response of a subrequest that ends with #{what}") do
    code, body = async_subrequest_response("/check?#{location}")
    t.assert_equal 200, code
    t.assert_equal line, body
  end
end

# Two subrequests from one handler (next runs a sequence of them): the first
# answers with a header and a body, the second ends before a response header.
# Before the fix last_response kept the whole response of the first
# ("200|ok|X-Ok").
[
  ['/ok,/not_found', '404||', 'return 404'],
  ['/ok,/raises', '500||', 'a content handler that raises'],
  ['/ok,/no_output', '200||', 'a content handler without output'],
].each do |locations, line, what|
  t.assert('async sub_request', "the response of a second subrequest that ends with #{what} keeps nothing of the first") do
    code, body = async_subrequest_response("/check_two?#{locations}")
    t.assert_equal 200, code
    t.assert_equal line, body
  end
end

t.report
