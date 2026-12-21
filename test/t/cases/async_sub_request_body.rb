# The body of Nginx::Async::HTTP.last_response when the subrequest's upstream
# writes its body in two parts, so that nginx reads it in more than one read.
# Config: test/conf/conf.d/111-async-sub-request-body.conf (port 18273); the
# mock upstream and the client: test/t/cases/_sub_request_body.rb (port 18275).
t = SimpleTest.new "ngx_mruby test: the body of the response of Nginx::Async::HTTP.sub_request"

def sub_request_body(path)
  `ruby #{suite_path('test/t/cases/_sub_request_body.rb')} #{path}`.chomp
end

# Each line is "<status of /check>|<status of the subrequest>|<its body>".
# Before the fix the handler got the part of the body that nginx read last
# with proxy_buffering off, and none of the first part.
body = 'first part of the body;second part of the body.'
[
  ['/length_buffered', 'a Content-Length and proxy_buffering on'],
  ['/length_unbuffered', 'a Content-Length and proxy_buffering off'],
  ['/close_buffered', 'no Content-Length and proxy_buffering on'],
  ['/close_unbuffered', 'no Content-Length and proxy_buffering off'],
].each do |location, what|
  t.assert('async sub_request', "the body of an upstream response in two parts, with #{what}") do
    t.assert_equal "200|200|#{body}", sub_request_body("/check?#{location}")
  end
end

# A body of 6000 bytes, larger than proxy_buffer_size: "<status of
# /check_large>|<status of the subrequest>|<length of its body>|<whether it is
# the body the upstream sent>". Before the fix the handler got only what the
# upstream's buffer held at the end.
[
  ['/large_buffered', 'proxy_buffering on'],
  ['/large_unbuffered', 'proxy_buffering off'],
].each do |location, what|
  t.assert('async sub_request', "the body of an upstream response larger than proxy_buffer_size, with #{what}") do
    t.assert_equal '200|200|6000|true', sub_request_body("/check_large?#{location}")
  end
end

# A body larger than subrequest_output_buffer_size: nginx logs "too big
# subrequest response" and closes the client's connection without a response,
# before and after the fix.
[
  ['/length_too_big', 'a Content-Length and proxy_buffering on'],
  ['/close_too_big', 'no Content-Length and proxy_buffering on'],
  ['/length_too_big_unbuffered', 'a Content-Length and proxy_buffering off'],
  ['/close_too_big_unbuffered', 'no Content-Length and proxy_buffering off'],
].each do |location, what|
  t.assert('async sub_request', "a response larger than subrequest_output_buffer_size, with #{what}") do
    t.assert_equal 'closed', sub_request_body("/check?#{location}")
  end
end

t.report
