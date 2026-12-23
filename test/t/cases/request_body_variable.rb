# The request body that a handler reads after nginx has read the whole of it,
# when something has read the variable $request_body before, and the
# configuration refers to that variable, so that nginx keeps its value.
# The configuration and the requests are those of the mode http_request_body of
# test/t/cases/_second_instance.rb (port 18116).

t = SimpleTest.new "ngx_mruby test: $request_body read before the whole body has arrived"

result = second_instance('http_request_body')

# Each body arrives with the headers, after the headers, and in chunks.
t.assert('request body', 'the handlers after an mruby_set handler that ran without the body read the body') do
  t.assert_equal nil, result['error']
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2" "a=1&b=2" "a=1&b=2" {"a"=>"1", "b"=>"2"}'] * 3,
                 result['set'].to_s.split('|').map { |answer| answer.gsub(' => ', '=>') }
end

t.assert('request body', 'the handlers after a server rewrite handler that ran without the body read the body') do
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2" "a=1&b=2"'] * 3, result['rewrite'].to_s.split('|')
end

t.assert('request body', 'the handlers after "set $copy $request_body;" read the body') do
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2" "a=1&b=2"'] * 3, result['copy'].to_s.split('|')
end

t.assert('request body', 'the handlers after an mruby_set handler that ran without the body find its file') do
  t.assert_equal ['HTTP/1.1 200 OK false nil true'] * 3, result['file'].to_s.split('|')
end

t.assert('request body', 'a handler reads the body after a subrequest that read the variable') do
  t.assert_equal ['HTTP/1.1 200 OK [] "a=1&b=2" "a=1&b=2"'] * 3, result['sub_request'].to_s.split('|')
end

t.assert('request body', 'a content handler reads the body after the subrequest of auth_request read the variable') do
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2"'] * 3, result['auth_request'].to_s.split('|')
end

t.assert('request body', 'a header filter and a log handler read the body that proxy_pass has read') do
  t.assert_equal ['HTTP/1.1 200 OK answer of the upstream'] * 3, result['copy_proxy'].to_s.split('|')
  t.assert_equal ['HTTP/1.1 200 OK answer of the upstream'] * 3, result['proxy'].to_s.split('|')
  t.assert_equal ['log handler "a=1&b=2"'] * 3 + ['filter "a=1&b=2"', 'log handler "a=1&b=2"'] * 3,
                 result['seen'].to_s.split('|')
end

t.assert('request body', 'a content handler reads the body that mirror has read') do
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2"'] * 3, result['mirrored'].to_s.split('|')
end

t.assert('request body', 'the handlers in the location of a redirect read the body') do
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2" "a=1&b=2"'] * 3, result['rewrite_redirect'].to_s.split('|')
  t.assert_equal ['HTTP/1.1 200 OK "a=1&b=2" "a=1&b=2"'] * 3, result['rewrite_filter'].to_s.split('|')
end

t.assert('request body', '$request_body of the access log is the body') do
  t.assert_equal ['HTTP/1.1 200 OK answer of the upstream'] * 3, result['proxy_on'].to_s.split('|')
  t.assert_equal ['HTTP/1.1 200 OK answer of the upstream'] * 3, result['rewrite_proxy'].to_s.split('|')
  t.assert_equal %w[/set /rewrite /copy /file /sub_request /auth_request /proxy /proxy_on /mirrored /rewrite_proxy /rewrite /rewrite].map { |path| ["#{path} [#{path == '/file' ? '-' : 'a=1&b=2'}]"] * 3 }.flatten,
                 result['access_log'].to_s.split('|')
end

t.assert('request body', 'the second nginx ends without an error') do
  t.assert_equal 'exited 0', result['exit']
  t.assert_equal nil, result['sanitizer']
end

t.report
