# The variable of mruby_set_code and a later handler of the same request, and what the
# directives after the mruby_set read of it before its code has returned.
# Config: test/conf/conf.d/47-async-set-var-target.conf (port 18123).

t = SimpleTest.new "ngx_mruby test: mruby_set variable after a later async handler"

def async_set_var_split(raw)
  head, body = raw.split("\r\n\r\n", 2)
  [head.to_s.split("\r\n")[0].to_s, body.to_s]
end

t.assert('async', 'an async access handler does not assign its result to the mruby_set variable') do
  status, raw = tcp_client(18123, "GET /set_then_async_access HTTP/1.0\r\nHost: localhost\r\n\r\n")
  line, body = async_set_var_split(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'original', body
end

{
  '/sleep_then_value' => ['the second handler does not wait', 'first second'],
  '/sleep_then_longer_sleep' => ['the second handler sleeps longer', 'first second'],
  '/sleep_then_shorter_sleep' => ['the second handler sleeps shorter', 'first second'],
  '/args_after_a_sleep' => ['the first variable is $args', 'a=1 second']
}.each do |path, (name, expected)|
  t.assert('async', "an mruby_set handler that sleeps sets its own variable when #{name}") do
    status, raw = tcp_client(18123, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    line, body = async_set_var_split(raw)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], [status, line, body]
  end
end

{
  'if' => ['"if" is false while the code sleeps', 'false []'],
  'if_regex' => ['a regular expression of "if" matches the empty value', 'matches'],
  'sub_request' => ['while the code waits for a subrequest', '[]'],
  'two' => ['while the code of two handlers sleeps', '[] []'],
  'args' => ['while the code for $args sleeps', '[]'],
  'earlier_value' => ['the variable keeps an earlier value while the code sleeps', '[earlier]'],
  'nil_and_declined' => ['the code returns nil after Nginx::DECLINED', '[]'],
  'nil_and_status' => ['the code returns nil after a status', '[]'],
  'proxy_pass' => ['proxy_pass gets the value after the sleep', '/unset/uri/value']
}.each do |path, (name, expected)|
  t.assert('async', "the variable of an mruby_set handler without a value - #{name}") do
    status, raw = tcp_client(18123, "GET /unset/#{path}?x=other HTTP/1.0\r\nHost: localhost\r\n\r\n")
    line, body = async_set_var_split(raw)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], [status, line, body]
  end
end

t.report
