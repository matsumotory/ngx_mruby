# The code of a handler that waits in Nginx::Async.sleep runs once, also when
# nginx has another reason to run the write event handler of the request
# during the wait: for a write event of the client's connection, and in a
# subrequest that becomes the active request of the connection.
# Config: test/conf/conf.d/125-async-sleep-once.conf (ports 18325 and 18326).

t = SimpleTest.new "ngx_mruby test: the code of a handler that waits in Nginx::Async.sleep runs once"

# Sends request and, 0.3 seconds later, later. Returns the status of the
# connection, and the status line and the body of each response.
def async_sleep_once_exchange(request, later = nil)
  status, rest = tcp_client(18325, request, later)
  responses = []
  while rest.include?("\r\n\r\n")
    head, rest = rest.split("\r\n\r\n", 2)
    lines = head.split("\r\n")
    length = lines.find { |line| line.downcase.start_with?('content-length: ') }
    length = length ? length.split(' ')[1].to_i : rest.size
    responses << [lines[0], rest[0, length].to_s]
    rest = rest[length..-1].to_s
  end
  responses << rest unless rest.empty?
  [status, responses]
end

# The runs of the code before and after the wait, and the requests that the
# upstream got, since the last call
def async_sleep_once_counts
  HttpRequest.new.get(base(18326) + '/counts')['body']
end

[
  ['a rewrite handler that declines', '/page/rewrite', '[upstream|proxied]', '1 1 1'],
  ['a rewrite handler that writes the response', '/page/rewrite_output', '[slept|proxied]', '1 1 0'],
  ['a rewrite handler that waits twice', '/page/two_sleeps', '[slow|upstream]', '1 1 1'],
  # In 2.x the subrequest ends without a body when the wait of mruby_set does.
  ['the code of mruby_set', '/page/set', '[|proxied]', '1 1 0']
].each do |name, path, body, counts|
  t.assert('async sleep once', "#{name}, in a subrequest") do
    3.times do
      async_sleep_once_counts
      expected = ['EOF', [['HTTP/1.1 200 OK', body]]]
      t.assert_equal expected, async_sleep_once_exchange("GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
      t.assert_equal counts, async_sleep_once_counts
    end
  end
end

[
  ['a rewrite handler', '/main/rewrite'],
  ['an access handler', '/main/access']
].each do |name, path|
  t.assert('async sleep once', "#{name}, with a write event of the connection") do
    async_sleep_once_counts
    request = "GET /proxied HTTP/1.1\r\nHost: localhost\r\n\r\nGET #{path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    later = "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    expected = %w[proxied upstream next].map { |body| ['HTTP/1.1 200 OK', body] }
    t.assert_equal ['EOF', expected], async_sleep_once_exchange(request, later)
    t.assert_equal '1 1 1', async_sleep_once_counts
  end
end

t.assert('async sleep once', 'auth_request refuses the request after a write event of the connection') do
  async_sleep_once_counts
  request = "GET /proxied HTTP/1.1\r\nHost: localhost\r\n\r\nGET /main/refused HTTP/1.1\r\nHost: localhost\r\n\r\n"
  later = "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  status, responses = async_sleep_once_exchange(request, later)
  lines = ['HTTP/1.1 200 OK', 'HTTP/1.1 403 Forbidden', 'HTTP/1.1 200 OK']
  t.assert_equal ['EOF', lines], [status, responses.map { |line, _body| line }]
  t.assert_equal 'next', responses[-1].to_a[1]
  t.assert_equal '1 1 0', async_sleep_once_counts
end

t.assert('async sleep once', 'a denied request whose body is not complete does not reach the upstream') do
  async_sleep_once_counts
  request = "GET /proxied HTTP/1.1\r\nHost: localhost\r\n\r\n" \
            "POST /main/denied HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc"
  status, responses = async_sleep_once_exchange(request, 'def')
  lines = ['HTTP/1.1 200 OK', 'HTTP/1.1 403 Forbidden']
  t.assert_equal ['EOF', lines], [status, responses.map { |line, _body| line }]
  t.assert_equal '1 1 0', async_sleep_once_counts
end

# The request comes after the response of the upstream to the one before it.
[
  ['deny refuses the request after a sleep and a subrequest of a rewrite handler', '/main/denied_after_sub_request'],
  ['an access handler refuses the request after the sleep of a rewrite handler', '/main/refused_by_sub_request']
].each do |name, path|
  t.assert('async sleep once', "#{name}, and it does not reach the upstream") do
    async_sleep_once_counts
    request = "GET /proxied HTTP/1.1\r\nHost: localhost\r\n\r\n"
    later = "GET #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    status, responses = async_sleep_once_exchange(request, later)
    lines = ['HTTP/1.1 200 OK', 'HTTP/1.1 403 Forbidden']
    t.assert_equal ['EOF', lines], [status, responses.map { |line, _body| line }]
    t.assert_equal '1 1 0', async_sleep_once_counts
  end
end

t.assert('async sleep once', 'a handler of a later phase waits for its subrequest after the sleep') do
  expected = ['EOF', [['HTTP/1.1 200 OK', 'upstream']]]
  t.assert_equal expected, async_sleep_once_exchange("GET /main/auth_request HTTP/1.0\r\nHost: localhost\r\n\r\n")
end

t.report
