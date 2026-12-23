# A handler whose script file cannot be loaded when the request arrives (a
# directory, a file that does not compile) fails its own request only: the
# exception of the load is logged for that request, and the next handler of
# the worker runs as usual. Each location below is requested right after a
# failed load.
# Config: test/conf/conf.d/122-handler-load-failure.conf (port 18320), scripts
# in test/html/handler_load_failure/ and test/html/handler_load_failure_content.rb.

t = SimpleTest.new "ngx_mruby test: a script file that cannot be loaded fails its own request only"

def handler_load_failure_get(path)
  status, raw = tcp_client(18320, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n"), body.to_s]
end

# The failed load of path gets 500.
def handler_load_failure_load(t, path)
  status, head, = handler_load_failure_get(path)
  t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, head[0]], path
end

HANDLER_LOAD_FAILURE_PATHS = [
  '/handler_load_failure/',
  '/handler_load_failure/broken.rb',
  '/handler_load_failure/not_ruby.txt'
]

HANDLER_LOAD_FAILURE_PATHS.each do |path|
  t.assert('handler load failure', "the handlers that run right after #{path}") do
    handler_load_failure_load(t, path)
    status, head, body = handler_load_failure_get('/content')
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'content'], [status, head[0], body], 'a content handler'

    handler_load_failure_load(t, path)
    status, head, = handler_load_failure_get('/access')
    t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, head[0]], 'an access handler'

    handler_load_failure_load(t, path)
    status, head, = handler_load_failure_get('/set')
    t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, head[0]], 'the value of mruby_set_code'

    handler_load_failure_load(t, path)
    status, head, = handler_load_failure_get('/header_filter')
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK'], [status, head[0]], 'a header filter'
    t.assert_true head.include?('X-Header-Filter: ran'), 'the header that the header filter sets'

    handler_load_failure_load(t, path)
    status, head, body = handler_load_failure_get('/body_filter')
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'filtered'], [status, head[0], body], 'a body filter'
  end
end

t.assert('handler load failure', 'a script without cache that does not compile for a while') do
  path = html_path('handler_load_failure_content.rb')
  script = File.open(path) { |f| f.read }
  status, head, body = handler_load_failure_get('/file')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'file content'], [status, head[0], body], 'before'
  begin
    File.open(path, 'w') { |f| f.write "Nginx.rputs \"file content\"\nif true\n" }
    handler_load_failure_load(t, '/file')
    status, head, body = handler_load_failure_get('/content')
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'content'], [status, head[0], body], 'the handler that runs next'
  ensure
    File.open(path, 'w') { |f| f.write script }
  end
  status, head, body = handler_load_failure_get('/file')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'file content'], [status, head[0], body], 'after'
end

t.assert('handler load failure', 'error.log has the exception with the request whose script it is') do
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  {
    '/handler_load_failure/' => 'cannot read file',
    '/handler_load_failure/broken.rb' => 'broken.rb'
  }.each do |request, text|
    offset = File.size(path)
    handler_load_failure_load(t, request)
    log = File.open(path) { |f| f.seek(offset); f.read.to_s }
    lines = log.split("\n").select { |line| line.include?('mrb_run failed') && line.include?(text) }
    t.assert_equal 1, lines.size, request
    t.assert_include lines[0].to_s, "request: \"GET #{request} HTTP/1.0\"", request
  end
end

# mruby_add_handler compiles the script again for each request. What the
# compiler allocated for it is freed also when the handler waits: a leak would
# grow with the requests. Only valgrind or LeakSanitizer reports it, in
# error.log or in the log of valgrind when nginx exits.
t.assert('handler load failure', 'a script of mruby_add_handler that waits answers each request') do
  10.times do
    status, head, body = handler_load_failure_get('/handler_load_failure/sleep.rb')
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], [status, head[0], body]
  end
end

# nginx calls the handler again after the wait. The code goes on where it
# waited, whatever file the URI names by then.
t.assert('handler load failure', 'a script of mruby_add_handler that changes the URI and waits goes on') do
  status, head, body = handler_load_failure_get('/handler_load_failure/wait_uri.rb')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], [status, head[0], body]
end

t.report
