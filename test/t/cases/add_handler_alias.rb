# mruby_add_handler in a location with an alias answers 500, as nginx's own
# static files do, when nginx does not map the URI to a file, here after a
# rewrite in the location. The scripts of the same location run before and
# after it, in the same worker.
# Config: test/conf/conf.d/123-add-handler-alias.conf (port 18321).

t = SimpleTest.new "ngx_mruby test: mruby_add_handler with an alias and a URI that nginx does not map to a file"

def add_handler_alias_get(path)
  status, raw = tcp_client(18321, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

t.assert('add_handler alias', 'a URI that the location rewrote') do
  script = ['EOF', 'HTTP/1.1 200 OK', 'add_handler']
  t.assert_equal script, add_handler_alias_get('/alias/add_handler.rb'), 'the script before'
  2.times do
    status, line, = add_handler_alias_get('/alias/old/add_handler.rb')
    t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
  end
  t.assert_equal script, add_handler_alias_get('/alias/add_handler.rb'), 'the script after'
end

t.assert('add_handler alias', 'error.log names the URI') do
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  offset = File.size(path)
  add_handler_alias_get('/alias/old/add_handler.rb')
  log = File.open(path) { |f| f.seek(offset); f.read.to_s }
  lines = log.split("\n").select { |line| line.include?('map failed') }
  t.assert_equal 1, lines.size
  t.assert_include lines[0].to_s, 'request_file(/alias/add_handler.rb) map failed'
end

t.report
