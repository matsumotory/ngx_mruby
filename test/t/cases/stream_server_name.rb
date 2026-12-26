# Which code runs when servers of the stream block share a listen and nginx
# chooses among them by server_name (nginx 1.25.5 and later): the code of the
# default server of the listen, because the access phase, in which
# mruby_stream_code runs, comes before the phases in which nginx reads the
# name. With a listen for each name, and pass to them, the code of the server
# of the name runs ("Stream module directives" in docs/directives/README.md).
# The nginx is that of test/t/cases/_listen.rb, mode stream_server_name
# (ports 18376 to 18379). nginx_t is in test/t/cases/_prelude.rb.
#
# While nginx reads the configuration, it logs a warning for a server whose
# code of its own does not run on such a listen.

t = SimpleTest.new "ngx_mruby test: mruby_stream_code and server_name"

def stream_server_name
  result = {}
  `ruby #{suite_path('test/t/cases/_listen.rb')} stream_server_name`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

# test.sh configures nginx with the module of ssl_preread; a build directory
# that was configured before it did does not have the directive.
out = nginx_t("stream { server { listen 127.0.0.1:18376; ssl_preread on; return \"\"; } }")
if out.include?('unknown directive "ssl_preread"')
  puts 'stream_server_name: skipped: this nginx was configured without --with-stream_ssl_preread_module'
else
  r = stream_server_name
  puts r.inspect if r['error'] || r['sanitizer']

  t.assert('stream server_name', 'the code of the default server runs for its own name') do
    t.assert_equal 'server a', r['default_reply']
    t.assert_equal 'a', r['default_ran']
  end

  t.assert('stream server_name', 'the code of the default server runs for the name of another server') do
    t.assert_equal 'server b', r['other_reply']
    t.assert_equal 'a', r['other_ran']
  end

  t.assert('stream server_name', 'with pass to a listen for each name, the code of the server of the name runs') do
    t.assert_equal 'own listen of b', r['pass_reply']
    t.assert_equal 'own listen of b', r['pass_ran']
  end

  t.assert('stream server_name', 'nginx stays until it is stopped') do
    t.assert_equal nil, r['error']
    t.assert_equal nil, r['sanitizer']
    t.assert_equal 'exited 0', r['exit']
  end
end

# The warnings of nginx -t about code that does not run, for a stream block
# with these lines.
def server_code_warnings(*lines)
  out = nginx_t("stream {\n#{lines.join("\n")}\n}")
  return [out] unless out.include?('test is successful')

  out.split("\n").select { |line| line.include?('mruby_stream code of server') }
end

# FILE:LINE of the first line of the last configuration with the text, as nginx
# writes it
def nginx_t_line(text)
  conf = File.join(ENV['NGINX_INSTALL_DIR'], 'conf', 'nginx_t.conf')
  "#{conf}:#{File.open(conf) { |f| f.read }.split("\n").index { |line| line.include?(text) } + 1}"
end

# A server block with the code, or without one when it is nil
def named_server(name, code, listen = 'listen 127.0.0.1:18376;')
  "server { #{listen} server_name #{name}.example.test; #{code} return \"#{name}\"; }"
end

CODE_A = %q(mruby_stream_code '"a"';)
CODE_B = %q(mruby_stream_code '"b"';)

t.assert('stream server_name', 'a warning names the server whose code does not run') do
  warnings = server_code_warnings(named_server('a', CODE_A), named_server('b', CODE_B))
  t.assert_equal ['nginx: [warn] the mruby_stream code of server "b.example.test" in ' \
                  "#{nginx_t_line('b.example.test')} does not run for connections to 127.0.0.1:18376, whose " \
                  "default server is \"a.example.test\" in #{nginx_t_line('a.example.test')}: nginx chooses a " \
                  'server by the server name after the access phase, in which the code runs'], warnings
end

t.assert('stream server_name', 'the warning is about the block without default_server, also when it is the first') do
  warnings = server_code_warnings(named_server('a', CODE_A),
                                  named_server('b', CODE_B, 'listen 127.0.0.1:18376 default_server;'))
  t.assert_equal 1, warnings.size
  t.assert_include warnings[0].to_s, 'code of server "a.example.test" in '
  t.assert_include warnings[0].to_s, 'default server is "b.example.test" in '
end

t.assert('stream server_name', 'a warning also when the default server has no code, or that of the stream block') do
  servers = [named_server('a', nil), named_server('b', CODE_B)]
  [servers, [CODE_A] + servers].each do |lines|
    warnings = server_code_warnings(*lines)
    t.assert_equal 1, warnings.size
    t.assert_include warnings[0].to_s, 'code of server "b.example.test" in '
  end
end

t.assert('stream server_name', 'one warning for a server that is not the default one of two addresses') do
  listen = 'listen 127.0.0.1:18376; listen 127.0.0.1:18377;'
  t.assert_equal 1, server_code_warnings(named_server('a', CODE_A, listen), named_server('b', CODE_B, listen)).size
end

t.assert('stream server_name', 'no warning when the code runs, or the same code does') do
  # the code of the stream block
  t.assert_equal [], server_code_warnings(CODE_A, named_server('a', nil), named_server('b', nil))
  # the same code, and the same file, in both servers
  file = "mruby_stream #{html_path('stream_init.rb')};"
  t.assert_equal [], server_code_warnings(named_server('a', CODE_A), named_server('b', CODE_A))
  t.assert_equal [], server_code_warnings(named_server('a', file), named_server('b', file))
  # a listen for each server
  t.assert_equal [], server_code_warnings(named_server('a', CODE_A),
                                          named_server('b', CODE_B, 'listen 127.0.0.1:18377;'))
end

t.report
