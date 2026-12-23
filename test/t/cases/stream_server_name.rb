# Which code runs when servers of the stream block share a listen and nginx
# chooses among them by server_name (nginx 1.25.5 and later): the code of the
# default server of the listen, because the access phase, in which
# mruby_stream_code runs, comes before the phases in which nginx reads the
# name. With a listen for each name, and pass to them, the code of the server
# of the name runs ("Stream module directives" in docs/directives/README.md).
# The nginx is that of test/t/cases/_listen.rb, mode stream_server_name
# (ports 18376 to 18379). nginx_t is in test/t/cases/_prelude.rb.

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
out = nginx_t("http {\n}\nstream { server { listen 127.0.0.1:18376; ssl_preread on; return \"\"; } }")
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

t.report
