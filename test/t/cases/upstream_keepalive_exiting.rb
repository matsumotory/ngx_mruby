# mruby_upstream_keepalive in a worker that is ending, after a reload or
# SIGQUIT: the worker answers the requests that it has, and then ends. It
# keeps no connection to an upstream, for which no request would come.
# test/t/cases/_workers.rb starts that nginx and is its upstream; this file
# checks what it prints. Config: test/conf/workers/upstream_exiting.conf
# (ports 18369 and 18204). workers_nginx is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: mruby_upstream_keepalive in a worker that is ending"

run = workers_nginx('upstream_exiting')

t.assert('upstream keepalive exiting', 'two requests before the end share a connection to the upstream') do
  t.assert_equal ['1', '1'], run['connection']
end

t.assert('upstream keepalive exiting', 'the request that the worker has when SIGQUIT comes gets its response') do
  t.assert_equal nil, run['error']
  t.assert_equal 'HTTP/1.1 200 OK', [(run['response'] || [])[0].to_s].pack('H*').split("\r\n")[0]
end

t.assert('upstream keepalive exiting', 'the worker leaves no open connection') do
  t.assert_equal nil, run['alert']
  t.assert_equal ['master exited 0; 1 of 1 workers ended'], run['exit']
  t.assert_equal nil, run['sanitizer']
end

t.assert('upstream keepalive exiting', 'valgrind finds no error') do
  t.assert_equal [], (run['valgrind'] || []).reject { |line| line.end_with?(':0') }
end

t.report
