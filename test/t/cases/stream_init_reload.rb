# An exception of the code of mruby_stream_init_code refuses the configuration
# as one of mruby_init_code does: nginx does not start with it, and in a reload
# the master process and its workers go on with the configuration that they
# have. test/t/cases/_workers.rb starts an nginx with a master process, reloads
# it with configurations that nginx cannot take, ends the worker after each,
# and opens a session of the next worker; this file checks what it prints.
# Config: test/conf/workers/stream_init.conf (ports 18369 and 12357).
# workers_nginx and nginx_t are in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: mruby_stream_init and a reload"

t.assert('stream init - nginx -t reports an exception as an error of the configuration') do
  out = nginx_t(%q{stream { mruby_stream_init_code 'raise "no stream init"'; }})
  t.assert_include out, 'mrb_run failed. error: '
  t.assert_include out, 'no stream init'
  # the file and the line, as for mruby_init_code
  t.assert_include out, '/nginx_t.conf:'
  t.assert_not_include out, 'syntax is ok'
  t.assert_include out, 'test failed'
end

STREAM_INIT_RUN = workers_nginx('stream_init')

# start: before any reload. init_raises: after a reload whose init code raised.
# after_stream: after one more, with an unknown directive behind the stream {}
# block. The configuration of generation 1 stays.
%w[start init_raises after_stream].each do |stage|
  t.assert('stream init - a worker serves the configuration that nginx has', stage) do
    t.assert_equal ['generation 1'], STREAM_INIT_RUN["session #{stage}"]
    t.assert_equal ['1'], STREAM_INIT_RUN["session_init #{stage}"]
  end
end

t.assert('stream init - a reload that nginx takes, after the ones that it did not take') do
  t.assert_equal ['generation 4'], STREAM_INIT_RUN['session taken']
  t.assert_equal ['4'], STREAM_INIT_RUN['session_init taken']
end

# The code ran once for each configuration that nginx read up to the end of the
# stream {} block, also for the one that nginx refused later. The process of
# "nginx -s reload", which reads the configuration to find the pid file, did
# not run it.
t.assert('stream init - the code runs once for each configuration') do
  t.assert_equal ['1,2,3,4'], STREAM_INIT_RUN['init_runs']
  t.assert_equal ['0|'], STREAM_INIT_RUN['signal']
end

t.assert('stream init - the run of the nginx') do
  t.assert_nil STREAM_INIT_RUN['error']
  errors = STREAM_INIT_RUN['reload_error'] || []
  t.assert_equal 2, errors.size
  t.assert_include errors[0].to_s, 'no stream init'
  t.assert_include errors[1].to_s, 'unknown directive "no_such_directive"'
  workers = %w[start init_raises after_stream taken].map { |s| (STREAM_INIT_RUN["worker #{s}"] || [])[0].to_s }
  t.assert_equal 4, workers.uniq.size
  t.assert_equal ['master exited 0; 4 of 4 workers ended'], STREAM_INIT_RUN['exit']
  t.assert_nil STREAM_INIT_RUN['sanitizer']
  (STREAM_INIT_RUN['valgrind'] || []).each { |summary| t.assert_equal '0', summary.split(':', 2)[1] }
end

t.report
