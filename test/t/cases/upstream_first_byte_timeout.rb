# mruby_upstream_first_byte_timeout and the hook on the peers of nginx's
# upstreams (docs/proposals/upstream-peer-hook.md). test/t/cases/_workers.rb
# runs its mode "first_byte": an nginx with test/conf/workers/first_byte.conf
# (ports 18180, 18181 and 18185) in front of upstream servers that answer late,
# in parts or never, and the requests of test/t/cases/_first_byte.rb. This file
# checks what they got, and with nginx_t the configurations that nginx refuses.
#
# The deadlines are 1 second, and 3 seconds in one server. Waits that end
# without a deadline take 3.5 seconds, and the timeouts of nginx are 30.

t = SimpleTest.new "ngx_mruby test: first-byte deadline of an upstream"

FIRST_BYTE = workers_nginx('first_byte')

def first_byte(key)
  (FIRST_BYTE[key] || []).first
end

# The request ended with the answer, after at least the first and less than the
# second number of seconds. A deadline of 1 second ends within three times it.
def first_byte_check(t, key, answer, from = 0.9, to = 3.0)
  t.assert_equal [key, answer], [key, first_byte(key)]
  seconds = first_byte("#{key}_seconds").to_f
  t.assert_true seconds >= from && seconds < to, "#{key} took #{seconds} s, not #{from} to #{to}"
end

# the page of nginx for a 504 is the same for each request
def first_byte_given_up(t, key, upstream = '504 A', from = 0.9, to = 3.0)
  answer = first_byte(key).to_s
  t.assert_true answer.start_with?("504 #{upstream}|") && answer.include?('504 Gateway Time-out'), "#{key}: #{answer}"
  first_byte_check(t, key, answer, from, to)
end

TIMED_OUT = 'upstream timed out \((110|60): [^)]*\)'.freeze
NO_HEADER = 'info mruby_upstream_first_byte_timeout: no response header within 1000 ms'.freeze

t.assert('first-byte deadline', 'the upstream servers and nginx ran') do
  t.assert_nil first_byte('error')
  t.assert_equal first_byte('master'), first_byte('pid_file')
  t.assert_equal 1, first_byte('workers').to_s.split(',').size
end

t.assert('first-byte deadline', 'an upstream that sends no header, or a part of one: 504, and two lines in the log') do
  %w[silent status_line part early_silent].each { |key| first_byte_given_up(t, key) }
  t.assert_true first_byte('log_silent').to_s.match?(
    /\A#{NO_HEADER} while sending request to upstream; error #{TIMED_OUT} while reading response header from upstream\z/
  ), first_byte('log_silent')
end

t.assert('first-byte deadline', 'a header in time, also after a 103') do
  first_byte_check(t, 'fast', '200 200 A|fast A', 0, 3.0)
  first_byte_check(t, 'late', '200 200 A|late A', 0.3, 3.0)
  # $upstream_status keeps the 103, with and without the directive
  answer = first_byte('early_off')
  t.assert_true answer.to_s.start_with?('200 ') && answer.end_with?(' A|early A'), answer
  first_byte_check(t, 'early', answer, 0.3, 3.0)
end

t.assert('first-byte deadline', 'a body that takes longer than the deadline, and one that pauses for longer') do
  stream = (0...35).map { |i| format('%03d', i) }.join
  first_byte_check(t, 'stream', "200 200 A|#{stream}", 3.3, 20)
  first_byte_check(t, 'stream_unbuffered', "200 200 A|#{stream}", 3.3, 20)
  first_byte_check(t, 'pause', '200 200 A|beforeafter', 3.3, 20)
end

t.assert('first-byte deadline', 'no deadline without the directive and with 0') do
  first_byte_check(t, 'off', '200 200 A|delay A', 3.3, 20)
  first_byte_check(t, 'zero', '200 200 A|delay A', 3.3, 20)
end

t.assert('first-byte deadline', 'a location takes the time of the http, server or location block above it') do
  first_byte_given_up(t, 'http')
  first_byte_given_up(t, 'server', '504 A', 2.9, 9.0)
  first_byte_given_up(t, 'nested', '504 A', 0.9, 2.9)
  first_byte_given_up(t, 'if', '504 A', 0.9, 2.9)
end

t.assert('first-byte deadline', 'an address that nginx resolves at request time has none, and a line of the log says so') do
  first_byte_check(t, 'variable', '200 200 V|delay V', 3.3, 20)
  t.assert_equal 'warn mruby_upstream_first_byte_timeout has no effect on an upstream whose address nginx takes from ' \
                 'a variable or resolves at request time while logging request', first_byte('log_variable')
  first_byte_check(t, 'variable_off', '200 200 V|fast V', 0, 3.0)
  t.assert_equal '', first_byte('log_variable_off')
  # a response that nginx puts in its cache and then takes from it, without a
  # peer and without the line
  first_byte_check(t, 'variable_miss', '200 200 V|cached V', 0, 3.0)
  t.assert_equal first_byte('log_variable'), first_byte('log_variable_miss')
  first_byte_check(t, 'variable_hit', '200  |cached V', 0, 3.0)
  t.assert_equal '', first_byte('log_variable_hit')
  first_byte_given_up(t, 'variable_block')
  t.assert_true first_byte('log_variable_block').to_s.start_with?("#{NO_HEADER} "), first_byte('log_variable_block')
  t.assert_false first_byte('log_variable_block').to_s.include?('no effect')
end

t.assert('first-byte deadline', 'a TLS handshake that the server does not answer') do
  first_byte_given_up(t, 'tls', '504 MUTE')
  action = 'while SSL handshaking to upstream'
  t.assert_true first_byte('log_tls').to_s.match?(/\A#{NO_HEADER} #{action}; error #{TIMED_OUT} #{action}\z/),
                first_byte('log_tls')
end

# Linux keeps a connection to a listening socket with a full queue waiting. On
# a system that answers it, _first_byte.rb sends no request to such a socket
# and prints full_skipped.
if first_byte('full_skipped').nil?
  t.assert('first-byte deadline', 'a server that does not accept the connection') do
    first_byte_given_up(t, 'full', '504 FULL')
    t.assert_true first_byte('log_full').to_s.match?(/\A#{NO_HEADER} while connecting to upstream; error #{TIMED_OUT} /),
                  first_byte('log_full')
    # the client has not sent the whole body, and nginx not begun to send it
    first_byte_given_up(t, 'full_unbuffered', '504 FULL')
  end
end

t.assert('first-byte deadline', 'fastcgi, uwsgi, scgi, memcached, gRPC and HTTP/2 to the upstream') do
  %w[fastcgi uwsgi scgi memcached grpc http2].each { |key| first_byte_given_up(t, key, '504 MUTE') }
end

t.assert('first-byte deadline', 'the next server of the block, and max_fails') do
  first_byte_check(t, 'backup0', '200 504, 200 A, B|B ')
  first_byte_check(t, 'backup1', '200 200 B|B ', 0, 3.0)
end

t.assert('first-byte deadline', 'each attempt has the whole time: two servers that do not answer') do
  first_byte_given_up(t, 'two_silent', '504, 504 A, B', 1.8, 3.0)
end

t.assert('first-byte deadline', 'a POST is sent to the next server with non_idempotent only, with its body') do
  first_byte_given_up(t, 'post')
  first_byte_check(t, 'post_non_idempotent', '200 504, 200 A, B|B a body')
end

t.assert('first-byte deadline', 'a connection of each keepalive is reused, with the deadline, and not after it was given up') do
  %w[default explicit local mruby].each do |name|
    first_byte_check(t, "keepalive_#{name}", 'status=504 reused=true new=true reused_again=true')
  end
end

t.assert('first-byte deadline', 'the algorithms of an upstream block') do
  %w[least_conn hash chash ip_hash random sticky_cookie].each { |key| first_byte_given_up(t, key) }
end

t.assert('first-byte deadline', 'sticky learn gets the header of the response while its body goes on') do
  server = first_byte('sticky_learn_server')
  t.assert_equal 'held', first_byte('sticky_learn_state')
  first_byte_check(t, 'sticky_learn0', "200 200 #{server}|beforeafter", 1.4, 4)
  (1..3).each { |i| first_byte_check(t, "sticky_learn#{i}", "200 200 #{server}|fast #{server}", 0, 3.0) }
end

t.assert('first-byte deadline', 'a TLS session of the upstream is kept and reused') do
  first_byte_check(t, 'tls_session0', '200 200 127.0.0.1:18185|reused=.', 0, 3.0)
  first_byte_check(t, 'tls_session1', '200 200 127.0.0.1:18185|reused=r', 0, 3.0)
end

t.assert('first-byte deadline', 'a request body that nginx passes on as the client sends it') do
  first_byte_check(t, 'unbuffered', "200 200 A|A #{'x' * 35}", 3.3, 20)
  # between one and two times the deadline after the body
  first_byte_given_up(t, 'unbuffered_silent', '504 A', 2.3, 9.0)
  after = first_byte('unbuffered_silent_after_body').to_f
  t.assert_true after >= 0.9 && after < 3.0, "#{after} s after the body"
end

t.assert('first-byte deadline', 'error_page 504 to another upstream, which has a time of its own') do
  first_byte_check(t, 'error_page', '200 504 : 200 A : B|late B', 1.2, 3.0)
  answer = first_byte('error_page_silent')
  t.assert_true answer.to_s.start_with?('504 504 : 504 A : B|'), answer
  first_byte_check(t, 'error_page_silent', answer, 1.8, 6.0)
end

t.assert('first-byte deadline', 'Nginx::Async::HTTP.sub_request ends as at a timeout of nginx') do
  first_byte_check(t, 'sub_request', '200  |same=true in_time=true', 1.8, 6.0)
end

t.assert('first-byte deadline', 'a client that goes away while nginx waits') do
  t.assert_true first_byte('abort_seconds').to_f < 0.9, first_byte('abort_seconds')
  t.assert_equal 'true', first_byte('after_abort')
end

t.assert('first-byte deadline', 'a reload and nginx -s quit while a request waits') do
  t.assert_equal 'true', first_byte('reload_in_flight')
  first_byte_given_up(t, 'reload')
  t.assert_equal 'ended', first_byte('reload_old_worker')
  first_byte_given_up(t, 'reload_after')
  first_byte_given_up(t, 'quit')
  t.assert_equal 'master exited 0; 2 of 2 workers ended', first_byte('quit_exit')
end

t.assert('first-byte deadline', 'nginx ended without an error or a leak') do
  t.assert_equal 'nginx had ended: exited 0', first_byte('exit')
  t.assert_equal '0', first_byte('error_lines')
  t.assert_nil first_byte('error_line')
  t.assert_nil first_byte('sanitizer')
  (FIRST_BYTE['valgrind'] || []).each { |v| t.assert_equal '0', v.split(':', 2)[1] }
end

t.assert('first-byte deadline', 'nginx refuses the directive') do
  [
    ['mruby_upstream_first_byte_timeout 1x;', 'invalid value'],
    ['mruby_upstream_first_byte_timeout -1s;', 'invalid value'],
    ['mruby_upstream_first_byte_timeout "";', 'invalid value'],
    ['mruby_upstream_first_byte_timeout;', 'invalid number of arguments in "mruby_upstream_first_byte_timeout" directive'],
    ['mruby_upstream_first_byte_timeout 1s 2s;', 'invalid number of arguments in "mruby_upstream_first_byte_timeout" directive'],
    ['mruby_upstream_first_byte_timeout 1s; mruby_upstream_first_byte_timeout 0;', 'is duplicate'],
    ['server { location / { mruby_upstream_first_byte_timeout 1s; mruby_upstream_first_byte_timeout 1s; } }', 'is duplicate'],
    ['server { location / { if ($uri) { mruby_upstream_first_byte_timeout 1s; } } }', 'directive is not allowed here'],
    ['upstream u { server 127.0.0.1; mruby_upstream_first_byte_timeout 1s; }', 'directive is not allowed here'],
  ].each do |directives, message|
    out = nginx_t("http {\n#{directives}\n}")
    t.assert_true out.include?('[emerg]') && out.include?('mruby_upstream_first_byte_timeout') && out.include?(message),
                  "#{directives}: #{out}"
    t.assert_true out.include?('test failed'), "#{directives}: #{out}"
  end
  out = nginx_t("http {\nmruby_upstream_first_byte_timeout 90;\nserver {\nmruby_upstream_first_byte_timeout 500ms;\n" \
                "location / { mruby_upstream_first_byte_timeout 0; proxy_pass http://127.0.0.1; } } }")
  t.assert_true out.include?('syntax is ok') && out.include?('test is successful'), out
end

t.report
