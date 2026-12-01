# mruby_upstream_keepalive passes on the call that nginx makes to the peer of
# an upstream at the header of a response (peer.notify). sticky learn with the
# parameter "header" (nginx 1.29.6 and later) and least_time with the
# parameters "header inflight" (nginx 1.31) use that call; a version that does
# not know the directive has nothing to check.
# The configuration and the requests are in test/t/cases/_upstream_notify.rb
# (ports 18202 to 18204). nginx_t is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: mruby_upstream_keepalive and peer.notify"

UPSTREAM_NOTIFY_DIRECTIVES = {
  'sticky' => 'sticky learn create=$upstream_http_x_session lookup=$arg_session zone=upstream_notify:512k header;',
  'least_time' => 'least_time header inflight;',
}

# What nginx -t prints for the directive of the mode in an upstream block.
def upstream_notify_check(mode)
  nginx_t("http {\n    upstream u {\n        #{UPSTREAM_NOTIFY_DIRECTIVES[mode]}\n        server 127.0.0.1:18203;\n    }\n}")
end

# The "key=value" lines of the helper, as a Hash.
def upstream_notify(mode)
  result = {}
  `ruby #{suite_path('test/t/cases/_upstream_notify.rb')} #{mode}`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

UPSTREAM_NOTIFY_DIRECTIVES.keys.each do |mode|
  out = upstream_notify_check(mode)
  if out.include?("unknown directive \"#{mode}\"")
    puts "upstream_keepalive_notify: skipped: this nginx has no directive #{mode}"
    next
  end

  t.assert('upstream keepalive notify', "nginx -t accepts the directive #{mode}") do
    t.assert_include out, 'test is successful'
  end

  r = upstream_notify(mode)
  if r['error'] || r['workers'] != '' || r['exit'] != 'exited 0' || r['sanitizer']
    puts r.inspect
    puts File.read(File.join(ENV['NGINX_INSTALL_DIR'], 'logs', "upstream_notify_#{mode}.error.log"))
  end

  if mode == 'sticky'
    {
      'sticky_before' => 'sticky learn before mruby_upstream_keepalive',
      'sticky_after' => 'sticky learn after mruby_upstream_keepalive',
    }.each do |block, name|
      t.assert('upstream keepalive notify', "#{name}: the requests of a session go to the server that began it") do
        answers = r[block].to_s.split('|')
        t.assert_true ['200 18203', '200 18204'].include?(answers[0]), answers.inspect
        t.assert_equal [answers[0]] * 5, answers
      end
    end
  else
    t.assert('upstream keepalive notify', 'least_time header inflight counts the time of the header: one request goes to the slow server') do
      t.assert_equal '200 18203|200 18204|200 18203|200 18203|200 18203|200 18203', r['least_time']
    end
  end

  t.assert('upstream keepalive notify', "#{mode}: the worker stays until nginx is stopped") do
    t.assert_equal nil, r['error']
    t.assert_equal '', r['workers']
    t.assert_equal 'exited 0', r['exit']
    t.assert_equal nil, r['sanitizer']
  end
end

t.report
