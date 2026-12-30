# The event filter with the parameter change: #data=, #delete, #insert and
# #finish of Nginx::Filter::Event, on_error and $mruby_event_end
# (docs/proposals/archive/sse-event-edit.md).
# Config: test/conf/conf.d/114-event-change.conf (ports 18285 and 18286).
# Hooks: test/html/event_change*.rb. Client and raw SSE upstream (port
# 18296): test/t/cases/_event_change_client.rb (CRuby), which compares each
# response with a model of its own and prints "key=ok", or what differed; see
# its comment for the modes.

t = SimpleTest.new "ngx_mruby test: SSE event filter that changes the stream"

# One mode of the client. The number of its tests is checked as well, so that
# a mode that ends early does not pass.
def event_change_mode(t, mode, tests, what)
  result = {}
  `ruby #{suite_path('test/t/cases/_event_change_client.rb')} #{mode}`.split("\n").each do |line|
    key, value = line.split("=", 2)
    result[key] = value
  end
  t.assert('ngx_mruby - event filter with change', "#{what}: every test ran") do
    t.assert_nil result['error']
    t.assert_equal tests, result.size
  end
  result.each do |key, value|
    t.assert('ngx_mruby - event filter with change', "#{what}: #{key}") do
      t.assert_equal 'ok', value
    end
  end
end

event_change_mode(t, 'splits', 30, 'streams split at every byte')
event_change_mode(t, 'fuzz', 1, 'random streams and changes, split at random places')
event_change_mode(t, 'methods', 41, 'what the methods write and refuse')
event_change_mode(t, 'finish', 24, '#finish ends the response')
event_change_mode(t, 'errors', 84, 'events and responses that the filter cannot check')
event_change_mode(t, 'slow', 19, 'a client that reads late')
event_change_mode(t, 'memory', 2, 'the memory of a long stream')
event_change_mode(t, 'cache', 13, 'a cache and a stored copy')
event_change_mode(t, 'others', 23, 'other responses, a page and a subrequest')
event_change_mode(t, 'cut', 8, 'an upstream that ends or stops in the middle of a stream, over TLS')
event_change_mode(t, 'http23', 13, 'HTTP/2 and HTTP/3')

# A private nginx makes the retained malloc blocks observable without the
# allocations of the other cases. The helper documents the busy-state proof.
busy = `ruby #{suite_path('test/t/cases/_event_change_busy.rb')}`.lines.to_h { |line| line.chomp.split('=', 2) }
t.assert('ngx_mruby - event filter with change', 'a departing client releases busy blocks') do
  t.assert_nil busy['error']
  t.assert_nil busy['sanitizer']
  t.assert_equal 'exited 0', busy['exit']
  t.assert_equal 'ok', busy['busy_cleanup']
end

# The parameters of the directives (nginx -t on a configuration of its own).
[
  ["mruby_output_event_filter_code 'x' events=a on_error=stop;",
   '"on_error=" of "mruby_output_event_filter_code" needs "change"'],
  ["mruby_output_event_filter_code 'x' events=a change on_error=drop;",
   'invalid value in "on_error=drop", it must be "stop" or "pass"'],
  ["mruby_output_event_filter_code 'x' events=a change on_error=;",
   'invalid value in "on_error=", it must be "stop" or "pass"'],
  ["mruby_output_event_filter_code 'x' events=a change change;", 'invalid parameter "change"'],
  ["mruby_output_event_filter_code 'x' events=a change on_error=stop on_error=pass;", 'invalid parameter "on_error=pass"'],
  ["mruby_output_event_filter_code 'x' events=a change=1;", 'invalid parameter "change=1"'],
  ["mruby_output_event_filter_code 'x' change;", 'needs "events=" with the names of the events for the code'],
  ["mruby_output_event_filter_code on_error=stop events=a change;", 'needs the code first'],
].each do |directive, message|
  t.assert('ngx_mruby - event filter with change', "nginx -t refuses #{directive}") do
    out = nginx_t("http {\n    server {\n        location / {\n            #{directive}\n        }\n    }\n}")
    t.assert_include out, message
    t.assert_include out, 'test failed'
  end
end

t.assert('ngx_mruby - event filter with change', 'nginx -t accepts the parameters in any order, and code that is "change"') do
  script = File.join(ENV['NGINX_INSTALL_DIR'], 'html', 'event_change.rb')
  out = nginx_t("http {\n    mruby_output_event_filter_code change on_error=pass change max_size=2m events=a,b;\n" \
                "    server {\n        location / {\n" \
                "            mruby_output_event_filter #{script} cache events=a max_size=1k change on_error=stop;\n" \
                "        }\n    }\n}")
  t.assert_include out, 'test is successful'
end

t.assert('ngx_mruby - event filter with change', 'nginx -t refuses a variable $mruby_event_end of the configuration') do
  out = nginx_t("http {\n    server {\n        set $mruby_event_end 1;\n    }\n}")
  t.assert_include out, 'the duplicate "mruby_event_end" variable'
  t.assert_include out, 'test failed'
end

t.report
