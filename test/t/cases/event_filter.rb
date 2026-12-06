# The SSE event filter: mruby_output_event_filter{,_code},
# Nginx::Filter::Event and the $mruby_event_* variables
# (docs/proposals/archive/sse-event-filter.md).
# Config: test/conf/conf.d/99-event-filter.conf (ports 18208 and 18209).
# Hooks: test/html/event_filter_*.rb. Client and raw SSE upstream (port
# 18213): test/t/cases/_event_filter_client.rb (CRuby), which prints
# "key=value" lines, "ok" for a check that it made itself; see its comment
# for the modes.

t = SimpleTest.new "ngx_mruby test: SSE event filter"

def event_filter_client(mode)
  result = {}
  `ruby #{suite_path('test/t/cases/_event_filter_client.rb')} #{mode}`.split("\n").each do |line|
    key, value = line.split("=", 2)
    result[key] = value
  end
  result
end

def event_filter_ok(t, result, keys, what)
  keys.each do |key|
    t.assert('ngx_mruby - event filter', "#{what}: #{key}") do
      t.assert_nil result['error']
      t.assert_equal 'ok', result[key]
    end
  end
end

# Messages and Responses streams of the mock LLM: the client gets every
# byte, the code runs for the listed events with the usage read by #json.
apis = event_filter_client('apis')
event_filter_ok(t, apis, %w[messages_events messages_events_seen messages_events_first_time
                            messages_one_write messages_one_write_seen messages_pieces_7
                            messages_pieces_7_seen messages_plain],
                'Messages stream, usage of message_start and message_delta')
t.assert('ngx_mruby - event filter', 'Messages stream: $mruby_event_count and $mruby_event_last') do
  %w[events one_write pieces_7].each do |how|
    t.assert_equal '55|message_stop|', apis["messages_#{how}_vars"]
  end
end
%w[completed incomplete failed].each do |terminal|
  event_filter_ok(t, apis, ["responses_#{terminal}", "responses_#{terminal}_seen"],
                  "Responses stream ending with response.#{terminal}")
end
t.assert('ngx_mruby - event filter', 'Responses stream: $mruby_event_count and $mruby_event_last') do
  t.assert_equal '58|response.completed|', apis['responses_completed_vars']
  t.assert_equal '58|response.incomplete|', apis['responses_incomplete_vars']
  t.assert_equal '55|response.failed|', apis['responses_failed_vars']
end
t.assert('ngx_mruby - event filter', 'a terminal event larger than max_size reaches the client, and the log names it') do
  t.assert_equal 'ok', apis['responses_small']
  t.assert_equal '1:response.created=null;', apis['responses_small_seen']
  t.assert_equal '58|response.completed|response.completed', apis['responses_small_vars']
  t.assert_equal '1', apis['responses_small_info']
end

# Every split of streams with each line end, a byte order mark, comments
# and other fields, compared with a reference parser.
event_filter_ok(t, event_filter_client('splits'), %w[splits], 'streams split at every byte')

# Random streams with random splits (EVENT_FILTER_FUZZ, EVENT_FILTER_SEED).
fuzz = event_filter_client('fuzz')
t.assert('ngx_mruby - event filter', 'random streams split at random places') do
  t.assert_nil fuzz['error']
  key = fuzz.keys.find { |k| k.start_with?('fuzz_') && k != 'fuzz_stats' }
  t.assert_equal 'ok', fuzz[key]
end

cases = event_filter_client('cases')
t.assert('ngx_mruby - event filter', 'the variables count every event, name the last one and the first time') do
  t.assert_nil cases['error']
  t.assert_equal '3|update||message,update', cases['vars']
  t.assert_equal 'ok', cases['vars_first_time']
  t.assert_equal '1|256|true', cases['long_name']
  t.assert_equal '0|||', cases['no_events']
end
t.assert('ngx_mruby - event filter', 'a response that is not text/event-stream passes without a state') do
  t.assert_equal 'data: 1\n\n|||||', cases['not_a_stream']
  t.assert_equal '1', cases['type_parameters']
end
t.assert('ngx_mruby - event filter', 'max_size counts the data without its last LF') do
  t.assert_equal 'ok', cases['tiny_body']
  t.assert_equal '4|message|abcd,a/b', cases['tiny']
end
t.assert('ngx_mruby - event filter', 'a listed name after an uncopied data line is not given to Ruby') do
  t.assert_equal '1|update||1', cases['renamed']
end
t.assert('ngx_mruby - event filter', 'an exception in the code is logged and the stream goes on') do
  t.assert_equal '200|complete|true|3|1,2,3|3', cases['raise']
end
t.assert('ngx_mruby - event filter', 'the code reads the request; it cannot write the response') do
  t.assert_equal 'rputs=RuntimeError,header=RuntimeError,async=RuntimeError,body=RuntimeError,redirect=RuntimeError,' \
                 'return=RuntimeError,uri=/calls,var=POST;',
                 cases['calls']
end
t.assert('ngx_mruby - event filter', 'Nginx::Filter::Event#json') do
  t.assert_equal 'Integer:[7]|Hash:[{"input_tokens":5,"output_tokens":7}]|String:["two"]|NilClass:[null]|' \
                 'TrueClass:[true]|Float:[1.5]|String:["é"]|NilClass:[null]|NilClass:[null]|' \
                 '!ArgumentError:wrong number of arguments (given 0, expected 1..32)|' \
                 'Integer:["123456789012345678901234567890"]|NilClass:[null];', cases['json']
  t.assert_equal '!Nginx::JSONError:the name "a" appears more than once in its object;' \
                 '!Nginx::JSONError:the event data is not valid JSON: unexpected end of the event data at byte 3;' \
                 '!Nginx::JSONError:the event data is not valid JSON: an unexpected character at byte 0;',
                 cases['json_errors']
end
t.assert('ngx_mruby - event filter', 'the request pool does not grow with the listed events of a long stream') do
  # the body, $mruby_event_count, the runs, the sum of the usage read by
  # #json, the bytes of the large events, and the blocks and large
  # allocations of the pool after the 100th run equal to those at the last
  t.assert_equal 'true|2011|2011|true|700000|same', cases['pool']
end
t.assert('ngx_mruby - event filter', 'a filter of the server level runs in a location and in the named location of a fallback') do
  t.assert_equal '2|server:message;', cases['inherit']
  t.assert_equal '200|true|2|server:message;', cases['fallback']
  t.assert_equal '2|own:update;', cases['own']
end

t.assert('ngx_mruby - event filter', 'Nginx::Filter::Event outside an event filter raises') do
  res = HttpRequest.new.get(base(18208) + '/outside')
  t.assert_equal 'RuntimeError: Nginx::Filter::Event#name can only be used in an output event filter', res['body']
end

abort = event_filter_client('abort')
t.assert('ngx_mruby - event filter', 'a client that closes the connection in the middle of a stream') do
  t.assert_nil abort['error']
  # status, ending, the bytes before the close arrived, 3 <= count < 20,
  # the code ran for each counted event, in order
  t.assert_equal '200|stopped|true|true|true|true', abort['client_abort']
end
t.assert('ngx_mruby - event filter', 'an upstream that closes or resets the connection in the middle of a stream') do
  t.assert_equal '200|cut|true|5|0,1,2,3,4', abort['upstream_close']
  t.assert_equal '200|cut|true|5|0,1,2,3,4', abort['upstream_reset']
  t.assert_equal 'complete|"data: after\n\n"|1', abort['after']
end

# The parameters of the directives (nginx -t on a configuration of its own).
[
  ["mruby_output_event_filter_code 'x';", 'invalid number of arguments in "mruby_output_event_filter_code" directive'],
  ["mruby_output_event_filter_code 'x' max_size=1k;", 'needs "events=" with the names of the events for the code'],
  ["mruby_output_event_filter_code events=a max_size=1k;", 'needs the code first'],
  ["mruby_output_event_filter_code 'x' events=a,,b;", 'an event name in "events=a,,b" is empty or longer than 256 bytes'],
  ["mruby_output_event_filter_code 'x' events=#{'n' * 257};", 'is empty or longer than 256 bytes'],
  ["mruby_output_event_filter_code 'x' events=a max_size=0;", 'invalid size in "max_size=0"'],
  ["mruby_output_event_filter_code 'x' events=a max_size=big;", 'invalid size in "max_size=big"'],
  ["mruby_output_event_filter_code 'x' events=a events=b;", 'invalid parameter "events=b"'],
  ["mruby_output_event_filter_code 'x' y events=a;", 'invalid parameter "y"'],
  ["mruby_output_event_filter /nonexistent.rb nocache events=a;", 'invalid parameter "nocache"'],
].each do |directive, message|
  t.assert('ngx_mruby - event filter', "nginx -t refuses #{directive[0, 60]}") do
    out = nginx_t("http {\n    server {\n        location / {\n            #{directive}\n        }\n    }\n}")
    t.assert_include out, message
    t.assert_include out, 'test failed'
  end
end

# The variables of the filter belong to ngx_mruby: nginx -t refuses a
# configuration that defines one of them again (the behavior change entry in
# docs/releases/v3.0.0.md).
[
  ["set $mruby_event_count 1;", 'the duplicate "mruby_event_count" variable'],
  ["mruby_set_code $mruby_event_last '1';", 'the duplicate "mruby_event_last" variable'],
].each do |directive, message|
  t.assert('ngx_mruby - event filter', "nginx -t refuses #{directive}") do
    out = nginx_t("http {\n    server {\n        location / {\n            #{directive}\n        }\n    }\n}")
    t.assert_include out, message
    t.assert_include out, 'test failed'
  end
end
t.assert('ngx_mruby - event filter', 'nginx -t refuses map and mruby_variable of a variable of the filter') do
  out = nginx_t("http {\n    map $uri $mruby_event_first_time { default 1; }\n    server {}\n}")
  t.assert_include out, 'the duplicate "mruby_event_first_time" variable'
  out = nginx_t("http {\n    mruby_variable $mruby_event_oversize;\n    server {}\n}")
  t.assert_include out, 'mruby_variable cannot declare "$mruby_event_oversize": another module defines it with a value of its own'
end

t.assert('ngx_mruby - event filter', 'nginx -t accepts the parameters in any order, and cache') do
  script = File.join(ENV['NGINX_INSTALL_DIR'], 'html', 'event_filter_usage.rb')
  out = nginx_t("http {\n    mruby_output_event_filter_code 'x' max_size=2m events=a,b;\n" \
                "    server {\n        location / {\n            mruby_output_event_filter #{script} cache events=a;\n" \
                "        }\n    }\n}")
  t.assert_include out, 'test is successful'
end

t.report
